# M4A model-independent orchestration

The trusted host constructs an `orchestration::Orchestrator` with a protected
socket path, expected non-root server UID and credential. Those values never
belong in prompts or proposals. The client uses only
`local::call_protected`; it has no direct executor interface. The host must
protect the client process, credential and socket access using the deployment
boundary described in [local transport](local-transport.md).

## Proposal contract

Accept one UTF-8 JSON object of at most 131072 bytes. Examples

```json
{"tool":"document.read","arguments":{"document_id":"doc1"}}
```

```json
{"tool":"document.write","arguments":{"document_id":"doc1","content":"synthetic update"}}
```

Only the exact fields shown are accepted. Duplicate keys, arrays, nested
objects beyond arguments, non-string values, NULs and unsupported tools are
rejected. Document IDs use the gateway's canonical ASCII identifier rules.
Content is limited to 65536 bytes. The JSON parser validates UTF-8. The
whole-input bound limits parser work and allocation; callbacks reject
unexpected structure as it is encountered. No identity, policy, request ID,
credential, approval or execution authority can be supplied by the model.
After inserting the trusted ID, the client also checks the serialized gateway
envelope against the 131072-byte gateway limit. JSON escaping and the ID can
make this larger than the incoming proposal. An oversized envelope returns
`invalid_proposal` before connecting.

The host calls `begin_turn()` and then `execute(turn, proposal)`. The turn
contains a host-generated random ID and can be used once, including after a
rejection or uncertain outcome. The protected gateway performs its own
validation and authorization. Results expose an outcome and successful read
content only. Approval references, credentials, socket paths and internal
configuration are withheld. Read content containing the configured credential
or socket path is withheld as well. Other document content remains untrusted
and may contain sensitive data, so deployments must apply their data policy.

Each turn holds a lifetime-safe identity token belonging to its originating
orchestrator. Another instance returns `turn_owner_mismatch` before transport
and leaves the original turn available to its owner. The token remains unique
while any turn retains it, even after the originating instance is destroyed.
Concurrent calls on the same owned turn compete for one atomic use. At most
one proceeds, and the others return `turn_used`. The host must keep the
orchestrator and turn alive until all calls finish.

The [Ollama adapter](m4b-ollama.md) shares this atomic claim. It claims the
turn before validating the task or contacting the model. Failed inference
also spends the turn. Foreign instances leave the owner's turn untouched.

No automatic approval, retry, budget extension or reconciliation occurs.
An unknown result requires trusted investigation through the M3D procedure.
The adapter contract and future gates are in the [M4 plan](m4-plan.md).

## Synthetic demonstration

On Linux as a non-root user, run `orchestration_demo` from the build directory.
It starts a temporary same-UID protected gateway with synthetic documents and
proposals. It prints outcomes for read, write, denial, approval required,
budget exhaustion and an unsupported tool. It uses no model or external
service. Temporary data is removed on normal exit.

## Test traceability

| Requirement | Evidence |
| --- | --- |
| Authorized read and write through protected transport | `SyntheticOrchestration.AuthorizedReadAndWriteUseProtectedGateway` |
| Denial and approval without dispatch | `SyntheticOrchestration.DenialAndApprovalDoNotDispatchOrExposeReferences` |
| Durable replay and budget enforcement | `SyntheticOrchestration.BudgetAndReplayRemainEnforced` |
| Invalid, oversized, duplicate and authority-bearing proposals | `SyntheticOrchestration.RejectsMalformedAndAuthoritySubstitutionWithoutDispatch` |
| Credential isolation | `SyntheticOrchestration.KeepsTrustedConfigurationOutOfResults` |
| No retry after uncertain execution | `SyntheticOrchestration.UncertainExecutionIsNeverRetried` |
| UTF-8 and content bounds | `SyntheticOrchestration.EnforcesContentAndEncodingBounds` |
| Gateway authentication | `SyntheticOrchestration.GatewayRejectsUnrecognizedCredential` |
| Transport failure consumes the turn | `SyntheticOrchestration.TransportFailureConsumesTurn` |
| Final envelope boundary and rejected-turn consumption | `SyntheticOrchestration.ChecksFinalEnvelopeAtGatewayBoundary` |
| Rejection before connection | `SyntheticOrchestration.OversizedEnvelopeRejectedBeforeConnection` |
| Instance and lifetime binding | `SyntheticOrchestration.RejectsForeignTurnsWithoutUsingEitherCredential`, `SyntheticOrchestration.TurnIdentitySurvivesOwnerDestruction` |
| Concurrent single use | `SyntheticOrchestration.ConcurrentTurnHasOneDispatch` |
| Literal socket path withheld | `SyntheticOrchestration.ReadResultWithholdsSocketPath` |

These tests use synthetic model responses and a same-UID fixture. They do not
verify a real model, Ollama compatibility or cross-UID deployment of this client.
The literal credential and socket-path checks do not provide comprehensive
data-loss prevention. The demonstration checks its expected outcomes and exits
nonzero on a mismatch.
