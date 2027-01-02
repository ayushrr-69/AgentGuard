# Milestone roadmap

Each milestone depends on review and approval of the preceding milestone. Acceptance criteria below are planned gates.

| Milestone | Scope and deliverables | Acceptance and security gate |
| --- | --- | --- |
| M0 | Requirements, architecture, threat model, contracts, policy input design, verification plan, learning guide and minimal C++20/CMake foundation with pinned GoogleTest and CTest | Documents agree and links resolve. Debug, ASan/UBSan and TSan builds and tests pass in supported CI. Incompatible sanitizers are rejected. Workflows use minimal permissions and immutable action pins. Independent review has no blocking findings. |
| M1 | C++20 policy parser, immutable snapshots and deterministic evaluator | Strict bounded parsing, exact matching, precedence, multi-resource decisions, seeded invariants and concurrent reads pass Debug and sanitizer CI. Independent review is required before M2. |
| M2 — approved | M2A authenticated gateway core, M2B restricted filesystem executor, M2C local transport and UID separation | Hosted cross-UID access, authorization, capability and cleanup checks passed. See [closure evidence](verification.md#m2c-closure). |
| M3A | Durable transactional storage and audit foundation | Versioned schema, bounded operations, atomic writes, failure handling and persistence tests. |
| M3B — approved | Human approval state, expiry, exact action binding and replay protection | Concurrent consumption and replay tests, stale policy rejection and exact binding. |
| M3C — approved | Execution budgets and data controls | Atomic budget claims and data restriction tests. |
| M3D — approved | Integration, failure handling and crash recovery | Pre-dispatch audit, claims, recovery and hosted cross-UID verification passed. |
| M4A — approved | Model-independent orchestration and strict tool-call validation | Synthetic proposals use the protected gateway and reject malformed or unauthorized requests. See [approval evidence](verification.md#m4a-closure). |
| M4B — approved | Real Ollama integration and local model execution | Actual API, GPU offload and focused adapter verification passed. See [closure evidence](verification.md#m4b-closure). |
| M4C — approved | End-to-end demonstrations and adversarial model-generated requests | [Recorded run](m4c-demonstration.md) preserves all attempts and distinguishes incomplete scenario coverage from security enforcement. |
| M5 — approved | MCP adapter, external client interoperability and deployment verification | [M5 closure](verification.md#m5-closure) records hosted cross-UID verification and limitations. |
| M6A — approved | Read-only management service and React dashboard | [M6A closure](m6a-closure.md) records controlled synthetic local verification. |
| M6B1 — review | Durable policy publication and synthetic activation contract | [Publication contract](m6b1-policy-publication.md) requires independent review before M6B2. |
| M6B2 | Human approval authority | [Approved](m6b2-closure.md). |
| M6B3 / M6C | Management mutations and synthetic lab | [M6 plan](m6-plan.md) defines staged acceptance gates. |
| M7 | Adversarial tests and reproducible benchmarks | Publish scripts, raw measurements, environment details and limitations; verify synthetic isolation. |
| M8 | Final audit, documentation and portfolio release | Resolve blocking findings and link claims to reproducible evidence and CI. |

M0 requires a C++20 toolchain, CMake 3.22 or newer and the pinned test dependency. M1 extends the foundation after M0 approval. M2 introduces deployment isolation and service identities. M3 needs durable transactional state. M4 requires a local model and sufficient memory. M5 and M6 depend on stable gateway contracts. M7 and M8 depend on the integrated system.

## M5 stages

M4C is independently accepted. M5A adds the pinned stdio MCP adapter. M5B verifies real external client interoperability. M5C verifies the integrated deployment boundary.

## M5 planning and implementation

M5A implements the [pinned stdio adapter](m5-mcp.md). M5B covers actual
external client interoperability. M5C covers deployment and integrated
security verification.

## M5A closure

Independent review approved [89b8a14](https://github.com/ayushrr-69/AgentGuard/commit/89b8a14a5eab345134c344023bed02ea579c33c8). M5B verifies a real external MCP client. M5C remains reserved for integrated deployment isolation.

## M5B implementation

The [historical SDK evidence](m5b-interoperability.md) records SDK 2.0.0.
The [security refresh](m5b-security-refresh.md) records 12 scenarios using
SDK 2.3.0 and the strengthened ledger checks. M5B awaits independent
review.

## M5B closure

Independent review approved [c8d903a](https://github.com/ayushrr-69/AgentGuard/commit/c8d903a25e3846d3c007cd9a5c80679eeca2e40f)
after [ordinary CI](https://github.com/ayushrr-69/AgentGuard/actions/runs/52455197724)
passed 244/244 in all three profiles. The historical and refreshed SDK
evidence remain separate. M5C covers integrated deployment isolation.
## M6B approval foundation

M6B1 is independently approved at
[`c306ca8`](https://github.com/ayushrr-69/AgentGuard/commit/c306ca8c50b642de1f99f3ddd38e82f558cfda5b).
M6B2 implements the synthetic [authenticated review contract](m6b2-human-approval.md).
See its [closure evidence](m6b2-closure.md).

M6B3 is approved at [ca2cfa7](https://github.com/ayushrr-69/AgentGuard/commit/ca2cfa7530b4089cd8e1eba41719aa6d7f562f84).
The [integration CI](https://github.com/ayushrr-69/AgentGuard/actions/runs/53320115387)
passed 345/345 in all profiles. M6C1 covers the deterministic synthetic lab;
M6C2 requires separate real-model authorization.

M6C1 is implemented in the separate [security lab composition](m6c1-security-lab.md)
and awaits independent review.
