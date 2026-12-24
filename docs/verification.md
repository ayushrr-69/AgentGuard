# Verification strategy

## Deterministic security tests

Test policy evaluation independently of any model. Cover unmatched requests, explicit denial precedence, overlapping grants, malformed inputs, unknown tools and repeatability. Exercise authenticated identity spoofing, resource restrictions and direct service access from the agent environment.

Test approval binding to each action field and policy version, expiration, replay and simultaneous consumption. Verify that failed validation and denial never dispatch. Test execution budgets, sensitive-data redaction and audit completeness across success and failure paths. Include service failures and crash recovery where practical.

## Experiments

Run model behavior experiments separately from security correctness tests. Use synthetic prompts, resources and local email capture. Record model and environment versions, configurations, raw results, sample counts and scripts. Report measured outcomes and limitations. A model declining a request does not prove enforcement.

## Evidence

Each implementation milestone should report commands, exit codes, changed files, commit SHA, known limitations and CI run links when available. CI runs foundation and policy tests in Debug, ASan/UBSan and TSan configurations on Linux. The workflow reports failures directly and requires at least one discovered test. See the [README](../README.md) for commands and the Actions tab for actual run results.

## M1 traceability

| Criterion | Implementation | Test or evidence |
| --- | --- | --- |
| M1-01 | `src/policy/parser.cpp` | `PolicyParser` syntax and boundary tests |
| M1-02 | `src/policy/parser.cpp` | `RejectsSchemaAndRuleErrorsAtomically` |
| M1-03 | `src/policy/snapshot.cpp` | `OwnsDataAndKeepsMovedFromSnapshotsValid` |
| M1-04 | `src/policy/evaluator.cpp` | `DefaultAndGrantDecisions` |
| M1-05 | `src/policy/evaluator.cpp` | `PrecedenceIsIndependentOfOrder` |
| M1-06 | `src/policy/evaluator.cpp` | `ApprovalOverridesAllowButMissingGrantOverridesApproval` |
| M1-07 | `src/policy/evaluator.cpp` | `ApprovalOverridesAllowButMissingGrantOverridesApproval` |
| M1-08 | `src/policy/registry.cpp`, `src/policy/evaluator.cpp` | `MatchesExactPrincipalToolAndResource` |
| M1-09 | `src/policy/evaluator.cpp` | `PolicyEvaluator` reason assertions |
| M1-10 | `src/policy/evaluator.cpp` | `PolicyProperties` reordered rules and resources |
| M1-11 | `src/policy/snapshot.cpp`, `src/policy/evaluator.cpp` | `PolicyConcurrency.SharedSnapshotSupportsConcurrentReads` under TSan |
| M1-12 | `tests/policy_properties_test.cpp` | `SeededMultiToolReferenceAndMetamorphicInvariants` |
| M1-13 | `.github/workflows/foundation.yml` | Debug, ASan-UBSan and TSan jobs |
| M1-14 | `tests/foundation_test.cpp` | `FoundationBuild` tests |
| M1-15 | `include/agentguard/policy.hpp` | Library API contains no execution or authentication |
| M1-16 | `README.md`, `examples/policy.json`, `docs/` | API guide and reproducible CTest commands |

The property test uses seeds `0xA61E2027` and `0x5EED2027` for 300 cases each. It covers three tools, two issuers, two subjects and both resource types. Its reference model uses sets of resource IDs. The concurrency test uses 8 threads, each evaluating three requests 2000 times, for 48,000 evaluations. These tests cover selected inputs and schedules, not exhaustive fuzzing or a proof of thread safety.

## M2A traceability

| Criterion | Implementation | Evidence |
| --- | --- | --- |
| M2A-01 | `src/gateway/authentication.cpp` | `GatewayAuthentication.MapsOnlyRegisteredCredentials` |
| M2A-02 | `src/gateway/request_parser.cpp` | `GatewayRequest.RejectsMalformedAndInjectedFieldsWithoutDispatch`, `EnforcesDocumentAndContentBoundaries` |
| M2A-03 | `src/gateway/request_parser.cpp` | Injection tests and `GatewayDispatch.OnlyAuthorizedExactOperationsReachExecutor` |
| M2A-04 | `src/gateway/gateway.cpp` | `GatewayDispatch.OnlyAuthorizedExactOperationsReachExecutor` |
| M2A-05 | `src/gateway/gateway.cpp` | `GatewayDispatch.OnlyAuthorizedExactOperationsReachExecutor`, M1 suite |
| M2A-06 | `src/gateway/gateway.cpp` | `GatewayDispatch.OnlyAuthorizedExactOperationsReachExecutor` |
| M2A-07 | `src/gateway/gateway.cpp` | `GatewayDispatch.OnlyAuthorizedExactOperationsReachExecutor` |
| M2A-08 | `src/gateway/gateway.cpp` | `GatewayDispatch.OnlyAuthorizedExactOperationsReachExecutor` |
| M2A-09 | `src/gateway/request_parser.cpp` | `GatewayRequest.RejectsUnsupportedRegisteredTools` |
| M2A-10 | `src/gateway/gateway.cpp` | `GatewayRequest.RejectsMalformedAndInjectedFieldsWithoutDispatch`, `GatewayDispatch.OnlyAuthorizedExactOperationsReachExecutor` |
| M2A-11 | `src/gateway/gateway.cpp` | `GatewayDispatch.FailuresAreNotSuccessAndNeverRetried` |
| M2A-12 | `src/gateway/authentication.cpp`, `src/gateway/gateway.cpp` | `GatewayAuthentication.RejectsAmbiguousAndInvalidRegistrations`, `GatewayDispatch.InvalidInitializationAndPreDispatchExceptionFailClosed` |
| M2A-13 | `src/gateway/` | `GatewayConcurrency.SharedGatewayKeepsIdentityAndOperationsIsolated` under TSan |
| M2A-14 | `tests/` | `FoundationBuild`, `PolicyParser`, `PolicyEvaluator`, `PolicyProperties`, `PolicyConcurrency` |
| M2A-15 | `.github/workflows/foundation.yml` | Debug, ASan-UBSan and TSan jobs on the submitted commit |
| M2A-16 | `docs/gateway-core.md`, `docs/learning-guide.md` | `GatewayDispatch.OnlyAuthorizedExactOperationsReachExecutor` verbose output |
| M2A-17 | `include/agentguard/gateway.hpp`, `src/gateway/` | Typed in-process interface and source review |

The gateway concurrency test uses 8 threads and 100 iterations per thread. Each iteration submits 8 requests, including 3 authorized requests. It checks 6,400 outcomes and 2,400 recorded invocations. Each thread writes to its own authorized document with a unique deterministic payload per iteration. The test checks every expected document/payload pair exactly once and rejects duplicates and unexpected pairs. TSan covers the exercised schedules only. The recording executor has no filesystem access.

The F1 lifecycle regression is checked at compile time in `tests/gateway_dispatch_test.cpp` using copy/move construction and assignment traits. The existing initialization test checks null dependency rejection. F2 is covered by `GatewayConcurrency.SharedGatewayKeepsIdentityAndOperationsIsolated`.

## M2B traceability

All tests below are in `tests/filesystem_executor_test.cpp`. The implementation
is in `src/filesystem/executor.cpp` and the host API in
`include/agentguard/filesystem_executor.hpp`. Tests use native Linux temporary
directories and run in each CI configuration. The original 29 tests remain.

| Requirement | Test or evidence |
| --- | --- |
| Authorized read and replacement | `AuthorizedAndRejectedOperationsPreserveFiles` |
| Explicit/default denial, approval, credentials, cross-principal | `AuthorizedAndRejectedOperationsPreserveFiles` |
| Unregistered IDs and path syntax | `RejectsUnregisteredAndPathSyntax` |
| Symlinks and hard links | `RejectsSymbolicAndHardLinksWithoutChangingTargets` |
| Directories, FIFO, socket and missing files | `RejectsSpecialFilesAndMissingDocumentsWithoutBlocking` |
| Directory permissions, mapping aliases and invalid files | `RejectsInvalidInitializationAndAliases` |
| Size, UTF-8, NUL and identifier bounds | `EnforcesContentAndIdentifierBoundaries` |
| Descriptor lifetime and ordinary failure cleanup | `CleansDescriptorsAndTemporaryFilesOnOrdinaryFailures` |
| Concurrent complete versions and document association | `ConcurrentOperationsObserveCompleteAssociatedContents` |
| Uncertain outcomes and no retries | Gateway `FailuresAreNotSuccessAndNeverRetried`; executor conservatively marks rename/sync failures uncertain |
| Demo and boundary assumptions | `examples/filesystem_demo.cpp`, [storage contract](filesystem-executor.md) |
| Preservation of M0–M2A | Existing 29 tests in the complete CTest suite |
| Hosted security checks | [CI workflow](../.github/workflows/foundation.yml) requires filesystem test discovery and runs the full suite |

The concurrency test uses three writers and three readers, with a barrier
before work. Two writers share one document and the third writes a second
document. Each read must match a complete permitted version. The test exercises
selected schedules. Permission failure before temporary creation is tested
under a non-root user. Post-rename sync failure and power-loss recovery have
not been fault-injected or crash-tested.

## M2C closure

M2C was independently approved at
`7f337d1152908c4a0f0f0dc9091495f54be22321`.
The [hosted isolation run](https://github.com/ayushrr-69/AgentGuard/actions/runs/51658519126)
passed Debug, ASan/UBSan and TSan with 63/63 tests each and completed
cross-UID provisioning, isolation checks and cleanup. The
[ordinary CI run](https://github.com/ayushrr-69/AgentGuard/actions/runs/51657861415)
also passed all three suites. See [closure evidence](m2c-provisioning-review.md)
for the tested boundary and remaining limitations.
