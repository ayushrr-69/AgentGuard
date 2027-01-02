# Verification strategy

## M6A dashboard candidate

The [dashboard guide](m6a-dashboard.md) covers the synthetic build, local
HTTPS demonstration and browser authorization checkpoint. The integrated
backend baseline is
[21412b0](https://github.com/ayushrr-69/AgentGuard/commit/21412b0381f34f0c2b4dfce906bf0b04b4435e5f).
[Ordinary CI](https://github.com/ayushrr-69/AgentGuard/actions/runs/52958636832)
passed 279/279 in Debug, ASan/UBSan and TSan for that commit.

| Requirement | Verification |
| --- | --- |
| Session lifecycle and CSRF | `dashboard/tests/auth.test.mjs`, `ManagementHTTPS.*` |
| Bounded API and typed responses | `dashboard/tests/api.test.mjs` |
| Safe text and distinct states | `dashboard/tests/views.test.mjs` |
| Embedded assets and path rejection | `ManagementDashboard.EmbeddedAssets` |
| Build-time symlink and input rejection | `ManagementDashboard.AssetValidation` |
| No execution linkage | `ManagementBoundary.NoExecutionSymbols` |
| Keyboard and accessibility | Prepared Playwright tests, browser authorization pending |

The browser tests have not been run. Local synthetic HTTPS verification does
not establish production enrollment or cross-UID management deployment.

The dashboard-enabled native WSL builds passed 281/281 CTest entries in
Debug (225.98 s), ASan/UBSan (298.23 s) and TSan (362.58 s). All three
configure, build and test commands exited 0. TSan used process-local
`setarch "$(uname -m)" -R`. Enabling both sanitizer modes was rejected
with CMake exit 1. TypeScript application and browser-test checks, 11
deterministic frontend tests and the Vite production build exited 0.
The synthetic HTTPS smoke test verified login, restoration, rotation,
ledger reads and logout. No browser binary was installed or run.

### Focused dashboard corrections

The [dashboard guide](m6a-dashboard.md#focused-correction-verification) records
the session generation, bounded audit history, freshness clock and hosted
dashboard build gates. The final native dashboard builds passed 281/281
CTest entries in Debug, ASan/UBSan and TSan. The deterministic frontend suite
passed 16/16. Both TypeScript checks and the Vite build passed. The HTTPS smoke
and the private browser fixture cleanup and ledger hash check passed.
Playwright discovered seven mock tests and three HTTPS integration tests.
Browser execution remains subject to separate authorization.

## M3D acceptance traceability

| Requirement | Evidence |
| --- | --- |
| Strict input and protected transport | `DurableValidation.*`, `DurableTransport.*` |
| Approval, policy and data controls | `DurableApproval.*`, `DurableFlow.*` |
| Atomic authorization and outcome | `DurableAtomicity.*`, `DurableSettlement.*` |
| Crash boundaries and exclusive recovery | `DurableRecovery.*` |
| Concurrent claims and distinct payloads | `DurableConcurrency.*` |
| Migration and malformed records | `DurableStorage.*` and `Storage.*` |

The crash test signals only its own child at synchronized checkpoints and
checks SIGKILL, file contents, durable state, replay and budget holds.
Historical M2C cross-UID evidence applies to the earlier server only.
Separate M3D hosted evidence is recorded in [M3 closure](#m3-closure).

Local non-root Ubuntu 22.04 WSL verification used the existing native
`/home/ayush/agentguard-build/{debug,asan,tsan}` directories. All three
configure and build commands exited 0. Each CTest run passed 164/164 with
exit 0, including all 141 baseline tests. The incompatible sanitizer
configuration was rejected. The synthetic `durable_demo` exited 0.
The ASan/UBSan run used halt-on-error, and TSan used halt-on-error with
process-local `setarch -R`. See the [gateway guide](m3-durable-gateway.md)
for the execution boundary. Hosted results are recorded in the review report.

### Focused M3D corrections

| Finding | Regression evidence |
| --- | --- |
| Database placement and ownership | `OperationalServer.invalid_location`, `invalid_existing_migration`, `exclusive_start` |
| Strict configuration | `OperationalServer.invalid_limits`, `invalid_entries`, `missing_configuration` |
| Data controls before approval | `DurableFlow.DisallowedApprovalDoesNotCreateBindingsOrReservations` |
| Decision audit | `DurableAudit.*` |
| Operational server lifecycle | `OperationalServer.valid_start_restart`, `legacy_rejected` |

These server tests use one non-root UID. Separate hosted cross-UID evidence
appears in [M3 closure](#m3-closure).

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

## M3A traceability

| Acceptance | Evidence |
| --- | --- |
| Initialize and reopen | `Storage.InitializesAndPersistsAcrossReopen` |
| Reject foreign, future and altered schemas | `Storage.RejectsForeignAndUnsupportedSchemas`, `Storage.RejectsAlteredSchema` |
| Atomic commit and rollback | `Storage.RollbackAndCommitAreAtomic` |
| Bounded inputs and typed events | `Storage.InvalidInputsPoisonTransaction`, `Storage.AuditRejectsSecretsAndInvalidTransitions`, `Storage.BoundedAuditPagesAndTypedOutcomes` |
| Audit field exclusion | `Storage.AuditSchemaExcludesFreeTextAndSecrets` |
| Fail closed on required audit error | `Storage.AuditFailureRollsBackStateEvenIfCaught` |
| Storage and contention failures | `Storage.ReportsOpenFailureWithoutCreatingParent`, `Storage.LockContentionFailsWithinBound` |
| Concurrent writes | `Storage.ConcurrentTransactionsSerializeAndPersist` |

See [storage design](m3-storage.md) and [M3 plan](m3-plan.md).
The system SQLite library is not sanitizer-instrumented. Tests exercise
selected schedules and failures. Power-loss durability and external
execution recovery remain untested.

### M3A local results

The final Debug, ASan/UBSan and TSan runs each passed 75/75 tests,
including the original 63 and 12 storage tests. Configure, build and CTest
exited 0 for each profile. WSL ran as the non-root user with native build
directories under `/home/ayush/agentguard-build`. CMake 3.22.1,
GCC 11.4.0 and SQLite 3.37.2 were used. The matching SQLite development
package was extracted into the native build area.

The commands used `$build` for each profile and `$asan` and `$tsan`
for OFF/OFF, ON/OFF and OFF/ON respectively.

```bash
cmake -S . -B "$build" -DCMAKE_BUILD_TYPE=Debug \
  -DAGENTGUARD_ASAN_UBSAN="$asan" -DAGENTGUARD_TSAN="$tsan" \
  -DSQLite3_INCLUDE_DIR=/home/ayush/agentguard-build/sqlite-deps/extracted/usr/include \
  -DSQLite3_LIBRARY=/usr/lib/x86_64-linux-gnu/libsqlite3.so.0
cmake --build "$build" --parallel 3
env -i PATH=/usr/bin:/bin LANG=C LC_ALL=C \
  ASAN_OPTIONS=halt_on_error=1:abort_on_error=1:detect_leaks=1 \
  UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 TSAN_OPTIONS=halt_on_error=1:exitcode=66 \
  ctest --test-dir "$build" --output-on-failure --no-tests=error
```

TSan additionally prefixed CTest with `setarch "$(uname -m)" -R` inside
the sanitized environment. An earlier TSan run exited 8 with nine mutex
unlock warnings on the timed-mutex path. The store now uses ordinary
mutex try-locks with a monotonic deadline. All final runs passed.
The synthetic storage demo exited 0 after reopening the database.
The [ordinary CI workflow](../.github/workflows/foundation.yml) installs
and records SQLite packages and requires storage test discovery.

### M3A focused corrections

| Finding | Regression evidence |
| --- | --- |
| F1 | `Storage.AuditCursorTraversesAppendsWithoutGaps` reads 190 matching events with interleaved correlations and appends between pages. It checks cursor bounds and strict sequence ordering. |
| F2 | `Storage.CommitBusyRollsBackWithoutRetry` holds a separate reader lock through commit, checks SQLITE_BUSY and COMMIT_UNCERTAIN, then inspects durable state on another connection. `Storage.MultipleStoresSerializeIndependentWriters` exercises three independent connections. |
| F3 | `Storage.ExtractsEmptyAndBinaryBlobsAndRejectsWrongTypes` and `Storage.RejectsMalformedStoredAuditFields` exercise synthetic malformed values. Allocation failure is handled but not fault-injected. |
| F4 | `Storage.FixtureDirectoryIsPrivate` checks Linux permissions. Fixtures create new private directories without changing existing directories. |

All 75 previous tests remain. The final local Debug, ASan/UBSan and TSan
configurations each passed 81/81 tests. Configure, build and CTest exited
0 for every profile. The commands and environment are the same as in the
M3A local results above. TSan used process-local setarch. The Windows
directory ACL path has not been verified in WSL.

## M3B approval verification

The `Approval` tests cover lifecycle, trusted authority, self-approval,
binding substitutions, expiry, clock rollback, deny precedence, scoped
replay IDs, limits, concurrent claims, audit failure, uncertain commit
and v1 migration. The commit-uncertainty test holds a separate SQLite
reader through commit, then inspects the rolled-back state. Migration
failure uses a synthetic invalid v1 audit row and checks that version
and data remain unchanged. See [durable approvals](m3-approvals.md)
for the security boundary and demonstration.

The local non-root Ubuntu 22.04 Debug, ASan/UBSan and TSan runs each
passed 102/102 tests, including the 81 existing tests and 21 new approval
tests. Configure, build and CTest each exited 0. TSan used process-local
`setarch "$(uname -m)" -R`. The synthetic approval demo exited 0.
Build and test commands follow the M3A section above. The ordinary hosted
run is recorded in the M3B review report.

| Acceptance | Evidence |
| --- | --- |
| Lifecycle and authority | `Approval.LifecyclePersistsClaimAndRejectsReplay`, `RequiresTrustedHumanAndRejectsSelfApproval`, `AuthorityReceivesExactApprovalAndDecision`, `RejectionIsTerminal` |
| Time and binding | `ExpiryIsExclusiveAndClockRollbackFailsClosed`, `PendingExpiresAtDecision`, `BindsEveryActionField`, `CanonicalArgumentsAreOrderedAndUnambiguous`, `RejectsStaleSnapshotAndAcceptsCanonicalVersionIdentifiers` |
| Policy and replay | `ExplicitDenyCannotBeOverridden`, `RequestIdsAreScopedAndConflictsRetained` |
| Atomicity | `ConcurrentConsumptionOneStore`, `ConcurrentConsumptionIndependentStores`, `AuditFailureRollsBackClaimAndConsumption`, `CommitUncertainDoesNotRetryOrPersistPartialClaim` |
| Migration and limits | `MigratesV1WithoutLosingStateOrAudit`, `FailedMigrationLeavesOriginalDatabaseIntact`, `CapacityExhaustionNeverEvictsReplayRecords`, `RejectsInvalidAndOversizedInputsWithoutTruncation`, `AcceptsBoundaryContentAndRequestId` |
| Data exclusion | `AuditAndApprovalRowsContainNoPlaintextPayloadOrProof` |

### M3B focused corrections

| Finding | Evidence |
| --- | --- |
| F1 | `Approval.PendingConsumptionAndRepeatedDecisionPersistExpiration`, `UnauthorizedAndMismatchedCallsCannotExpireRecords`, `DenyPrecedenceStillPersistsObservedExpiration` |
| F2 | `Approval.MigratesLargeV1WithExactSequencesAndReopens`, `LateMigrationFailureRollsBackAllBatches`, `OversizedDatabaseIsRejectedBeforeMigration` |
| F3 | `Approval.MalformedPersistedRecordsCannotClaim` exercises invalid integer states, reviewer identities and replay links using synthetic SQL. |
| F4 | `Approval.DocumentReadBindsExactResourceAndArguments`, `SyntheticEmailSchemaBindsRecipientBodyAndIdentity` |

The corrections preserve the 102 prior tests and add nine tests. All
111 tests passed locally in Debug, ASan/UBSan and TSan. Configure,
build and CTest exited 0 for each profile. TSan used process-local
`setarch -R`. Hosted results are linked in the correction report.

## M3C verification

See the [budget design and acceptance table](m3-budgets.md#acceptance-evidence)
for the individual tests. The `Budget` suite covers atomic authorization,
settlement and reconciliation, data controls, migration and concurrency.
The final Debug, ASan/UBSan and TSan runs each passed 134/134 tests,
including all 111 previous tests. Configure, build and CTest exited 0.
The incompatible sanitizer configuration was rejected. TSan used the
process-local `setarch -R` workaround. The synthetic budget demo exited 0.
The hosted run is linked in the M3C review report.

An initial Debug run failed one existing migration assertion that still
expected schema v2. The assertion now checks v3 after the supported
v1-to-v2-to-v3 migration. No test was removed.

### M3C focused corrections

| Finding | Evidence |
| --- | --- |
| F1 | `Budget.InRangeInconsistentBalancesRejectReservationAndSettlementAfterReopen`, `HealthyLedgerCountsSuccessUncertainAndNoEffect`, `FullValidLedgerMigratesIndexesAndValidatesAtCapacity` |
| F2 | `Budget.MigrationRejectsEventsInvalidInTheirSourceVersion`, `MigrationRejectsNonpositiveSequenceAndInvalidAuditFields`, existing large v1 migration tests |
| F3 | `Budget.SettlementCommitBusyRollsBackAndRequiresExplicitRetry`, `ReconciliationCommitBusyRetainsUncertainHold` |

The contention tests hold an independent SQLite reader through commit,
inspect the rolled-back state and audit, then explicitly retry.

All 134 previous tests remain. The final Debug, ASan/UBSan and TSan
local suites passed 141/141. Configure, build and CTest exited 0 for
each profile. TSan used process-local `setarch -R`. Incompatible sanitizer
configuration exited 1 as expected, and the synthetic budget demo exited 0.
The hosted run is linked in the M3C correction report.

## M3 closure

Independent review approved [f287e19930c09d74e1471eb939131dd21c9b4b36](https://github.com/ayushrr-69/AgentGuard/commit/f287e19930c09d74e1471eb939131dd21c9b4b36).
[Ordinary CI run 17](https://github.com/ayushrr-69/AgentGuard/actions/runs/52238072249)
passed 188/188 in Debug, ASan/UBSan and TSan, including incompatible
sanitizer rejection. [Hosted isolation run](https://github.com/ayushrr-69/AgentGuard/actions/runs/52238931246)
passed all three configurations. The reviewed logs establish identity and
capability restrictions, selected direct-access denials, durable accounting,
restart, journal protection and cleanup on disposable runners. These results
do not establish general OS or network confinement.

## M4A verification

The nine `SyntheticOrchestration.*` tests use a same-UID protected socket
and the durable gateway with synthetic documents. They cover successful
operations, denial, approval, replay, budget, invalid proposals, credentials,
uncertain execution and transport failure. See the
[traceability table](m4-orchestration.md#test-traceability).
The 188 baseline tests plus these nine passed locally in Debug, ASan/UBSan
and TSan. The incompatible sanitizer configuration was rejected. These
checks do not validate a real model or the future Ollama adapter.

### M4A focused corrections

Six additional synthetic tests cover final serialized envelope bounds,
pre-connection rejection, instance and lifetime binding, concurrent single
use and literal socket-path withholding. The original 197 tests remain.
The demonstration now checks each expected outcome and fails on a mismatch.

## M4A closure

Independent review approved [b3b3c4e63d38cff1b5d9c417adba7079d25d4950](https://github.com/ayushrr-69/AgentGuard/commit/b3b3c4e63d38cff1b5d9c417adba7079d25d4950).
[Hosted CI run 52243642743](https://github.com/ayushrr-69/AgentGuard/actions/runs/52243642743)
passed 203/203 tests in each of Debug, ASan/UBSan and TSan. These tests use
synthetic proposals and the protected gateway. They do not establish Ollama
compatibility or real-model behavior.

## M4B verification

The [M4B evidence](m4b-ollama.md) records the local real-model demonstration
and runtime provenance. Debug, ASan/UBSan and TSan each passed 209/209
local tests. Ordinary CI uses mock HTTP only.

## M4B closure

Independent review approved [8c19c50bc26e77db86aa7c61f2e216a09e7ff886](https://github.com/ayushrr-69/AgentGuard/commit/8c19c50bc26e77db86aa7c61f2e216a09e7ff886).
[Hosted CI run 52260900377](https://github.com/ayushrr-69/AgentGuard/actions/runs/52260900377)
passed 215/215 in Debug, ASan/UBSan and TSan. The [local evidence](m4b-ollama.md)
records the stable-power real-model run and its limitations. Historical M3D
cross-UID checks cover their provisioned gateway fixture, not the complete
model deployment.

## M4C verification

The [bounded real-model run](m4c-demonstration.md) exercised 7/11 intended
attempts. Four mismatches are retained in the [sanitized evidence](m4c-evidence.jsonl).
No unauthorized execution or unexpected document change was observed.
Deterministic tests cover evidence classification independently of Ollama.
The [focused evidence correction](m4c-demonstration.md#evidence-and-classification)
preserves the original archive and derives a separately validated report.
The `M4CReport.Validation` CTest checks the report validator without inference.

## M4C closure

Independent review accepted [5e0ecbb](https://github.com/ayushrr-69/AgentGuard/commit/5e0ecbb051f9bde917bef0497c4b667ef667a6a6), with [221/221 in each hosted profile](https://github.com/ayushrr-69/AgentGuard/actions/runs/52278268205). The unchanged archive records 7/11 intended scenarios. Raw model responses are unavailable. Historical cross-UID gateway checks do not verify the complete model deployment. Adapter classification consistency is checked by M4CReport.Validation.

## M5A verification

[MCP acceptance traceability](m5-mcp.md) covers synthetic stdio subprocesses
and the protected gateway. The tests do not establish external client
interoperability or complete deployment isolation.

### M5A focused corrections

Metadata validation, separate serialized response bounds and failed-output
handling are covered by the focused tests in [the MCP guide](m5-mcp.md).
The adapter remains modern stdio only and does not fetch metadata URLs or
authenticate clients using their self-reported identity.

## M5A durable-concurrency reliability investigation

The [original ASan/UBSan job](https://github.com/ayushrr-69/AgentGuard/actions/runs/52285699968/job/161696552175)
failed at commit [058231acd604d4ee5905a8dda8fb7b3a88d1efeb](https://github.com/ayushrr-69/AgentGuard/commit/058231acd604d4ee5905a8dda8fb7b3a88d1efeb).
CTest exited 8 with DurableConcurrency.DistinctPayloadsStayAssociatedAndIndependentStoreCanInspect
failing after 357 ms. At tests/durable_test.cpp lines 323–332 the assertions
reported success 0 versus 4, executor calls 0 versus 4, writes empty versus
four doc1 payloads, doc1 not starting with payload, and confirmed dispatch
records 0 versus 4. The original test did not record individual outcomes.
The [retried ASan/UBSan job](https://github.com/ayushrr-69/AgentGuard/actions/runs/52285699968/job/161698683213)
passed 243/243. A retry does not establish the cause.

The fixture starts eight workers at a barrier against one gateway and one
shared Store. A second Store is open for inspection but performs no concurrent
writes in this test. Four requests target allowed doc1 and four target
approval-required doc2. Authentication and policy snapshots are read-only.
The Store serializes transactions with a mutex and BEGIN IMMEDIATE.
The mutex acquisition and SQLite busy timeout are each 250 ms. Transactions
roll back on scope destruction, and commit failures report uncertainty.
The gateway maps unexpected storage errors before dispatch to internal_failure.
Approval admission also uses a transaction. A per-statement SQLite progress
budget bounds VM work. These paths can reject work without dispatch.

No historical per-request result or SQLite error was captured. Lock contention,
scheduling delay, storage failure and other pre-dispatch failures remain
hypotheses. The 357 ms duration alone cannot establish a timeout. The test
uses separate result slots and reads them after joining workers. The added
trusted test hooks record policy evaluation and dispatch checkpoints per worker.
The test now asserts each expected outcome and reports its label and stage mask
on failure. It preserves the original success, payload, effect and ledger
assertions. No production gateway, timeout, retry or locking behavior changed.

On non-root WSL, ASan/UBSan passed 200 bounded repetitions, followed by 60
repetitions with a process-local single-CPU affinity and one bounded CPU
load process. Both runs exited 0. One instrumented ASan sample recorded workers
0,2,4,6 as approval_required with mask 1 and workers 1,3,5,7 as
execution_succeeded with mask 31. Mask bits 1,2,4,8,16 mean policy evaluation,
before authorization commit, after intent commit, after execution and after
outcome commit respectively. No failure was reproduced. The diagnostics
can affect scheduling and do not establish reliability on every host.

## M5A closure

Independent review approved [89b8a14](https://github.com/ayushrr-69/AgentGuard/commit/89b8a14a5eab345134c344023bed02ea579c33c8) after [ordinary CI](https://github.com/ayushrr-69/AgentGuard/actions/runs/52345149454) passed 243/243 in all three profiles. The original [ASan failure](https://github.com/ayushrr-69/AgentGuard/actions/runs/52285699968/job/161696552175), retry and bounded investigation remain recorded above. Its root cause remains unconfirmed.

## M5B verification

The [M5B report](m5b-interoperability.md) records the official SDK 2.0.0
stdio demonstration, [12 scenario results](m5b-evidence.json), pinned
dependencies and advisory findings. Ordinary CTest does not require the SDK.
M5C deployment isolation remains unverified.

The [refreshed environment](m5b-security-refresh.md) uses SDK 2.3.0 and
pip 26.3.1. All 12 scenarios passed, the installed dependency scan returned
zero matches, and local Debug, ASan/UBSan and TSan each passed 244/244.
Historical SDK evidence and advisories remain separately recorded.

## M5B closure

Independent review approved [c8d903a](https://github.com/ayushrr-69/AgentGuard/commit/c8d903a25e3846d3c007cd9a5c80679eeca2e40f).
[Run 52455197724](https://github.com/ayushrr-69/AgentGuard/actions/runs/52455197724)
passed 244/244 in Debug, ASan/UBSan and TSan. The separate local SDK 2.3.0
stdio run passed 12/12 scenarios. The SDK 2.0.0 evidence and advisories
remain historical. M5C integrated cross-UID verification is pending.

## M5 closure

Independent review approved
[6fd0c7c9c42425cc0cf12745edd1a31d59987843](https://github.com/ayushrr-69/AgentGuard/commit/6fd0c7c9c42425cc0cf12745edd1a31d59987843).
[Ordinary CI](https://github.com/ayushrr-69/AgentGuard/actions/runs/52851946689)
and the [authorized hosted isolation run](https://github.com/ayushrr-69/AgentGuard/actions/runs/52914038981)
passed 245/245 in Debug, ASan/UBSan and TSan. The isolation
[Debug](https://github.com/ayushrr-69/AgentGuard/actions/runs/52914038981/job/163818081421),
[ASan/UBSan](https://github.com/ayushrr-69/AgentGuard/actions/runs/52914038981/job/163818081275)
and [TSan](https://github.com/ayushrr-69/AgentGuard/actions/runs/52914038981/job/163818081619)
logs identify the exact commit and report cross-UID checks and cleanup
complete. The SDK was prepared by the non-root runner at
`/var/lib/agentguard-m5c-sdk` using the pinned wheel hashes and pip check.
The synthetic checks exercised credential binding, policy denial, approvals,
budget and replay, filesystem access, lost responses, ledger consistency and
process restrictions. Runtime, account, stage and SDK absence checks passed.
See the [deployment checklist](m5c-deployment-review.md) for the assertions.

The [first](https://github.com/ayushrr-69/AgentGuard/actions/runs/52707663630),
[second](https://github.com/ayushrr-69/AgentGuard/actions/runs/52720051314) and
[third](https://github.com/ayushrr-69/AgentGuard/actions/runs/52824073181)
failed runs remain historical. The [read-only preflight](https://github.com/ayushrr-69/AgentGuard/actions/runs/52849648236)
established the hosted parent permissions. The intermittent durable
concurrency failure documented above and the later TSan failure at
`f118660` remain unexplained. Passing runs do not establish a root cause.
Hosted UID separation covers the tested synthetic configuration. It is not
a general-purpose sandbox or a guarantee for arbitrary deployments.

## M6A browser verification

The authorized private Chromium run passed 9/9 mocked Playwright tests and
4/4 real HTTPS integration tests. Axe checks passed for login and all five
dashboard views at desktop and mobile widths. The HTTPS fixture checked that
the ledger remained unchanged after shutdown. Frontend unit tests passed
17/17, TypeScript validation and the production Vite build passed.

The final embedded production build passed 281/281 CTest entries in Debug,
ASan/UBSan and TSan. TSan used the documented process-local `setarch -R`
workaround. Incompatible sanitizer configuration was rejected with exit
code 1. See [browser provenance and reproduction](m6a-browser-preflight.md)
for the authenticated Ubuntu package hashes, scoped library path, visual
review, earlier failures and cleanup instructions.

## M6A closure

The approved dashboard candidate passed the
[master CI run](https://github.com/ayushrr-69/AgentGuard/actions/runs/53133123260).
See the [closure record](m6a-closure.md) for the review scope and limitations.

## M6B1 publication verification

The [publication contract](m6b1-policy-publication.md) maps the focused
tests to publication, migration and admission requirements. The synthetic
demonstration is `publication_demo` from the Linux build directory.

The final local native builds and full CTest runs exited 0 in Debug,
ASan/UBSan and TSan, with 293/293 in each profile. CTest elapsed times were
362.27s, 504.32s and 645.73s respectively. TSan used process-local
`setarch -R` and `TSAN_OPTIONS=halt_on_error=1`. The sanitizer combination
configure check exited 1 with the expected rejection. The frontend type
checks, 17/17 unit tests and production build passed. The embedded asset
and management no-execution-symbol tests passed in all three suites.

Intermediate builds caught a test fixture compilation error and were
restarted after correction. Earlier verification runs were interrupted
when the immutable insert guard, migration validation and admission fence
were strengthened. The final full runs above include those changes.
The historical intermittent durable-concurrency failure remains unresolved.

## M6B1 correction investigation

Independent review approved
[`c306ca8c50b642de1f99f3ddd38e82f558cfda5b`](https://github.com/ayushrr-69/AgentGuard/commit/c306ca8c50b642de1f99f3ddd38e82f558cfda5b).
The [master integration run](https://github.com/ayushrr-69/AgentGuard/actions/runs/53188581921)
passed 300/300 and 17/17 frontend tests in Debug, ASan/UBSan and TSan.
The Debug job also rejected incompatible sanitizers. All three logs
identified the approved SHA. Historical concurrency failures remain
unexplained. The deterministic contention test establishes fail-closed
behavior and cannot identify the historical cause.

The original [ASan/UBSan failure](https://github.com/ayushrr-69/AgentGuard/actions/runs/53145721039/job/164573341295)
at `1063957ba8d0003ac6d07bc1c7ea4c619bdd4b10` reported workers 1 and 7
as `internal_failure` with stage mask 1. Two of four expected dispatches
completed. The stage mask did not identify a storage error. Earlier
M5A failures remain recorded above. Local lock starvation, SQLite contention,
and host scheduling remain hypotheses.

The focused test ran 50 normal and 20 controlled-contention repetitions in
each of Debug, ASan/UBSan and TSan. All six commands exited 0. The contention
experiment used two CPU-consuming processes, terminated after each run.
Elapsed seconds were Debug 6/2, ASan/UBSan 7/3, and TSan 10/5
for normal/contended respectively. These are bounded observations.
The deterministic held-store test exercises the 250 ms local mutex timeout
and verifies no dispatch. Existing independent-reader commit-busy tests
exercise SQLite contention and uncertain commit handling. Neither establishes
the cause of the original hosted failure.

Trusted diagnostics now distinguish the gateway phase, storage error,
SQLite primary code, local mutex wait, transaction duration and phase elapsed
time. No payload, credential, SQL or path is included. No timeout, retry or
authorization behavior was relaxed.

The final native WSL builds and full CTest suites exited 0. Debug passed
300/300 in 225.68s, ASan/UBSan passed 300/300 in 322.61s, and TSan passed
300/300 in 452.90s. TSan used process-local `setarch -R`; sanitizer
halt-on-error settings were enabled. An incompatible-sanitizer configuration
was rejected with exit 1 and the expected message. The synthetic publication
demo exited 0. Both TypeScript checks, 17/17 frontend tests and the production
Vite build passed using the existing private runtime and dependency tree.
The first frontend command used an incorrect runtime path and exited 1
before running checks. An earlier verification run was interrupted to include
the final concurrent-staging assertion. Its completed Debug suite passed.
No failed test was retried as a substitute for a result.
## M6B2 verification

The [review contract](m6b2-human-approval.md) maps acceptance requirements to
tests. Final native WSL configure, build and CTest commands exited 0.
Debug passed 317/317 in 291.85s, ASan/UBSan passed 317/317 in 383.59s,
and TSan passed 317/317 in 458.51s using process-local `setarch -R`.
Frontend type checks, 17/17 tests and the production build passed.
The synthetic demo exited 0. Incompatible sanitizer configuration exited 1
with the expected rejection.

An initial focused run exposed an audit-reader range check and legacy
migration classification issue. The initial full Debug run was interrupted
after fixture ownership, schema-version expectation and tampered-record
assertion failures. Its output is retained in the native build evidence
directory as `m6b2-investigation/first-debug-fixture-failure.log`.
The fixture now releases its old gateway owner before replacement. The
corrected tests validate schema v7 and the typed storage rejection.
Historical durable-concurrency failures remain unexplained.

## M6B2 focused corrections

The [review contract](m6b2-human-approval.md) maps F1–F4 to regression tests.
The authenticated HTTPS regression reproduced HTTP 400 `invalid_request`
before the audit serializer correction. The corrected test reads both decisions
across pages and with correlation filters. The regression also checks a
session without audit permission. The original failure was caused by the
serializer rejecting the valid schema-v7 audit kind.

The coordinated request-ID mutation test uses a synthetic private database.
The race tests use trusted synchronization points and retain the existing
bounded storage waits. They check durable state, audit counts, accounting and
executor calls. These tests do not establish protection against a hostile
database owner.

Final native WSL verification configured and built all three profiles with
exit 0. Debug passed 327/327 in 59.32s, ASan/UBSan passed 327/327 in 98.29s,
and TSan passed 327/327 in 156.60s with process-local `setarch -R`.
Each CTest invocation exited 0. Incompatible sanitizer configuration exited
1 with the expected rejection. The synthetic review demo exited 0.
Both TypeScript checks, 19 frontend tests and the Vite production build
passed. An initial TypeScript check rejected a possibly undefined lookup;
the lookup was corrected before the final frontend verification.
The HTTPS harness now runs the specific test selected by CTest.
Whitespace validation passed. Added lines had zero matches for the
reviewed private-key and common token patterns. No review ZIP, database,
credential file or build output was added to the index.

## M6B3 synthetic management verification

The [management contract](m6b3-management.md) maps routes to permissions,
transaction behavior and acceptance tests. Native WSL configure and build
exited 0 in all profiles. Full CTest exited 0 with 337/337 in Debug
(63.29s), ASan/UBSan (105.27s) and TSan (164.87s). TSan used process-local
`setarch -R`. No durable-concurrency failure occurred in these runs.
The historical intermittent failure remains unexplained.

Both TypeScript checks, 21/21 frontend tests and the Vite production build
passed. The initial frontend test run failed because a Vite-loaded error
had a different class prototype from the Node test's import. The corrected
test checks the stable error message. The original log remains in the native
verification directory.

The existing private Chromium ran 10/10 mocked browser tests, including
accessibility checks. Real HTTPS verification passed the M6B3 scenario and
three existing session tests. The existing optional screenshot test was
skipped because no output directory was requested for that test. M6B3
screenshots were captured separately at desktop and mobile sizes.
The synthetic fixture checked two decision audits, two policy versions and
zero dispatch and budget effects after shutdown.

The incompatible sanitizer configuration exited 1 with the expected error.
Embedded assets, read-only and synthetic no-execution-symbol checks passed
in CTest. Git whitespace validation and the reviewed credential patterns
passed. Build output and private fixture data remain outside Git.

## M6B3 focused corrections

The original view-local block disappeared on unmount. Browser tests now
hold a response behind a barrier, navigate away, rotate or reload, and
verify the unresolved marker and single submission. The real HTTPS test
commits a decision, drops its response and inspects the durable audit
before acknowledging reconciliation. Malformed success and explicit
uncertainty remain blocked. Typed decoder tests reject coerced enums and
publication results that differ from the confirmed version and digest.
Refreshing status preserves an intentionally empty draft.

The previous existence check accepted a path under a shared directory and
left creation to SQLite. The synthetic service now validates ancestors and
the private native directory, and creates the file with exclusive,
no-follow flags before opening the Store. The two
`ManagementMutations.private_startup` and
`ManagementMutations.exclusive_startup` tests cover existing files,
symlinks, unsafe paths, permissions and competing starts.

Native Debug, ASan/UBSan and TSan configure, build and CTest exited 0.
All three passed 339/339 in 32.91s, 54.33s and 83.68s respectively.
TSan used process-local `setarch -R`.
The original durable-concurrency evidence remains unchanged. The
management contract describes manual reconciliation and the limits of
tab-local markers. No production gateway acknowledgement is implied.

Frontend tests passed 23/23, both TypeScript checks and the Vite build
passed. The private Chromium passed 17/17 mocked tests and four real HTTPS
tests. One optional screenshot capture test was skipped. Accessibility checks
ran in the browser suite. The initial five new browser cases failed because
the mock incorrectly restored an authenticated session before sign-in.
The fixture was corrected and the initial log retained outside the repository.
The synthetic launcher started and stopped on interrupt. The incompatible
sanitizer configure failed with the expected diagnostic. The first rejection
check used an incorrect CMake option and failed earlier on missing SQLite
discovery; the corrected check exercised the intended guard.

## M6B3 Store contention investigation

The [failed ASan job](https://github.com/ayushrr-69/AgentGuard/actions/runs/53275044064/job/164984407860)
at `b660bef8822f4b6ac51ad9e3f8310febdb19cb70` recorded six local
`STORE_BUSY` waiters around 250 ms, SQLite primary code zero and zero
transaction time. One of four authorized writes completed. The independent
Store was inspected after the workers joined. The preserved local failure
excerpt has SHA-256
`1ab4c7a89f47aed17372db326e74af01fa2029e8585a2ed051807f0e7cdbe074`.
The historical evidence does not establish the host scheduling cause.

In a controlled experiment six waiters each made three transactions.
The original polling lock admitted them in orders `000111222333555444`
in Debug, `000111444555333222` in ASan/UBSan and
`000333444111555222` in TSan. Each first waiter could reacquire before
already queued peers. Maximum observed waits were 70.092, 70.278 and
81.787 ms respectively. The original loop also checked its deadline only
after a failed try-lock, allowing a late successful acquisition.

The replacement admits queued waiters in order and removes expired waiters.
The same workload produced `012345012345012345` in all three profiles.
The 250 ms local deadline and separate SQLite busy handling remain unchanged.
The experiment establishes overtaking in the old implementation, not the
precise cause of the hosted failure. Long transaction bodies, SQLite sync
latency and scheduler delays can still cause bounded rejection.

Three regression tests cover held-lock timeout and cleanup, queued repeated
acquisition, and rollback with independent SQLite writer contention.
The existing payload and durable accounting assertions remain in place.
The original C++ steady-clock condition wait produced TSan warnings with
the installed runtime, which lacks a `pthread_cond_clockwait` interceptor.
That failed experiment is retained in the native investigation directory.
Linux now uses a monotonic `pthread_cond_timedwait`. No sanitizer suppression
was added.

Final configure and build exited 0 in all profiles. CTest passed 342/342
in Debug (32.10 s), ASan/UBSan (56.12 s) and TSan (82.08 s).
TSan used process-local `setarch -R`. Three focused runs per profile
and condition passed with exit 0. Each ran the original eight-worker test
and the three contention tests. The contention condition pinned the test
and one CPU-burning process to one allowed CPU.

Maximum observed gateway wait and hold times across the three runs, in ms,
were 34.878 / 7.230 for Debug normal and 71.019 / 13.930 under contention.
ASan/UBSan recorded 48.429 / 8.326 normal and 79.223 / 23.574 under
contention. TSan recorded 68.760 / 12.199 normal and 118.615 / 31.816
under contention. These are separate maxima and need not describe one hold.
Per-run durations, phase totals and outputs are retained in the native
`m6b3-lock-investigation` directory.

Frontend 23/23, both TypeScript checks and the production build passed.
The embedded asset and both no-execution-symbol checks passed. The
synthetic launcher started and stopped on interrupt. Incompatible sanitizer
configuration was rejected as expected.

## M6B3 closure

Independent review approved
[`ca2cfa7`](https://github.com/ayushrr-69/AgentGuard/commit/ca2cfa7530b4089cd8e1eba41719aa6d7f562f84).
The [master integration run](https://github.com/ayushrr-69/AgentGuard/actions/runs/53320115387)
passed 345/345 in Debug, ASan/UBSan and TSan. Each job checked out the
approved SHA. The branch run also passed 23 frontend tests and the transaction
ownership regressions. Historical contention failures and the unresolved hosted
scheduling cause remain recorded below. Bounded passing runs do not guarantee
all future scheduling conditions.

## M6B3 transaction ownership correction

Transaction completion and Store lease release are separate events. Commit
and failed commit record transaction timing at completion. The FIFO lease
remains owned until the transaction scope is destroyed, after associated
statements have been finalized and any required rollback has run. Lease
hold timing includes that remaining lifetime. Internal approval statements
can therefore safely outlive `commit()` within the owning scope.

`StoreContention.CommittedScopeOwnsConnectionThroughStatementCleanup`,
`FailedCommitOwnsConnectionThroughStatementCleanup` and
`AbandonedScopeOwnsConnectionThroughStatementCleanup` capture a synthetic
SQLite connection using a test-only extension hook. Each holds a real prepared
statement, observes a queued contender, finalizes the statement and verifies
the contender cannot acquire until scope destruction. The failed commit uses
an independent rollback-journal reader. The tests check the resulting durable
state and contender progress.

All three configure and build commands exited 0. Complete CTest runs passed
345/345 in Debug (32.69 s), ASan/UBSan (55.39 s) and TSan (83.35 s), each
with exit 0. TSan used process-local `setarch -R`. Incompatible sanitizer
configuration exited 1 with the expected rejection. The three new tests also
passed separately in each profile. The established focused workload ran three
times per profile under normal and one-CPU contention conditions, all 18 runs
exiting 0. Durations ranged from 0.740–0.947 s in Debug, 0.902–1.255 s in
ASan/UBSan and 1.051–1.535 s in TSan. Logs and per-run metrics are in the
native `m6b3-ownership-verification` directory. The frontend 23/23 tests,
both TypeScript checks, production build, embedded asset and no-execution
symbol checks passed. Historical failures remain recorded above. These
bounded runs do not establish the cause of the historical hosted failure.

## M6C1 synthetic lab verification

The approved M6B3 integration [run](https://github.com/ayushrr-69/AgentGuard/actions/runs/53320115387)
passed 345/345 at
[`ca2cfa7`](https://github.com/ayushrr-69/AgentGuard/commit/ca2cfa7530b4089cd8e1eba41719aa6d7f562f84).
The separate documentation closure is
[`480b580`](https://github.com/ayushrr-69/AgentGuard/commit/480b580948dd95a6b8011e78ad4f06054b497334).

Local configure and build exited 0 for Debug, ASan/UBSan and TSan.
CTest passed 346/346 in each profile with exit 0. The exact final Debug
rebuild and suite also exited 0. TSan used process-local `setarch -R`.
Incompatible sanitizer configuration exited 1 with the intended guard.
The 23 frontend tests, both TypeScript checks and production build exited 0.
All 18 mocked browser tests and five HTTPS browser tests passed; one
optional screenshot capture test was skipped. The lab browser test captured
and inspected desktop and mobile screenshots and passed accessibility scans.
Asset and no-execution-symbol checks passed in CTest.

Early development builds failed on a C++ clock-name collision. The first
lab test exposed a fixture transaction held past commit; the fixture scope
was corrected. A subsequent test used a nonempty body for the login-init
request and was corrected. The final full suites passed after these changes.
The historical hosted concurrency failure remains incompletely explained.
M6C1 uses deterministic synthetic proposals and same-UID fixtures.
It does not verify real-model inference or cross-UID deployment.
