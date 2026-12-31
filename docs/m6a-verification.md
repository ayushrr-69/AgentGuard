# M6A foundation verification

Candidate scope is the typed read library and design preflight. The HTTP
service, authentication implementation and frontend are future work.

| Acceptance | Evidence |
| --- | --- |
| Server-selected permissions and unavailable versus empty | `ManagementRead.PermissionsAndMissingDatabaseFailClosed` |
| Bounded filters, cursor validation, append-stable ordering | `ManagementRead.BoundedSnapshotPagination` |
| Read-only access and payload exclusion | `ManagementRead.ReadsDoNotModifyDatabaseOrExposePayloads` |
| Reject incompatible schema and malformed rows | `ManagementRead.RejectsIncompatibleSchemaAndMalformedRows` |
| Concurrent append does not advance the captured upper bound | `ManagementRead.ConcurrentAppendDoesNotChangeCapturedUpper` |
| Require acknowledged runtime policy | `ManagementRead.PolicyRequiresAcknowledgedRuntimeSnapshot` |
| Reject unsupported journal mode | `ManagementRead.RejectsUnsupportedJournalMode` |

The fixtures use private synthetic temporary directories. Query results contain
only typed fields. Global permissions must be set by a trusted server, never
by a browser. Read-only connections do not initialize or migrate storage.
The supported deployment uses the durable store's rollback journal. The
reader rejects other modes, but SQLite may inspect or create WAL sidecars
while opening an unsupported database. Keep the database in a trusted
directory and enforce the journal contract before deployment.

## Local runs

All three existing native build directories were rebuilt using
`cmake --build /home/ayush/agentguard-build/<profile> --parallel 2`.
The following CTest commands exited 0

```bash
ctest --test-dir /home/ayush/agentguard-build/debug --output-on-failure -j 2
env ASAN_OPTIONS=halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
  ctest --test-dir /home/ayush/agentguard-build/asan --output-on-failure -j 2
env TSAN_OPTIONS=halt_on_error=1:exitcode=66 setarch "$(uname -m)" -R \
  ctest --test-dir /home/ayush/agentguard-build/tsan --output-on-failure -j 2
```

Debug, ASan/UBSan and TSan each passed 252/252, including the 245 baseline
entries. Elapsed CTest times were 15.41 s, 30.66 s and 54.79 s respectively.
Logs are in the native build directory as `m6a-final-{debug,asan,tsan}.log`.
The process-local TSan workaround does not alter system settings.

The [historical intermittent concurrency failure](verification.md) remains
unexplained. Passing this run does not establish its cause. No hosted
privileged workflow was dispatched. No frontend dependencies were installed.
See the [security design](m6a-management-security.md) and
[dependency preflight](m6a-dependency-preflight.md) for remaining gates.

## Read foundation corrections

| Finding | Evidence |
| --- | --- |
| F1 exact v5 constraints and indexes | `ManagementRead.RejectsMissingConstraintsAndIndexes` |
| F1 validate lookahead before continuation | `ManagementRead.ValidatesLookaheadBeforeReturningPage` |
| F2 durable identifier rules and boundaries | `ManagementRead.UsesDurableCanonicalIdentifiers` |
| F3 four states at capacity | `ManagementRead.CountsAllStatesAtMaximumLedgerCapacity` |
| F4 real API records, permissions, truncation, expired pending and unchanged bytes | `ManagementRead.ProjectsRealApprovalAndBudgetRecordsWithoutMutation` |

All profiles were rebuilt with
`cmake --build /home/ayush/agentguard-build/<profile> --parallel 2`.
The CTest commands above returned 0 with 257/257 in Debug, ASan/UBSan and
TSan. Elapsed times were 15.65 s, 31.51 s and 55.36 s. No retries or timeout
changes were used. Logs are in
`/home/ayush/agentguard-build/m6a-correction-{debug,asan,tsan}.log`.
Incompatible sanitizer configuration returned 1 with
`ASan/UBSan and TSan cannot be enabled together`.

### Capacity reproduction

Run `python3 -B scripts/m6a_capacity_repro.py` from the repository.
The script uses the shared DDL and indexes with 10,000 synthetic rows in
memory. On WSL SQLite 3.37.2 the original 1,000-callback limit interrupted
at callback 1,001. With a limit of 10,000, the query completed at 1,200
callbacks and returned 2,500 for each state. The callback interval is
100 SQLite instructions. Other versions and query plans may differ.
The reader checks the row bound before using the larger query budget.
