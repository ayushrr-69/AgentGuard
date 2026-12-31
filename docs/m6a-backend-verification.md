# M6A backend verification

The approved read foundation remains the source of ledger observations.
The [backend contract](m6a-backend.md) describes the implemented routes,
limits and deployment obligations.

## Acceptance traceability

| Requirement | Evidence |
| --- | --- |
| Independent operator permissions and no overview count disclosure | ManagementHTTPS.permissions_low through permissions_high exercise all 16 combinations |
| Authentication, identity substitution, CSRF, rotation and logout | ManagementHTTPS.auth_boundary |
| Session expiry, absolute lifetime, revocation and bounded capacity | ManagementSecurity.ExpiryRotationAndCursorBinding, SessionCapacityAndRevocation, PreloginCapacityAndExpiry |
| Login rate limit | ManagementHTTPS.rate_and_capacity |
| Session and filter bound cursors, stable pagination | ManagementHTTPS.cursor and ManagementRead.BoundedSnapshotPagination |
| Duplicate JSON and bounded parsing | ManagementSecurity.StrictJsonAndVerifierBounds, ManagementHTTPS.auth_boundary |
| Verified TLS, framing rejection and bounded bodies | ManagementHTTPS.tls_and_framing |
| Slow clients and shutdown | ManagementHTTPS.slow_clients_and_shutdown |
| Read-only ledger, sensitive-data exclusion, unavailable sources | ManagementRead tests and ManagementHTTPS permission and boundary tests |
| No linked writable storage, gateway, executor or transport interfaces | ManagementBoundary.NoExecutionSymbols and management route rejection tests |

The HTTPS tests generate a private synthetic CA/server certificate with the
loopback IP SAN and verify it through the client trust context. No system
trust is changed. The test-only binary accepts a port for fixture isolation.
The production binary always binds to 127.0.0.1:18443.

## Local commands

Configure with `AGENTGUARD_MANAGEMENT=ON` and the approved private prefix
as shown in the backend contract. Build with `cmake --build BUILD --parallel 2`
and run `ctest --test-dir BUILD --output-on-failure --no-tests=error`.
For ASan/UBSan set `AGENTGUARD_ASAN_UBSAN=ON` and
`ASAN_OPTIONS=halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1`.
For TSan set `AGENTGUARD_TSAN=ON` and run
`TSAN_OPTIONS=halt_on_error=1 setarch "$(uname -m)" -R ctest --test-dir BUILD --output-on-failure --no-tests=error`.
The process-local workaround does not change system ASLR.

## Local results

The final linked-boundary revision passed 271/271 tests in each profile.
Debug, ASan/UBSan and TSan configure, build and CTest all exited 0.
The incompatible sanitizer configure exited nonzero with
`ASan/UBSan and TSan cannot be enabled together`. Python AST and Bash syntax
checks exited 0. A credential-pattern scan of the changed implementation
files found zero matches for private keys and common token formats.

Build directories were
`/home/ayush/agentguard-build/m6a-backend-debug-93kWq5`,
`/home/ayush/agentguard-build/m6a-backend-asan-kziACx` and
`/home/ayush/agentguard-build/m6a-backend-tsan-FvJEBP`.
Final CTest logs are named `test-boundary.log` in each directory.
The first configuration needed the existing private SQLite include path.
An initial compilation also exposed API type mismatches, which were fixed
before the complete runs.

## Investigation notes

## Focused backend corrections

The correction revision passed 279/279 locally in Debug, ASan/UBSan and
TSan. All builds and CTest commands exited 0. TSan used process-local
`setarch -R`. Final logs are `test-focused-corrections.log` in the three
build directories above. The incompatible sanitizer configure was rejected.

| Finding | Regression evidence |
| --- | --- |
| F1 | RotationPreservesQuotaAndRevocationBypassesIt, CooldownAndExpiryAreBounded, ManagementHTTPS.quota_and_logout, rate_and_capacity |
| F2 | ManagementHTTPS.restore_and_typed_errors checks fresh cookie-only restoration and concurrent calls |
| F3 | ManagementHTTPS.restore_and_typed_errors, unavailable_classification, complete_framing check codes and bounded observations |
| F4 | ManagementHTTPS.queue_overflow_and_recovery, idle_handshake_header_body_and_shutdown, complete_framing check saturation, recovery, idle clients and framing |

The first focused run exposed a rotation activity timestamp issue in the
clock test. Rotation now updates idle activity while retaining the original
absolute expiry and request window. The corrected full suites passed.
The pinned library bounds individual waits and parsing sizes. Its server
resets the stream maximum timeout after headers, and its public server API
does not establish a total request deadline. Slow-drip traffic remains a
deployment risk. Testing is restricted to controlled synthetic local use.

The initial focused test run had one incorrect test timeline for the
eight-hour expiry boundary. It was corrected and the full suites were run.
An initial binary symbol inspection found that the read library linked the
monolithic writable storage implementation. The read library now links
only policy types and SQLite, and the management executable has a dedicated
symbol regression check. The writable store remains linked only in test
fixtures and existing components. Historical intermittent durable concurrency
failure evidence remains in [verification](verification.md).

The per-I/O timeouts and fixed worker queue do not guarantee an absolute
slow-client deadline. The service has no trusted runtime status bridge,
production enrollment tooling, cross-UID deployment verification or browser
dashboard. These are deployment or later review obligations.
