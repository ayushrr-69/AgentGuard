# M2C final correction review

Checkpoint C remains paused. No privileged commands, account creation,
hosted dispatch, commit or push were performed. M3 remains unstarted.

## Correction traceability

| Finding | Correction | Verification evidence |
| --- | --- | --- |
| R1 | The fixture is a root-owned, client-group 0440 copy of the generated peer credential in a root-owned 0711 directory. Normal credential ownership checks remain in force. A fixed-path opt-in client mode validates the fixture. | The hosted verifier requires a successful peer request with the fixture before requiring authentication rejection for the same fixture under the client UID. It also checks write, chmod and unlink denial. This cross-UID proof is proposed and has not run. |
| R2 | The explicit debug, asan or tsan profile is recorded in the manifest and checked at verification. The common target wrapper applies process-local setarch to TSan binaries including credential generation. | Unprivileged profile and mocked credential-generation tests passed. |
| R3 | Child environments are allowlisted. Sanitizer options halt on findings. Unexpected stderr or exit codes fail, including expected-denial subprocesses. Only bounded, redacted sanitizer lines are reported. | Synthetic subprocess failure and diagnostic redaction tests passed. |
| R4 | Server stdin is /dev/null. Readiness uses a monotonic deadline and bounded reads. Shutdown terminates, waits and kills on timeout. | Partial message, EOF, invalid readiness and subprocess failure tests passed. |

## Hosted integration

The complete workflow is `.github/workflows/m2c-isolation.yml` and its
unprivileged orchestration and literal privileged bootstrap are in
`scripts/m2c_hosted.sh`. The existing foundation workflow is unchanged.
The new workflow is manual only, checks the repository, master ref,
authorization input and reviewed SHA, and requests contents: read.
Each of the three profiles builds as the runner user in native storage.
The owner must configure the m2c-privileged environment with required
reviewers and a master deployment restriction before use. Its name alone
does not enforce approval. A reviewed commit must exist before dispatch.
No hosted job results are available.

The staged source hashes come from the reviewed Git commit. Build artifact
hashes identify the bytes produced by that build. These checks do not prove
the safety of the source, dependencies or binaries. Review build provenance
and the bootstrap before authorization. Only system Python runs as root
until verified project code is staged. Project executables run after
dropping privileges. The process launcher checks actual IDs, groups,
capability sets and no-new-privileges.

## Cleanup evidence

The workflow installs an EXIT trap after staging. Following successful
provisioning, it invokes the verified setup script's cleanup operation even
when verification fails. Cleanup requires a ready manifest, matching
identities, no synthetic processes and exact recorded entries. It freezes
recorded synthetic directories, removes entries through descriptors,
validates accounts again, and removes the recorded accounts and private
groups. The trap then checks account and directory absence and invokes the
verified stage remover. A failure makes the job fail. Partial provisioning
and ambiguous cleanup are preserved for inspection on the disposable host.
The unprivileged tests cover refusal for changed identities, running
processes, unexpected entries and interrupted manifests. Actual cleanup
has not been executed or demonstrated on a privileged host.

## Local verification

WSL Ubuntu-22.04 ran as the non-root user ayush. Python AST validation
of five files and `bash -n scripts/m2c_hosted.sh` exited 0.
For each profile the following commands exited 0, with A and T set
to OFF/OFF, ON/OFF and OFF/ON respectively.

    cmake -S . -B "$build" -DCMAKE_BUILD_TYPE=Debug -DAGENTGUARD_ASAN_UBSAN="$A" -DAGENTGUARD_TSAN="$T"
    cmake --build "$build" --parallel 3
    ctest --test-dir "$build" --output-on-failure --no-tests=error

Here `build` was `/home/ayush/agentguard-build/{debug,asan,tsan}`.
CTest used an empty environment with PATH, LANG, LC_ALL and the
sanitizer options below explicitly supplied. TSan prefixed CTest with
`setarch "$(uname -m)" -R` for process-local ASLR handling.

    ASAN_OPTIONS=halt_on_error=1:abort_on_error=1:detect_leaks=1
    UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
    TSAN_OPTIONS=halt_on_error=1:exitcode=66

| Profile | Configure | Build | CTest |
| --- | --- | --- | --- |
| Debug | 0 | 0 | 63/63, exit 0 |
| ASan/UBSan | 0 | 0 | 63/63, exit 0 |
| TSan | 0 | 0 | 63/63, exit 0 |

All 55 prior tests remain. Eight added tests are
`ProvisioningValidation.partial_readiness_times_out`,
`readiness_eof_and_invalid_message`, `subprocess_failure_and_sanitizer`,
`diagnostics_redact_credentials`, `profile_environment_and_wrapper`,
`credential_generation_uses_profile`,
`cleanup_refuses_changed_identity_before_mutation` and
`cleanup_refuses_running_process_before_mutation` under the same prefix.
Git diff whitespace checks passed, including untracked source checks.
The credential signature scan found no matches. It is a pattern scan,
not proof that all secrets are absent.

## Limitations

Real cross-UID provisioning, runtime capability checks, sanitizer startup
and cleanup remain unverified on a hosted runner. UID separation does not
provide general network, filesystem or syscall confinement. Root, the
kernel, system utilities and the reviewed build are trusted. An authorized
identity can replay its own credential. Linux account creation is not
transactional. Interrupted or ambiguous resources require manual review.
No global ASLR or kernel settings were changed.

## Complete source change set in the working tree

The following files include the earlier uncommitted M2C work. The ZIP's
SHA256SUMS records the exact bytes of each file.

    .github/workflows/m2c-isolation.yml
    CMakeLists.txt
    docs/local-transport.md
    docs/m2c-provisioning-review.md
    include/agentguard/local_transport.hpp
    scripts/m2c_common.py
    scripts/m2c_hosted.sh
    scripts/m2c_setup.py
    scripts/m2c_stage.py
    scripts/m2c_verify.py
    src/local/client_main.cpp
    src/local/internal.hpp
    src/local/protocol.cpp
    src/local/server_main.cpp
    src/local/socket.cpp
    tests/local_transport_test.cpp
    tests/provisioning_test.py
