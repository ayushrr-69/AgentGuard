# M5C deployment verification proposal

Status is independently approved for the reviewed configuration. The
historical failed attempts remain below. See [M5 closure](verification.md#m5-closure).
M3D's historical cross-UID evidence covers its own gateway fixture. M5B's
[SDK evidence](m5b-security-refresh.md) used a same-UID fixture.
Neither establishes integrated M5C isolation.

## Focused correction evidence

The verifier entrypoint now follows `server_process`. A dependency-free AST
regression checks entrypoint ordering across the M5C Python scripts without
running their privileged entrypoints.

The synthetic agent has four budget units. Public retains its separate
two-unit limit and the loss document now permits two writes. The verifier
checks the explicit allow rule and budget headroom before the queued writes,
then checks that headroom remains after the first write. The client closes
the response pipe and submits the two frames once. The verifier requires
exactly one confirmed dispatch, reservation, replay claim and matching
audit events, plus the first document content and no second effect.
Regression checks reject exhausted headroom, duplicate effects and missing
allow rules. This evidence remains a proposed cross-UID check.

Both caller identities now probe every synthetic document, both configuration
files, the database and lock, and all three binaries. The live journal is
checked separately. Root-side metadata checks precede the probes. Binaries
are intentionally readable and executable, while write, rename, replacement
and deletion must fail. Replacement probes use disposable caller-owned files.
The SDK and its interpreter are checked for actual execution, readable
artifacts and non-writable files and ancestors under both identities.
An additional direct request with the client's valid credential targets the
restricted document and must produce a policy denial without execution state
changes. The final ledger expects four denial audit events.

Focused correction files are `scripts/m5c_verify.py`,
`scripts/m5c_setup.py`, `scripts/m5c_client.py`,
`tests/m5c_provisioning_test.py` and this document.
The existing CTest entry contains 13 passing nonprivileged checks.
Debug, ASan/UBSan and TSan each passed 245/245 with exit code 0.
Python, Bash and YAML checks passed. No privileged verification was run.

## Architecture and identities

The SDK and C++ MCP adapter run together as `ag-m5c-client`. They share
the client's UID and are not isolated from each other. The adapter reads the
client's synthetic credential and connects to the protected Unix socket.
The gateway runs as `ag-m5c-server` and owns policy, the document executor,
the SQLite ledger and the socket. `ag-m5c-peer` has its own credential and
is permitted to connect through the client group. Kernel peer identity and
the credential must both match the gateway's configured principal.

The client can invoke the gateway directly with its own credential. Such
requests still undergo the same gateway checks. MCP metadata is untrusted
and cannot select a principal or provide approval authority. A root-owned
synthetic fixture deliberately exposes the peer token to the client for the
wrong-UID test. The peer first uses its own token successfully.

| Resource | Owner and mode | Access |
| --- | --- | --- |
| Runtime root | root, 0755 | Traverse only |
| bin and binaries | root, 0755 / 0555 | Read and execute |
| server, documents, ledger directories | server, 0700 | Server only |
| Server config, documents, database and lock | server, 0600 | Server only |
| Client and peer directories | respective UID, 0700 | Own credential only |
| Credential files | respective UID, 0600 | Own UID only |
| Socket directory | server:client, 2750 | Server writes, client group traverses |
| Fixture directory and stolen token | root, 0711 / root:client, 0440 | Client group can read token |
| Staging directory and scripts | root, 0700 / 0400 | Root only |
| SDK environment | runner-owned, no group/other writes | Installed by runner, readable by test client |

All three accounts are locked, noninteractive, distinct non-root system
accounts with private primary groups. Only the peer has the additional client
group. The launcher clears capabilities and supplementary groups except that
one membership, sets no-new-privileges, and checks actual UID, GID, groups,
capability sets and NoNewPrivs. The verifier checks the live gateway and the
SDK-launched adapter process. Synthetic credentials are generated after
dropping privileges and delivered by pipe. No credential is passed in argv
or printed.

UID separation protects these particular filesystem and socket boundaries.
It does not confine network access, all filesystem paths, processes under
the same UID, or a compromised gateway, runner or root. The runner and its
build output are trusted. The gateway UID owns the database and can alter
its files. This is a synthetic test, not a production deployment recipe.

## Artifact and dependency verification

The proposed workflow builds all binaries as the runner in native Linux
storage. The runner downloads only the 30 official wheels in the reviewed
[manifest](m5b-candidate-wheel-manifest.json), verifies each SHA-256 and
installs offline with the [hash lock](m5b-candidate-requirements.lock).
It checks pip dependency consistency. No SDK import or installation occurs
as root. The SDK client checks its installed version and negotiates
2026-07-28. The SDK environment is writable by the trusted runner, never by
the synthetic identities.

The staging bootstrap verifies source bytes against the reviewed Git commit's
SHA-256 before executing them with isolated system Python. The root stage
copies only bounded, verified source bytes. The installer checks the native
build directory, file type, ownership, permissions, link count and copied
binary hashes before installing root-owned binaries. The hashes establish
identity of the runner's build artifacts. They do not prove the binaries
are safe. Project binaries execute only after privilege dropping.

## Proposed privileged operations

The exact command construction, including the inline hash-checking Python
bootstrap and launcher, is in [m5c_hosted.sh](../scripts/m5c_hosted.sh).
Its inputs are the reviewed commit SHA, profile, runner UID and hashes
computed from that commit and the build. The proposed root invocations are:

```text
cat <reviewed-scripts>/m5c_stage.py | /usr/bin/sudo -n /usr/bin/env -i PATH=/usr/bin:/bin LANG=C LC_ALL=C /usr/bin/python3 -I -S -B -c <hash-checking-bootstrap> <stage-sha> --source <reviewed-scripts> --owner <runner-uid> --stage-sha <stage-sha> --setup-sha <setup-sha> --verify-sha <verify-sha> --common-sha <common-sha> --client-sha <client-code-sha>
/usr/bin/sudo -n /usr/bin/env -i PATH=/usr/bin:/bin LANG=C LC_ALL=C /usr/bin/python3 -I -S -B -c <verified-launcher> <stage>/m5c_setup.py <setup-sha> <common-sha> provision --build <build> --profile <profile> --owner <runner-uid> --server-sha <server-sha> --client-sha <client-sha> --mcp-sha <mcp-sha>
/usr/bin/sudo -n /usr/bin/env -i PATH=/usr/bin:/bin LANG=C LC_ALL=C /usr/bin/python3 -I -S -B -c <verified-launcher> <stage>/m5c_verify.py <verify-sha> <common-sha> --profile <profile>
/usr/bin/sudo -n /usr/bin/env -i PATH=/usr/bin:/bin LANG=C LC_ALL=C /usr/bin/python3 -I -S -B -c <verified-launcher> <stage>/m5c_setup.py <setup-sha> <common-sha> cleanup
/usr/bin/sudo -n /usr/bin/env -i PATH=/usr/bin:/bin LANG=C LC_ALL=C /usr/bin/python3 -I -S -B -c <verified-launcher> <stage>/m5c_stage.py <stage-sha> <common-sha> --remove-stage <stage>
```

The root helper proposes `/usr/sbin/useradd --system --user-group
--no-create-home --shell /usr/sbin/nologin --password ! --comment <tag>`
with `--groups ag-m5c-client` for the peer only. Cleanup uses
`/usr/sbin/userdel <name>` and, if still present and empty,
`/usr/sbin/groupdel <name>`. The helpers invoke `/usr/bin/setpriv` with
explicit UID, GID, groups, capability removal and no-new-privileges before
running system Python checks or project binaries. They use descriptor-relative
filesystem operations for recorded resources. No sudoers, firewall, global
kernel settings or services are changed.

## Verification checklist

| ID | Proposed evidence |
| --- | --- |
| M5C-01 | Account database checks and live process UID, GID, capabilities and NoNewPrivs |
| M5C-02 | SDK discovery and both tools over the C++ stdio adapter |
| M5C-03 | Exact document bytes, action digests, dispatch and reservation bindings, audit and balances |
| M5C-04 | Restricted read and write denied, documents and execution state unchanged |
| M5C-05 | Pending approval bound to the intended action, no dispatch |
| M5C-06 | Budget rejection after public document budget is exhausted |
| M5C-07 | Administrator metadata denied peer access, forged arguments rejected |
| M5C-08 | Peer token works under peer UID and fails under client UID |
| M5C-09 | Both UIDs denied direct access to protected files, lock and live journal |
| M5C-10 | Root-owned executable hashes and permissions checked, write denied |
| M5C-11 | Malformed, duplicate and unsupported requests produce no dispatch |
| M5C-12 | Restart and direct replay of the actual gateway request ID rejected |
| M5C-13 | Lost stdout after a write, queued second write cannot execute |
| M5C-14 | Processes stopped and recorded resources removed, absence checked |

## Failure and cleanup

The root-owned manifest records intent before each creation and records
completed identities and inode metadata. Cleanup requires the ready state,
matching accounts and resource inventory, and no remaining test processes.
It freezes recorded directories, removes only matching entries, and checks
account and group identities before deletion. Unexpected entries, changed
ownership, interrupted provisioning or ambiguous accounts cause refusal.
Linux account creation is not transactional. A failed provision or cleanup
leaves the stage and manifest for manual inspection on the disposable runner.
No automatic recursive deletion or guessing is permitted. Preserve failure
logs without credentials. Discard the hosted runner after inspection.

## Workflow authorization

The [manual workflow](../.github/workflows/m5c-isolation.yml) is restricted
to this repository's master ref, the exact supplied SHA and an affirmative
authorization input. It requires the `m5c-privileged` environment. Configure
required reviewers and deployment branch restrictions before any future run.
The workflow file alone cannot enforce that reviewers are configured.
After independent static review, a separately authorized owner may merge
the exact reviewed proposal and authorize the workflow on its exact master
SHA. Do not dispatch from a pull request or a review branch. Inspect all
three jobs and cleanup logs after authorization. No environment settings
were changed for this proposal.

## Nonprivileged verification

The 13 synthetic provisioning checks passed. Python, Bash and YAML syntax
and workflow gate checks passed. Debug, ASan/UBSan and TSan each passed
245/245 local CTest entries. The TSan run used process-local `setarch -R`.
No accounts were created, no privileged commands were executed, and the
cross-UID acceptance checklist remains unverified until hosted authorization.

## Hosted SDK access investigation

The [failed run](https://github.com/ayushrr-69/AgentGuard/actions/runs/52707663630)
tested `406edd82ce250b491eae39bb3be08bab3a245e75`. The
[Debug](https://github.com/ayushrr-69/AgentGuard/actions/runs/52707663630/job/163121962025),
[ASan/UBSan](https://github.com/ayushrr-69/AgentGuard/actions/runs/52707663630/job/163121962598)
and [TSan](https://github.com/ayushrr-69/AgentGuard/actions/runs/52707663630/job/163121962408)
logs each show 245 ordinary tests passing, successful SDK preparation and
provisioning, an SDK access subprocess exit 1 with no sanitizer detail, and
successful cleanup. The old probe exits 1 for multiple checks without
identifying the failing check. These logs do not establish a sanitizer fault
or a specific permissions or import failure.

The existing non-root WSL candidate environment has Python 3.10, MCP and
mcp-types 2.3.0 and pip 26.3.1. The imports are `mcp`, `mcp_types` and
`pip`. Its interpreter resolves to the system Python, and its lib64 link
resolves inside the venv. This private WSL environment is not a reproduction
of the hosted runner's ancestor permissions or synthetic UID access.
Possible failure categories include ancestor traversal, ownership or mode,
symlink targets, interpreter startup, and package metadata or imports.
The hosted cause remains unconfirmed.

The proposed verifier first checks the venv tree and ancestors under each
synthetic caller using isolated system Python. It then checks the pinned
interpreter, package versions, import names and origins using the venv.
Failures return only allowlisted reason and location labels. Unexpected
output, exit status, stderr, launch failure or timeout fails closed without
printing subprocess text. The checks retain the existing ownership,
non-writability and traversal requirements. No permissions, dependency pins,
workflow gates or cleanup behavior are changed.

After independent review, integrate only the approved candidate through the
normal owner process. A separately authorized manual run on the exact
reviewed master SHA and protected environment can establish the hosted
result. Inspect all three logs, including the sanitized reason if a probe
fails and the cleanup result. No privileged run was dispatched for this
investigation.

## SDK deployment-path correction

The /opt proposal in this historical section was rejected by the hosted
parent check. The evidence-based replacement is described below.

The [second failed run](https://github.com/ayushrr-69/AgentGuard/actions/runs/52720051314)
on `460c5064039d509f44d59eae01a6f2ef3df09b89` passed 245/245 tests
in [Debug](https://github.com/ayushrr-69/AgentGuard/actions/runs/52720051314/job/163163283958),
[ASan/UBSan](https://github.com/ayushrr-69/AgentGuard/actions/runs/52720051314/job/163163283511)
and [TSan](https://github.com/ayushrr-69/AgentGuard/actions/runs/52720051314/job/163163284044).
Each log reports `read_denied (runner_home) [client]` and successful
cleanup and absence checks. This is the read-access check on the directory;
the probe stopped before testing its execute/traversal permission. It does
not establish a traversal failure, sanitizer fault or package defect.
The first failed run remains linked above.

The proposed fresh SDK root is `/opt/agentguard-m5c-sdk`, on each
disposable hosted runner. The runner checks every parent with lstat,
requiring root ownership, directory type, read and search access, no
group/other writes and no effective runner write access. Existing SDK roots
are refused by the exclusive mkdir. The actual hosted ownership and caller
access are checked at runtime; availability of a suitable /opt has not been
verified on a new hosted run. The existing verifier checks both synthetic
callers' access, modes, ownership, symlink targets, interpreter and package
origins. The root is runner-owned 0755 after creation. The runner installs
into the final venv path with umask 022. Synthetic callers must have no
write access to any component or installed artifact. The runner and root
remain trusted. No existing home, system or tool-cache permissions change.

After the existing manual SHA and environment gates, the hosted script
proposes `sudo -n /usr/bin/mkdir -m 0755 -- /opt/agentguard-m5c-sdk` and
`sudo -n /usr/bin/chown -- <runner-uid>:<runner-gid> /opt/agentguard-m5c-sdk`.
Only the non-root runner executes the preparation script and SDK installation.
The same 30 official wheel hashes, offline hash-locked install and pip check
remain in use. After successful synthetic cleanup, the runner checks the
recorded device and inode and removes only the recognized wheels and venv
directories with symlink-resistant deletion. Root then runs
`sudo -n /usr/bin/rmdir -- /opt/agentguard-m5c-sdk` on the empty directory.
Unexpected entries, identity changes or incomplete isolation cleanup retain
the SDK for inspection. If chown failed, only an empty, identity-checked
created directory is eligible for rmdir. No pre-existing root is adopted.

The tests use synthetic temporary directories and mocked metadata for
parent validation and cleanup. The hosted cross-UID access and complete
cleanup still require a separately authorized run. No privileged command
or workflow was executed for this correction.

Local nonprivileged verification of this candidate passed Debug and
ASan/UBSan at 245/245, exit 0. TSan returned exit 8 at 244/245.
`DurableConcurrency.DistinctPayloadsStayAssociatedAndIndependentStoreCanInspect`
reported worker 7 as `internal_failure` with stage mask 1, three successful
operations and executor calls instead of four. The separately run focused
test passed 1/1, exit 0. The full-suite failure is retained and its cause
is unconfirmed. No concurrency or timeout changes were made.
All 17 Python provisioning checks passed. Python, normalized Bash and YAML
syntax passed, and the changed-file credential-pattern scan found no matches.

## Evidence-based SDK deployment

The [read-only hosted preflight](https://github.com/ayushrr-69/AgentGuard/actions/runs/52849648236)
at [cc0ab20](https://github.com/ayushrr-69/AgentGuard/commit/cc0ab203e63b1fc877e5d65a903e46000adae865)
reported / and /var and /var/lib and /run as root-owned 0755 directories,
readable and searchable and not writable by the runner. /opt was root-owned
0777 and writable. /home/runner was UID/GID 1001, mode 0750. All were
non-symlinks. This evidence applies to that runner instance. Each execution
must validate the actual parent again.

The SDK now uses `/var/lib/agentguard-m5c-sdk`, separate from
`/var/lib/agentguard-m5c`. The non-root parent check requires root-owned
directories without group/other write bits, readable and searchable and
not writable by the runner. Rejections identify the condition and one of
the three allowlisted ancestor paths. The synthetic callers still undergo
the full SDK access checks. No existing system permissions are changed.

The hosted script checks the parent before any privileged stage is created.
It proposes the same scoped mkdir, chown and empty rmdir operations for the
new SDK path. The runner installs the hash-locked wheels directly into the
final venv. If preparation fails, the recorded SDK root is cleaned by the
runner and removed only after identity checks. A recorded unused stage can
be removed with the verified stage helper. Once provisioning starts,
incomplete or uncertain provisioning retains state for inspection. Runtime,
stage and SDK absence checks report their outcomes separately. The original
failed runs and the intermittent concurrency failure remain documented.
No privileged run was dispatched for this correction.

The [/opt attempt](https://github.com/ayushrr-69/AgentGuard/actions/runs/52824073181)
passed 245 ordinary tests in each profile and stopped at `unsafe SDK parent`
before SDK installation or account creation. Its stage was retained.
The new ordering avoids creating that stage before SDK preparation succeeds.
The proposed additional root commands use the fixed path
`/var/lib/agentguard-m5c-sdk` with `mkdir -m 0755 --`, `chown --`
to the runner UID/GID, and `rmdir --` after non-root cleanup. The existing
stage and provisioning commands remain gated by the reviewed SHA and
protected environment.

The 19 Python checks passed. Debug, ASan/UBSan and TSan each passed
245/245 locally with exit 0. Python, Bash and YAML syntax checks passed.
The ordinary CI workflow has been restored to its original behavior after
the preflight. The preflight commits and run remain available as evidence.
Hosted SDK installation, cross-UID verification and cleanup at the new
location remain unverified pending separate authorization.

## Approved hosted acceptance

The [authorized run](https://github.com/ayushrr-69/AgentGuard/actions/runs/52914038981)
at `6fd0c7c9c42425cc0cf12745edd1a31d59987843` passed all three profiles.
The following checklist records the reviewed synthetic fixture.

| Check | Evidence |
| --- | --- |
| SDK provenance and access | Non-root hash-locked installation at `/var/lib/agentguard-m5c-sdk`, pip check and caller access checks passed |
| Identity and process isolation | Distinct non-root identities, restricted groups, capabilities and no-new-privileges checked |
| Protected resources | Direct access and modification probes denied for protected documents, configuration, database, lock and live journal |
| Gateway decisions | Authorized operations, restricted policy denial, pending approval, budget exhaustion and replay checked |
| Durable effects | Exact synthetic document contents, claims, reservations, dispatches and audit checked |
| Lost response | First write completes, queued second write does not execute |
| Cleanup | Runtime, synthetic accounts, stage and SDK absence verified |

This evidence covers the disposable hosted configuration and its synthetic
fixtures. UID separation does not provide network, syscall or general
filesystem confinement. The runner, root and server-owned state remain
trusted.
