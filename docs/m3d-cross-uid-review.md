# M3D cross-UID verification proposal

This proposal was based on approved operational commit
`e9362eed9b6c50fad86abb2fd1d85d5f104763ad` (database schema v5).
The M2C workflow and scripts remain unchanged. The hosted M3D result is recorded above.

## Approval and trust boundaries

The new workflow is manual only. It requires the named repository, the
master ref, a full reviewed SHA equal to the workflow SHA, and an explicit
authorization input. It uses the existing protected `m2c-privileged`
environment. The owner must configure required reviewers and restrict deployment
to master before any future run. Review and merge are separate decisions.
The candidate branch cannot run this workflow. Do not dispatch it until the
exact master commit and environment have been independently authorized.

The job has contents-read permission and uses a pinned checkout action without
persisted credentials. Each matrix job uses a disposable Ubuntu 22.04 runner,
builds as its non-root runner user in native Linux storage, and runs the
complete suite before provisioning. The sanitizer environment is allowlisted.
TSan uses process-local `setarch -R` only. No global settings are changed.

The runner computes script hashes from Git objects at the reviewed SHA. The
root bootstrap hashes the bounded stage bytes before compiling them. The stage
copies only hash-matching helpers to a new root-owned 0700 directory under
`/run`. A separate isolated root launcher checks staged helper and entrypoint
hashes and protected path metadata before executing them. System Python and
its standard library, system utilities, GitHub's runner and the reviewed
workflow are trusted. Source scripts on the checkout are never imported or
executed as root directly. A compromised runner or an authorized malicious
reviewed commit is outside this boundary.

Executable hashes are computed from the non-root build for that profile,
passed to provisioning and checked on opened source descriptors and on copied
bytes. The native build directory is restricted to the documented runner
locations; ownership, path components and file metadata are checked. Installed
files are root-owned 0555 and their hashes are rechecked before verification.
These hashes establish artifact identity within the job. They do not prove
that an executable is safe or independently attest the compiler or build.
No project binary is executed as root. Credential generation, server, client,
and SQLite inspection run after privilege dropping.

## Proposed command sequence

The authoritative literal commands, inline bootstrap and launcher are in
`scripts/m3d_hosted.sh` and `.github/workflows/m3d-isolation.yml`.
The following describes the proposed sequence; it is not authorization to run it.

1. Check the dispatch inputs, repository, ref, exact SHA and clean tracked
   checkout. Configure and build with CMake as the runner. Invoke the absolute
   CTest executable under the clean environment for each profile.
2. Obtain SHA-256 values for the four Python files from
   `git show REVIEWED_SHA:scripts/FILE`. Hash the built server and client.
3. Pipe the stage source to
   `/usr/bin/sudo -n /usr/bin/env -i PATH=/usr/bin:/bin LANG=C LC_ALL=C /usr/bin/python3 -I -S -B -c BOOTSTRAP`
   with the reviewed stage and helper hashes. The bootstrap checks the stage
   hash before execution. The stage creates `/run/agentguard-m3d-review-XXXXXXXX`
   and verifies each copied helper. No checkout Python is imported by root.
4. Use the same sanitized sudo and isolated Python launcher to verify the
   staged hashes, then invoke `m3d_setup.py provision --build BUILD --profile
   PROFILE --owner UID --server-sha SHA --client-sha SHA`.
5. Invoke the verified `m3d_verify.py --profile PROFILE` the same way.
   Helpers use `/usr/bin/setpriv` with explicit UID, GID, group list,
   capability drops and no-new-privileges. The isolated child checks its
   actual credentials and capability sets before executing its target.
6. On completed provisioning, the exit trap invokes verified
   `m3d_setup.py cleanup`, checks account/group and runtime absence, then
   invokes verified `m3d_stage.py --remove-stage STAGE`. A cleanup refusal
   fails the job and preserves the remaining state. Incomplete provisioning
   also preserves state for inspection.

Privileged system commands used by setup are absolute
`/usr/sbin/useradd`, `/usr/sbin/userdel` and, if needed,
`/usr/sbin/groupdel`. Account creation uses system accounts, private groups,
no home, `/usr/sbin/nologin`, a locked password and a unique manifest tag.
Only the peer receives the client group as a supplementary group.
Existing accounts or groups cause refusal. No sudoers, firewall, service,
kernel, Windows-mounted file or global ASLR changes are proposed.

## Runtime and manifest

The native runtime root is `/var/lib/agentguard-m2c`, created exclusively.
The root-owned 0600 `manifest.json` records version 2, phase, pending intent,
account IDs, unique tag, root identity, artifact hashes, profile and resource
metadata (device, inode, UID, GID, mode and type). Its updates use an
exclusive temporary file, fsync, rename and directory fsync. A ready manifest
must match the fixed resource layout and account identities.

| Path under runtime root | Owner and group | Mode |
| --- | --- | --- |
| root | root:root | 0755 |
| bin | root:root | 0755 |
| bin/agentguard_server, bin/agentguard_client | root:root | 0555 |
| server, documents, ledger | server:server | 0700 |
| server/config.json, server/invalid.json | server:server | 0600 |
| documents/{public,restricted,reviewed,peer}.txt | server:server | 0600 |
| ledger/ledger.db, ledger/ledger.db.gateway-lock | server:server | 0600 |
| client, peer | respective identity:private group | 0700 |
| client/credential, peer/credential | respective identity:private group | 0600 |
| socket | server:client | 2750 |
| socket/gateway.sock while running | server:client | 0660 |
| fixture | root:root | 0711 |
| fixture/stolen | root:client | 0440 |

The two empty ledger files are created and recorded before server startup.
SQLite initializes the database in place, and the server locks the existing
ownership file. A rollback journal may exist only during a transaction.
The verification holds a synthetic transaction as the server identity to
check denial of access to a real journal, then rolls it back. The protected
fixture contains the actual peer credential, readable by the client group
and protected against replacement. Credentials travel through a pipe and
restricted files, never command arguments or logs. All documents and
credentials are synthetic.

## Isolation acceptance checklist

The proposed verifier checks the following. These checks remain unexecuted
across UIDs until an authorized hosted run.

- Distinct non-root UIDs and private primary GIDs, exact supplementary groups,
  locked noninteractive accounts, zero effective/permitted/inheritable/
  ambient/bounding capabilities and no-new-privileges.
- Both callers receive EACCES or EPERM for direct document, configuration,
  other credential, executable, socket and ledger operations. The live journal
  must exist with expected metadata before its access-denial check.
- Wire v2 authorized read and write, exact persisted document bytes, explicit
  denial and approval-required response with a bounded opaque reference.
- A valid peer credential works for the peer and is rejected for the client
  because the kernel UID does not match its principal. Cross-principal
  policy denial and traversal rejection do not dispatch.
- Independent peer operations, replay rejection, budget exhaustion and
  persistence across restart. A bounded read-only SQLite inspection as the
  server identity checks dispatch, reservation, approval, budget and audit
  counts. No database dump is emitted.
- Legacy wire rejection and failure to start with missing or invalid
  configuration. The server is stopped before cleanup.

The server has deny-only approval and settlement authorities. This proposal
does not verify a human approval or reconciliation operation across UIDs.
Those paths remain covered by synthetic in-process tests. UID separation is
not a general sandbox and does not provide complete network, syscall or
filesystem confinement.

## Cleanup and interruption

Cleanup requires a ready manifest, matching account and group identities, no
remaining processes for the synthetic UIDs, and an exact inventory of
recognized entries. It checks type, ownership, mode, inode and device, and
requires regular files to have one link. It opens directories without following
symlinks, freezes recorded user-owned directories, rechecks the inventory,
then removes individual recorded files and empty directories. Account deletion
is gated by the recorded identity, tag, locked password and group checks.
There is no recursive deletion.

A journal remaining after failure, an unexpected entry, a changed inode,
an interrupted manifest update, a running process or an ambiguous account
causes refusal. Provisioning and account creation are not transactional.
The manifest records intent and completion incrementally; a crash between an
operation and its manifest update can leave ambiguous resources. Preserve
the stage, manifest and runtime for manual inspection on the disposable runner.
Do not rerun cleanup or delete unknown entries by hand as an automatic
recovery step. The hosted runner is disposable.

## Nonprivileged verification

Debug, ASan/UBSan and TSan each passed 188/188 CTest tests, including the
176 baseline tests and twelve synthetic provisioning tests. Configure,
build and CTest each returned 0. Python AST validation, Bash syntax and
PyYAML workflow parsing passed. No sudo, local account creation, privileged
workflow dispatch or local provisioning was performed. Integrated cross-UID
behavior and cleanup were unverified at the proposal checkpoint.

## Focused verifier corrections

- F1 routes invalid and missing configuration launches through the same profile
  wrapper as other project executables. The exact exit code, empty stdout and
  expected stderr are required. A complete idle inventory and server-UID ledger
  fingerprint detect changes to the preprovisioned files or unexpected entries.
- F2 checks metadata before attempting separate read-only and write-only
  accesses to the lock and live journal. Both identities also attempt removal
  and replacement using a synthetic probe in their own directory. Document
  rename denial is checked alongside the existing isolation tests.
- F3 reads bounded, read-only SQLite results as the server identity. It checks
  exact accounts, request IDs, reservations, claims, pending approval and audit
  correlations. The journal rollback must preserve the ledger fingerprint and
  durable clock. A valid v1 read uses the real synthetic credential inside the
  client process, requires the explicit unsupported-version response and leaves
  the ledger and documents unchanged.

Five additional unprivileged tests cover profile wrapping, sanitizer failure
rejection, idle inventory changes, substituted durable evidence and rollback
fingerprints. The subsequent hosted cross-UID run is recorded below.

## M3 closure

Independent review approved [f287e19930c09d74e1471eb939131dd21c9b4b36](https://github.com/ayushrr-69/AgentGuard/commit/f287e19930c09d74e1471eb939131dd21c9b4b36).
[Hosted isolation run](https://github.com/ayushrr-69/AgentGuard/actions/runs/52238931246)
passed Debug, ASan/UBSan and TSan, each with 188/188 tests and successful
cross-UID verification and cleanup. [Ordinary CI](https://github.com/ayushrr-69/AgentGuard/actions/runs/52238072249)
also passed. The procedure above is a historical proposal. Hosted results
cover the tested permissions and runner configuration, not universal deployment guarantees.
