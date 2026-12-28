# M2C local transport and hosted isolation

## M3D operational transport

The operational server accepts version 2 only. The legacy version 1 path
is retained for compatibility tests. A version 2 response contains version,
error, outcome and reference-length bytes, followed by zero or 32 lowercase
hex reference bytes and up to 65,536 content bytes. Requests retain the
bounded credential frame and carry the M3D JSON envelope described in
[durable gateway](m3-durable-gateway.md).

Server configuration now requires an absolute `database_path` in a private
trusted directory and a `budget` object with `principals` (issuer, subject,
limit), `documents` (id, limit) and `permitted_documents` (IDs) arrays.
The server refuses missing configuration. It has no reviewer or settlement
endpoint. The historical M2C provisioning fixture supplies the earlier
configuration and cannot verify this server unchanged. The separate M3D
procedure passed hosted verification as recorded in [M3 closure](verification.md#m3-closure).
UID separation does not provide general OS or network confinement.

The client accepts socket path, credential file, expected server UID, read
or write, document ID, request ID and an optional approval ID. Write content
is read from stdin. Reuse the same request ID only to inspect replay behavior
or submit the exact approved action. A transport error after sending leaves
the outcome unknown.

M2C is approved following [hosted verification](verification.md#m2c-closure).
Provision synthetic accounts only on disposable hosted runners. Do not
provision accounts on the owner's personal WSL installation.

## Transport and trust

The Linux Unix stream socket uses one request per connection. The client
checks the server UID with SO_PEERCRED before sending a bearer credential.
The server binds the kernel-provided UID to the authenticated principal.
GID and PID are informational. Policy evaluation and the restricted executor
remain in the request path.

A four-byte network-order length precedes a version byte, 64 lowercase
hexadecimal credential bytes and bounded gateway JSON. The maximum request
payload is 131,137 bytes. A response carries version, transport error and
gateway outcome bytes plus up to 65,536 content bytes. A lost response after
sending a request leaves the outcome unknown. Clients do not retry.

Four workers and eight queued connections bound server work. Frame receipt
has a five-second monotonic deadline from acceptance. Response writing has
its own five-second deadline. Excess connections are closed. SIGINT and
SIGTERM wake the server through signalfd. Queued work is discarded and
workers join after in-flight execution. A blocked filesystem operation can
delay shutdown indefinitely.

UID separation is not a general-purpose sandbox. It does not confine network
access, all filesystem access, syscalls, resource consumption or kernel
attack surface. Root, the server UID, trusted build and deployment code,
and the kernel are trusted. An authorized identity can replay its own
credential. This procedure is for synthetic data on disposable hosted
runners only.

## Provisioning and credential integrity

The three fixed system accounts are locked, use nologin, and have distinct
nonzero UIDs and private primary groups. Only the peer also belongs to the
client group. Account tags, password locks, IDs and exact memberships are
validated. The root-owned runtime directory is 0755; its manifest is 0600.
The binary directory is 0755 and installed binaries are root-owned 0555.
Server, document, client and peer directories are 0700. Normal credential
files and server configuration are owner-only 0600. The socket directory
is server-owned and client-group 2750, with a 0660 socket.

The fixture directory is root-owned 0711. Its synthetic peer credential
copy is root-owned, client-group 0440. Both client and peer can read it,
but neither can chmod, replace or write it. The explicit client
`--root-fixture` mode accepts only the fixed root-owned 0440 fixture.
Normal credential loading still requires ownership by the calling UID.
The peer must successfully read its authorized document with this fixture
before the client uses the same fixture and receives authentication rejection.
This tests kernel UID and authenticated-principal binding using a valid token.
Credentials are generated under the server UID and returned through a pipe.
They are never printed or passed in arguments.

## Staging and execution

The complete proposed procedure and literal bootstrap are in
`scripts/m2c_hosted.sh`. It must run as the ordinary hosted runner user,
never as root. It checks the workflow event, repository, master ref,
explicit authorization and reviewed commit SHA. Source hashes come from
the reviewed Git objects. The system Python bootstrap checks stage bytes
before executing them, and the stage copies the other hash-verified files
into a fresh root-owned 0700 directory under /run as 0400 files. A second
system launcher checks stage ownership and hashes before executing verified
bytes. Python runs with -I -S -B, a minimal environment and cwd /.

Builds run as the ordinary user in
`/home/runner/agentguard-build/{debug,asan,tsan}`. Executable descriptors
and path components are checked, and source and copied bytes must match
the build's recorded hashes. Hashes establish artifact identity, not safety.
Review source and build provenance independently. Project binaries execute
only after UID/GID transition, capability removal and no-new-privileges.
The isolated launcher checks actual IDs, groups and all capability sets.
The verifier also checks the running server's kernel status.

The profile is explicit and recorded in the manifest. TSan uses process-local
setarch -R for every project binary, including credential generation.
No global ASLR or kernel settings are changed. Sanitizer subprocesses
receive an allowlisted environment with halt-on-error options. Unexpected
stderr and exit codes fail verification. Only bounded, redacted sanitizer
diagnostics are surfaced on failure. Server readiness and shutdown have
deadlines, with termination and kill on timeout. Server stdin is /dev/null.

## Hosted workflow

The existing foundation workflow retains its three jobs. The separate
`m2c-isolation.yml` workflow is workflow_dispatch only, restricted to the
named repository and master SHA. It requires an explicit authorization
input and the full independently reviewed SHA matching the dispatched
commit. It does not run on pull requests. Its token has contents: read only.
Before any further use, the owner must configure the m2c-privileged environment
with required reviewers and a master deployment restriction. Without those
settings the environment name alone provides no approval protection.
Only dispatch after review and authorization. Each profile uses its own
disposable Ubuntu runner. Run 51658519126 passed all three profiles.

The verifier checks direct access denials, authorized reads and writes,
explicit denials, approval-required outcomes, cross-principal isolation,
traversal, and the valid mismatched credential. Denied writes must preserve
the exact expected document contents. The workflow retains normal job
failure output without uploading files or credentials.

## Cleanup and recovery

After successful provisioning the workflow attempts cleanup even if
verification fails. Cleanup checks the ready manifest, account identities,
processes and exact inventory. It freezes synthetic directories before
descriptor-relative removal and never recursively deletes. It removes
only recorded accounts and groups, then checks account and directory
absence. The stage remover accepts only the four expected root-owned files.
Cleanup failure fails the job. A partial provision or ambiguous state is
preserved for inspection on the disposable runner.

The manifest is atomically replaced and synced, with intent recorded before
each operation. Linux account creation and manifest updates cannot be
transactional. An interrupted operation may leave a pending intent.
Automatic cleanup refuses incomplete or changed state. For manual recovery
on an authorized host, preserve the manifest and compare its pending intent,
account tags, IDs and directory metadata against independently recorded
creation evidence. Inspect with trusted administrative tools. Remove only
proven resources. Never use recursive deletion or delete an ambiguous account.
The hosted runner is disposable and should be discarded after failure.
