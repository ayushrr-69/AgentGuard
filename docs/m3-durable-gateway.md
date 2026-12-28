# M3D durable gateway design

## Operational preflight and decision admission

The server validates the full configuration, including exact integer budget
limits, before acquiring database ownership. The database directory must be
private, native and owned by the server. Its ancestors must be trusted and
must not be symlinks. The database, lock and any existing SQLite sidecars
must be regular single-link server-owned 0600 files. The database directory
must be separate from documents, socket paths and the configuration file
containing credentials. The process uses a 0077 umask.

`DatabaseOwner` acquires the exclusive lock before creating or opening the
database. The host then opens the store, initializes services and attaches
the owner to the gateway. Keep the owner alive until all connections close.
An owner can attach to only one gateway or offline recovery session at a
time. The standalone store API remains available to trusted hosts, which
must arrange the same ordering for operational use. Recovery hosts should
acquire the owner before opening their store.

After authentication and strict parsing, explicit policy denials are
audited. Other decisions require canonical document-action validation,
allowlist membership and configured accounts before approval admission.
Final authorization repeats these checks in its transaction. Waiting for
approval does not reserve units. The initial approval and its decision
audit commit together. Repeated matching pending requests reuse the same
audit correlation. Denial correlations are derived from the bound action
and request ID, allowing identical denials to be deduplicated.

New admission audit events stop when the highest audit sequence reaches
1,000,000. Existing matching decisions can still be read. This limit applies
to admission events, not the separate dispatch and settlement ledger.
Storage or required audit failure prevents a successful approval response
or dispatch. Malformed and unauthenticated requests do not write audit events.
The database remains subject to SQLite page and operation limits.

## Boundaries and flow

The Linux operational server accepts wire version 2 only. Kernel peer UID
and bearer identity must agree. The server verifies the expected server UID
on the client side. The gateway parses the bounded JSON once into an owned
document operation. The principal, policy snapshot, budget configuration,
resource and executor come from the host. The action digest is derived from
the same operation that is dispatched. Email has no execution path.

The request contains `tool`, `arguments`, `request_id` and optionally
`approval_id`. The latter is a 32-character lowercase hex reference.
The request ID uses the M3B 1–64 character grammar. Existing document
and frame bounds apply. Unknown or duplicate fields are rejected. The
response carries a typed outcome, optional approval reference and content
only after a confirmed successful outcome. Version 1 remains a legacy
test protocol and is unavailable on the operational server.

When approval is required, an authenticated request creates or retrieves
its matching pending approval. The host's trusted reviewer submits proof
through the existing approval service. The client resubmits the same action
and request ID with the reference. No budget is reserved while waiting.
There is no reviewer endpoint on the agent socket.

## Durable boundaries

One SQLite immediate transaction evaluates the supplied current snapshot,
validates data and exact binding, claims replay, consumes approval if needed,
reserves both budgets, creates an intent and writes required decision and
intent audit events. The reservation has its own audit correlation. Only a
confirmed commit permits the gateway to call the executor. An intent ID is
never an instruction to execute. The external operation occurs outside
the database transaction.

The outcome transaction changes the intent and reservation together and
appends execution-result and settlement audit records. Read content is
released only after confirmed commit. Executor exceptions and ambiguous
results retain the hold. A failed outcome transaction leaves the pending
intent and hold in place. No automatic retry occurs.

PENDING_INTENT can transition to CONFIRMED_SUCCESS, CONFIRMED_NO_EFFECT
or UNCERTAIN. UNCERTAIN can be resolved by trusted reconciliation.
Reconciliation of a pending intent also requires trusted evidence and an
exclusive offline recovery owner. Repeated identical settlement is
idempotent and conflicting terminal outcomes are rejected.

The operational gateway holds an exclusive Linux advisory lock on a
private companion file for its lifetime. Offline recovery acquires the
same lock. Recovery inspection is read-only and does not classify a live
operation as crashed. Stop the gateway before opening the recovery owner.
All participating processes must use the same private database and lock
path. Protect both from replacement. A trusted administrator can defeat
this ownership contract.

| Failure point | Durable state | Action |
| --- | --- | --- |
| Before authorization commit | No claim, or commit uncertain | Inspect by principal and request ID; never dispatch on uncertainty |
| After authorization commit | Pending intent and hold | Inspect offline; no automatic dispatch or release |
| During or after filesystem operation | Pending intent and hold | External effect may have occurred; require trusted evidence |
| Outcome commit fails | Pending or committed outcome | Return uncertainty, inspect durable state, never retry the tool |
| Outcome commit confirmed | Recorded outcome | Return success only for confirmed success |

An authorization claim permits at most one automatic dispatch attempt in
this process flow. SQLite cannot atomically commit a filesystem effect.
Exactly-once external effects are not guaranteed. Operators must inspect
the actual protected resource and use the trusted outcome authority for
reconciliation. No background recovery or automatic redispatch exists.

## Storage and compatibility

Schema v5 adds bounded dispatch intents linked to reservations and replay
bindings. Migration preserves v4 records and earlier migration paths.
Legacy standalone reservations remain charged and are never treated as
execution evidence. Inspect and reconcile those through the trusted M3C
interface after checking external evidence. Intent queries are bounded,
principal-scoped for clients, and available to the offline recovery owner.
Existing M2 in-process APIs remain compatibility fixtures. The operational
server requires durable configuration and never falls back to them.

The host owns dependencies for the service lifetime. The executor must
support concurrent calls. The server keeps its existing worker, connection
and deadline bounds. Private local storage, trusted policy and clocks,
protected credentials and a trusted reviewer/outcome authority remain
deployment assumptions. UID separation is not a general-purpose sandbox.
The separate [M3 closure](verification.md#m3-closure) records the hosted
cross-UID verification of this integrated server.

## Operational limits

The server requires a trusted private database directory, a fixed budget
configuration and a trusted clock. Database and lock ownership are checked
on gateway startup. Keep the directory and its ancestors under trusted
control. SQLite uses bounded operations and rollback journaling. The
database is not encrypted or tamper-evident. A privileged database owner
can modify it. Hashes bind actions but may permit guessing low-entropy
arguments by a database reader.

The server installs deny-only reviewer and reconciliation adapters. A
trusted host must supply real reviewer authentication and evidence-bound
settlement authority before using those operations outside synthetic tests.
There is no socket approval endpoint. The in-process status API authenticates
the caller and scopes lookup to its principal. The offline recovery API
is for a trusted operator and requires the gateway to be stopped.

To reconcile, stop the gateway and acquire `durable::Recovery` with the
same trusted store and budget service. Page through `unresolved` using the
last intent ID as the next cursor. Inspect the external resource and
independent evidence. Submit a confirmed outcome with proof validated by
the settlement authority. If evidence is insufficient, leave the hold in
place. The API never dispatches. Legacy standalone reservations are inspected
through the M3C budget API and require their own trusted reconciliation.

## Synthetic demonstration

Build on Linux and run `durable_demo` from the build directory. The demo
uses a newly created private temporary directory, generated credentials,
synthetic files and trusted synthetic adapters. It checks actual file
contents, replay, budget and audit state. Its interruption uses a trusted
checkpoint hook. The separate crash test terminates only its own child
process at synchronized checkpoints.

See [the cross-UID proposal](m3d-cross-uid-review.md) for the additional
privileged provisioning review required before hosted isolation testing.
