# M3A storage and audit foundation

Operational M3D hosts acquire `durable::DatabaseOwner` before opening the
store. It validates private native placement and existing files and holds
the exclusive lock through gateway or recovery ownership. Standalone
storage callers retain the original API. See
[M3D initialization and audit limits](m3-durable-gateway.md).

The standalone `agentguard_storage` library stores bounded state and
structured audit events in a trusted local SQLite database. The gateway
does not call it. This milestone supplies a transaction primitive for
future enforcement, including required audit writes.

## Dependency and deployment

SQLite 3.37 or newer is required for STRICT tables. The system library is
resolved by CMake's FindSQLite3. Ubuntu 22.04 provides `libsqlite3-dev`
and `libsqlite3-0`; the local verification used version 3.37.2
(`3.37.2-2ubuntu0.10`). Distribution package revisions can change.
The development package was extracted into the native build area for
local testing without a privileged installation. A normal installation
requires `sudo apt-get install libsqlite3-dev`.

SQLite fits the single-host foundation because it provides transactions
without a separate database service. It serializes writers and depends on
local filesystem locking and sync behavior. A future multi-host deployment
may need a server database such as PostgreSQL and a separate migration plan.
The store uses rollback journaling for this scope. WAL adds shared-memory
and checkpoint management and requires same-host access. See
[SQLite WAL tradeoffs](https://www.sqlite.org/wal.html).

The caller supplies an absolute path in a trusted private local directory.

### Transaction ownership lifetime

The FIFO Store lease belongs to the transaction scope. A successful commit,
failed commit or rollback completes the SQLite transaction, but does not
release the logical connection lease. The scope releases it only on destruction,
after its rollback handling. Internal statements associated with the scope
must be finalized before that destruction. This protects sequences of SQLite
operations and error inspection from another Store user. SQLite's own mutexes
do not provide this logical ownership. End the transaction scope before calling
another Store operation on the same thread. Transaction timing ends at completion
or rollback, while lease hold timing includes the remaining scope lifetime.
The database and its journal must be protected from other writers.
SQLite opens the final path with NOFOLLOW. Parent directory integrity,
permissions, backups and encryption at rest are the host's responsibility.
Network filesystems and hostile database files are outside the contract.
Create a new owner-only directory for synthetic databases. Do not change
permissions on existing user directories. The Linux tests use mkdtemp
to create private directories atomically. Windows tests create a new
directory with a protected owner-only DACL.

## Schema and migration

The application ID is `0x41474744`. M3A introduced `user_version` 1.
M3B upgrades it to version 2 in a transaction. M3C adds budget accounts
and reservations in version 3 and ledger indexes in version 4.
M3D adds linked dispatch intents and an unresolved-intent index in version 5.
See [durable budgets](m3-budgets.md) and
[durable approvals](m3-approvals.md) for migration and new tables.
An empty database with both values zero is initialized in one immediate
transaction. Existing databases must match the application ID, version
and exact expected schema. Unknown versions, foreign schemas and altered
objects are rejected. Explicit migrations from version 1 to 2, 2 to 3,
3 to 4 and 4 to 5 are supported. Audit migration validates source-version records
before copying each bounded batch.
Future migrations require an explicit reviewed transaction, backup and
compatibility policy.

| Table | Contents |
| --- | --- |
| `state_records` | ASCII key, up to 64 bytes, and opaque BLOB up to 1024 bytes |
| `audit_events` | Sequence, non-secret correlation ID, numeric event kind, outcome and positive Unix millisecond timestamp |
| `audit_correlation` | Index on correlation and sequence |
| `dispatch_intents` | M3D bounded metadata linking the request, action digest and reservation to an execution state |

Audit kind and outcome codes are fixed in the public header. Decision
events accept allowed, denied or approval-required outcomes. Dispatch
intent accepts pending. Execution result accepts succeeded,
failed-no-effect or uncertain. M3B adds approval-claim/claimed. These are validated combinations, with no
cross-event state machine yet. Correlation IDs are exactly 32 lowercase
hex characters and must be independently generated non-secret identifiers.
The audit API has no free-text, credential, approval-secret or document
payload field. State values are opaque and may contain arbitrary bytes,
so callers must keep secrets and payloads out unless a separate protected
storage design is approved. An identifier can still be misused by a caller.

## Transactions and bounds

Each Store owns one serialized SQLite connection. A transaction holds
the connection lock and starts with BEGIN IMMEDIATE. Its state changes
and audit inserts commit together. Destruction rolls back an uncommitted
transaction. A failed operation poisons the transaction even if the
caller catches the error. Commit then rolls back and reports
TRANSACTION_FAILED. Required audit failures report AUDIT_WRITE_FAILED.
Commit errors report COMMIT_UNCERTAIN conservatively. Inspect durable state
before retrying any consequential work. No external operation is performed
inside this library.

Transactions are thread-affine. Do not call Store methods while holding
its transaction or transfer the transaction to another thread. Separate
stores can open the same local database. SQLite permits one writer at a
time. Connection lock acquisition and SQLite busy waits are bounded at
250 ms each. Fixed SQL uses bound parameters. A progress handler limits
each statement step, SQLite length and variable limits are reduced, and
audit reads return at most 128 rows. The database page limit is 16384
4096-byte pages. A rollback journal can require additional temporary disk
space. Caller-controlled transaction duration and filesystem latency are
not hard real-time bounds.

## Audit pagination

`read_audit_page(correlation, limit, after_sequence)` orders records by
increasing sequence using the correlation/sequence index. Zero starts
the scan. Negative cursors are invalid. Any nonnegative signed 64-bit
cursor is accepted, including the maximum value, which returns an empty
page. Limits range from 1 to 128. A cursor is an exclusive sequence
boundary, not a record count or an authorization token.

If another matching record exists when the page is read, `next_cursor`
contains the last returned sequence. Pass it back with the same correlation
to continue. Pages are separate reads and do not pin a snapshot. New
committed events can appear on later pages. When `next_cursor` is absent,
the scan has reached the current end. To poll later, use the last returned
sequence as the next exclusive boundary. The append API assigns increasing
sequences and never deletes records. External edits or deletions violate
the trusted database contract.

Commit errors never trigger an automatic retry. A failed commit reports
COMMIT_UNCERTAIN and attempts rollback. A rollback failure marks the
connection unhealthy. Inspect durable state before any explicit retry.
The busy-commit regression holds a reader's shared lock in DELETE journal
mode, checks the SQLite busy code, and verifies the rolled-back state from
another connection.

Result extraction checks SQLite storage types before requesting the
corresponding representation and byte count. Empty BLOBs remain distinct
from NULL. Malformed state or audit values fail closed. See
[SQLite result extraction](https://www.sqlite.org/c3ref/column_blob.html).

The store requires DELETE journaling and synchronous EXTRA. Durability
depends on the filesystem and storage honoring sync operations. See
[SQLite atomic commit](https://www.sqlite.org/atomiccommit.html) and
[SQLite transaction semantics](https://www.sqlite.org/lang_transaction.html).
SQLite's system library is not instrumented by the C++ sanitizer builds.

## Owner demonstration

Build the project as described in the README. On Linux, use a new private
temporary directory and an unused database path.

```bash
directory=$(mktemp -d)
/home/ayush/agentguard-build/debug/storage_demo "$directory/demo.db"
rm -- "$directory/demo.db"
rmdir -- "$directory"
```

The demo commits synthetic state and one audit event, closes the database,
reopens it and prints the recovered state and event codes. It does not
dispatch a tool or approve an action.

## Interview explanation

The store demonstrates atomicity by writing state and an audit event in
one transaction. If the audit insert fails, the transaction cannot commit.
RAII rolls back abandoned work. SQLite serializes writers, so a bounded
busy wait provides a clear failure under contention. The gateway will
need a later integration step to require the audit transaction before
dispatch. A database commit cannot prove an external action happened.
# Store admission and diagnostics

Each Store serializes access to its SQLite connection. Admission uses a
bounded FIFO queue with a 250 ms monotonic deadline and at most 256 queued
waiters. Ordering starts when a caller enters the admission gate. Timed-out
waiters are removed while holding that gate. The connection remains owned
through transaction completion or rollback. SQLite's separate 250 ms busy
handling and durability settings are unchanged.

The queue prevents later enqueued callers from overtaking earlier ones.
It cannot guarantee progress under arbitrary scheduler delays, a long
transaction or external SQLite contention. A caller can still receive a
busy error. No request or execution is retried by this mechanism.

Trusted hosts may enable aggregate lock diagnostics. The bounded event
buffer retains up to 64 completed or timed-out admissions, with monotonic
wait, acquisition and release timestamps, gateway phase, queue depth and
read/transaction category. Zero acquisition denotes a rejected admission.
Aggregate transaction timings include BEGIN, caller-controlled body, COMMIT
and rollback wall time. SQLite error counters cover transaction-control
statements. The metrics contain no request content or credentials. Timings
include scheduling delays and do not measure CPU time.
