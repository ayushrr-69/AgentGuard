# M3A storage and audit foundation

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
The database and its journal must be protected from other writers.
SQLite opens the final path with NOFOLLOW. Parent directory integrity,
permissions, backups and encryption at rest are the host's responsibility.
Network filesystems and hostile database files are outside the contract.

## Schema and migration

The application ID is `0x41474744` and `user_version` is 1.
An empty database with both values zero is initialized in one immediate
transaction. Existing databases must match the application ID, version
and exact expected schema. Unknown versions, foreign schemas and altered
objects are rejected. There is no automatic migration from other versions.
Future migrations require an explicit reviewed transaction, backup and
compatibility policy.

| Table | Contents |
| --- | --- |
| `state_records` | ASCII key, up to 64 bytes, and opaque BLOB up to 1024 bytes |
| `audit_events` | Sequence, non-secret correlation ID, numeric event kind, outcome and positive Unix millisecond timestamp |
| `audit_correlation` | Index on correlation and sequence |

Audit kind and outcome codes are fixed in the public header. Decision
events accept allowed, denied or approval-required outcomes. Dispatch
intent accepts pending. Execution result accepts succeeded,
failed-no-effect or uncertain. These are validated combinations, with no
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
