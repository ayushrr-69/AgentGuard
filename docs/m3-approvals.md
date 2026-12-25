# M3B durable approvals

The standalone approval service uses the M3A SQLite store. It returns a
claim only after a confirmed commit. It does not dispatch tools, enforce
budgets or authenticate production users. The host must supply authenticated
agent identity, validated action data, an immutable policy snapshot, a trusted
clock and an approver authority that authenticates and authorizes human reviewers.
The authority must bind its proof to the exact approval ID and decision.
The trusted review UI must display the action associated with that ID.
The synthetic demo adapter is unsuitable for deployment. A submitted name is
not proof of approval. The service also rejects the requesting principal as
its own approver.

## Lifecycle

| From | To | Condition |
| --- | --- | --- |
| New | PENDING | Policy requires approval; request ID is unused |
| PENDING | APPROVED or REJECTED | Trusted, distinct human decision before expiry |
| PENDING or APPROVED | EXPIRED | Observed time is at or after the deadline |
| APPROVED | CONSUMED | Exact binding, current policy requires approval, unused request and required audit commit together |

REJECTED, EXPIRED and CONSUMED are terminal. APPROVED cannot be changed
by a second decision. Expiration is recorded when a decision or consumption
observes it. A request expires at its deadline, including equality.
TTL is 1 through 86,400,000 milliseconds. The clock must return positive
milliseconds. A durable high-water mark rejects times earlier than the last
committed observation, including after reopening. This does not detect a
rollback before an observation commits, a restored database backup or a
malicious clock. The host must provide trustworthy time and protect database
history. Large forward jumps may make approvals permanently expire.

## Binding and authority

The version-one encoding is a sequence of four-byte unsigned big-endian
lengths followed by the exact bytes of each field. It starts with
`agentguard-action-v1`, then issuer, subject, tool, action, resource type,
resource ID and policy version, followed by argument name/value pairs sorted
by name. The supported tools each have one resource and a fixed argument
schema. Document reads use `document_id`, writes add `content`, and email
send uses `recipient` and `body`. Names must be unique, IDs must match the
resource, content must be valid UTF-8 without NUL and at most 65,536 bytes.
Document IDs follow the gateway's restricted filename rules. Policy evaluation
validates the resource contract, including canonical email domains. Unknown
tools, actions and arguments are rejected. No truncation occurs.

SHA-256 of the encoding is stored as a 32-byte BLOB. Neither the action
plaintext nor the authority proof is stored. The authority's authenticated
reviewer identity is recorded on a decision. Hashes bind bytes and do not
encrypt low-entropy data. Keep the database private. Policy publishers must
never reuse a version for different policy content. The host must provide
the applicable current snapshot at consumption. A deny always wins.

## Transactions and schema

Schema version 2 adds `approval_requests`, `approvals` and
`approval_clock`. It extends the typed audit combinations with
APPROVAL_CLAIM/CLAIMED. This event means authorization was claimed, with the
public approval ID as correlation. It makes no assertion about execution.
The v1-to-v2 migration verifies the exact old schema, rebuilds the audit
table and index, preserves state and audit rows, and creates the new tables
in one immediate transaction. Any error rolls back the migration. Unknown
versions and altered schemas are rejected. Back up the private database
before upgrading. Older binaries cannot open v2.

Consumption holds a SQLite immediate write transaction while checking the
binding, state, policy and time. It claims the principal-scoped request ID,
marks the approval consumed and appends the required audit event before
commit. Separate Store connections serialize writers through SQLite.
An audit error rolls everything back. A commit error reports
COMMIT_UNCERTAIN and is never retried by this service. Inspect durable
state and audit records before deciding how to recover. A confirmed claim
does not authorize automatic re-dispatch after a crash.

Request IDs are 1–64 ASCII letters, digits, dots, underscores or hyphens,
scoped by issuer and subject. A repeated ID with the same action is rejected
as replay, and a different action is a conflict. Bindings are retained
indefinitely, including rejected and expired requests. At 10,000 bindings
new requests fail closed. Database size limits may be reached sooner.
There is no automatic eviction or reset. Any future archival design must
preserve replay protection. The M3A private-directory, local filesystem,
bounded lock and storage requirements still apply.

## Synthetic demonstration

From a configured native Linux build directory, create a fresh private
directory and run the demo with an absolute path.

```bash
demo_dir=$(mktemp -d)
./approval_demo "$demo_dir/demo.db"
```

The program creates a pending request, simulates a trusted review, commits
one claim and rejects a repeated claim. It never dispatches a tool. The
database remains in the directory for inspection. Remove the newly created
demo directory when finished. Use a fresh directory for each run.

For an interview, describe the separation between agent authentication and
human authority, the versioned action digest, the single SQLite transaction
and the distinction between a durable claim and an external side effect.
Future M3D integration must address uncertain dispatch and crash recovery.
