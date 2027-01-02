# M6B3 synthetic management composition

The existing read-only service remains a separate executable with its
storage and execution symbol checks. The opt-in synthetic management
executable owns one Store, publication service, activation fence and review
coordinator in one process. It has no tool executor or gateway transport.
Do not run a second writer against the same live ledger. The owner must supply
a private database directory, operator verifiers and TLS material.

Sessions select publisher and reviewer identities on the server. Mutations
require same-origin HTTPS, CSRF and independent permissions. The session lock
precedes the activation fence, review coordinator and SQLite. The final
session-validity check occurs after acquiring storage, before mutation.
Revocation and rotation serialize with that authorization point. A session
that expires while waiting for storage cannot authorize a change.
The synthetic operation gate is acquired before these locks and is never
acquired from inside them. Read-only status access uses the same gate.

Publication closes admission before attempting the durable compare-and-swap.
Publication never acknowledges activation. A trusted host must reconcile
and acknowledge a staged generation separately. Failure or uncertainty
leaves admission closed. Requests already admitted retain their immutable
snapshot. No HTTP route can acknowledge activation or dispatch a tool.
Synthetic review material is process-local, checked against the private
ledger and never retained as production payload storage. An uncertain
mutation requires manual reconciliation without automatic retry.

Browser references are session-sealed and review handles are single-use.
The browser never supplies publisher or reviewer identity. Bound action
content is displayed as untrusted text. The database and host remain
trusted, and unrestricted database writers are outside this boundary.

## HTTP contract

The opt-in `agentguard_management_synthetic` executable binds
`127.0.0.1:18443` with HTTPS. The read-only `agentguard_management` retains
its separate link boundary and exposes no mutation routes. The synthetic
executable requires a fresh private database path. It does not attach a
gateway, executor or model.

All routes use the existing secure, HttpOnly, SameSite=Strict session cookie.
POST requests require the exact loopback Origin and a valid
`X-CSRF-Token`. JSON bodies require `Content-Type: application/json`.
The service checks Host, rejects duplicate sensitive headers and malformed
framing, and bounds worker and queue counts. The synthetic request body limit
is 400,000 bytes, with policy text limited to 65,536 bytes. The read-only
service retains its 16,384-byte request limit. Responses are bounded at 2 MiB.
Existing session quotas apply. Mutations admit one operation at a time and
return 429 when busy.

| Route | Permission and body | Result |
| --- | --- | --- |
| GET /api/v1/manage/policy | policy.publish | Published version, digest, text, activation state and acknowledged active version or null |
| POST /api/v1/manage/policy/validate | policy.publish, `{text}` | Version, canonical digest, added/removed/changed counts and current head; no publication |
| POST /api/v1/manage/policy/publish | policy.publish, `{text,digest,expected,confirm:true}` | Confirmed status, 409 conflict, or 503 uncertainty |
| GET /api/v1/manage/reviews | approval.decide and approvals.global.read | Eligible synthetic pending references and summary |
| POST /api/v1/manage/reviews/inspect | same permissions, `{reference,approve}` | Verified action, digests, expiry times and decision-specific handle |
| POST /api/v1/manage/reviews/decision | same permissions, `{handle,approve,confirm:true}` | Confirmed approved/rejected state, conflict or uncertainty |

Unknown fields and duplicate JSON keys are rejected. Policy validation errors
contain an allowlisted reason and optional rule index. The server resolves
random references inside session-sealed tokens. Approval IDs, operator
identities and authority proofs are never supplied by the browser. Handles
are bound to the session, exact action and activation generation. Inspection
does not authorize execution. A decision consumes the handle even if commit
fails. The client never automatically retries a mutation.

Publication suspends admission before the durable operation. A successful
publication is shown as suspended with no acknowledged active version.
There is no HTTP activation endpoint. A failed or uncertain publication
also leaves admission closed. An uncertain head is shown as unknown and
requires trusted reconciliation. This synthetic composition starts with a
fresh fixture and cannot resume a previous deployment. Production recovery,
durable review-material retention and live gateway reload remain outside scope.

## Local demonstration

Use the existing non-root WSL build with management and dashboard enabled.
Set `BUILD` to that native build directory and run

```sh
cmake --build "$BUILD" --target agentguard_management_synthetic management_fixture
python3 -I -S -B scripts/m6b3-demo.py --build "$BUILD"
```

Open the printed loopback address. Compare the temporary certificate's
public-key pin before accepting a local browser exception. The private
login JSON contains the randomly generated synthetic passwords for
`reader`, `publisher` and `reviewer`. Do not copy it into Git.
Sign in as reader to check read-only navigation. Sign in as reviewer to
inspect and confirm one approval and one rejection. Inspect the audit
explorer. Then sign in as publisher, change `policy_version` in the editor,
validate, and confirm publication. The new version remains suspended.
Publishing first makes the original review handles stale. Restart the
demonstration for a fresh fixture if needed. Ctrl+C stops the service and
removes the private temporary directory. No certificate trust store is changed.

## Acceptance evidence

The `ManagementMutations` HTTPS tests cover policy validation and CAS,
concurrent publication, audit rollback, actual commit contention, role
separation, CSRF and origin checks, session rotation and handle replay.
`Review.PublisherExpiryDuringStorageWaitCannotPublish` and
`Publication.FinalAuthorizationRejectsWithoutWriting` cover final
authorization. Existing review tests cover expiry, self-approval, activation
generation, conflicting decisions and uncertain commits. The synthetic
symbol check excludes gateway, executor and model interfaces.

The dashboard tests cover strict response decoding, role navigation,
confirmation, uncertainty and accessibility. The real HTTPS browser scenario
checks both decisions, publication, audit and the suspended state. Its fixture
checks durable decision and version counts and zero dispatch and budget
effects after shutdown. Sanitized screenshots are in
[the evidence directory](screenshots/m6b3/).
