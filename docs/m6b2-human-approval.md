# M6B2 authenticated approval foundation

The trusted in-process review coordinator is separate from the read-only
management executable. It uses the existing server-side session authority and
the explicit `approval.decide` permission. Read access and `policy.publish`
grant no decision authority. Reviewer identity is the server's
`operator/<id>` principal. Agent credentials, supplied names and synthetic
legacy approval proofs cannot authorize managed decisions.

## Review and transaction

The trusted fixture host registers a bounded synthetic action for an existing
approval. Writes must use the `synthetic:` prefix and at most 4096 bytes.
Registration verifies the existing action digest against the current managed
snapshot and durable record. Material remains in private process memory.
The prefix is a fixture convention and cannot establish that arbitrary input
is synthetic. The host must supply synthetic data only.

An authorized reviewer inspects the exact action, request ID, expiry, action
digest and policy digest. The returned random 256-bit handle is bound to that
session, approval, requesting principal, request ID, action digest, approval
expiry, policy digest, acknowledged activation incarnation and generation, and
intended decision. Handles expire within 60 seconds or
at approval expiry, whichever comes first. Both material and handles are
bounded at 128. A handle is consumed on a decision attempt. Rotation creates a
new session identity, so old handles cannot be used. The coordinator never
returns credentials or authority proofs in audit records.

The lock order is session authority, activation fence, review coordinator,
then SQLite. Revocation and rotation serialize with an in-flight decision.
Suspension and staging likewise serialize with the activation fence. Session
expiry is checked again inside the transaction before the decision. The
authorization linearization point is this final check while both authority
locks are held. A subsequent expiry does not undo an already authorized
transaction. A trusted host must not retain or asynchronously invoke these
callbacks.

The write transaction checks the current durable policy head and digest,
recomputes the action binding, compares the inspected principal, request ID
and expiry, validates the replay link and pending state,
applies the durable clock and expiry rules, and records the reviewer, decision
and typed audit event atomically. A failed audit rolls back. A commit error
propagates as uncertain and the in-memory material is quarantined. No automatic
retry occurs. After uncertainty, an operator must reconcile durable state.
After restart, sessions and review handles are gone. Pending material must be
explicitly supplied again by a trusted host and verified against the durable
binding. Operators must reconcile any uncertain prior attempt before doing so.

Schema v7 adds typed approval-decision audit outcomes and an authority-mode
record for new approvals. Historical v1–v5 approvals are classified as legacy
in bounded batches. Preexisting v6 approvals are ambiguous and remain
unclassified. Pending unclassified approvals cannot be decided through either
authority. Historical records, claims, reservations and audit sequences remain
intact. A legacy decision cannot approve a new managed record.

Approval never calls an executor. A subsequent agent request still passes the
gateway's authentication, policy evaluation, exact binding, replay, data and
budget checks. No HTTP mutation route, browser control, live policy reload or
production account is enabled.

The activation fence captures the instance incarnation and generation while
acknowledged. Suspension, staging, or uncertainty closes admission. Reactivating
even identical policy content requires a new inspection. The final session
check inside the transaction is the authorization linearization point while
the session and activation locks remain held. Revocation, rotation and
suspension that acquire their locks first prevent authorization. Those arriving
after that point wait for the decision to finish. A storage failure can still
prevent a confirmed commit.

The database must remain private and trusted. Binding checks detect inconsistent
records, including a coordinated request-ID change after inspection. They do
not protect against an attacker with unrestricted database-write access.
The optional trusted synchronization observer is for synthetic tests and must
never be exposed to clients.

Future writable HTTP routes must enforce server-selected reviewer identity,
per-session request quotas, CSRF and origin checks, bounded concurrent work,
and bounded storage waits. The current HTTP service remains read-only.

The read-only HTTPS audit serializer and reader share persisted names and
valid kind/outcome pairs. Approval decisions serialize as APPROVAL_DECISION
with APPROVED or REJECTED. Before this correction the HTTPS regression
received HTTP 400 with `invalid_request` because serialization threw
`invalid_argument` for kind 8. The same regression now checks authenticated
global and filtered reads, pagination across both decisions and forbidden access.

| Correction | Evidence |
| --- | --- |
| Audit wire compatibility | `ManagementHTTPS.approval_decision_audit`, dashboard API and view tests |
| Exact request binding | `Review.CoordinatedRequestIdentityChangeRejectsInspectedHandle` |
| Activation freshness | `Review.SamePolicyReactivationRequiresFreshInspection`, `Review.SuspensionAndNewPolicyInvalidateOldReview` |
| Authority ordering | `Review.RevocationAndSuspensionBeforeAuthorization`, `Review.DecisionAuthorizationPrecedesRevocation`, `Review.DecisionAuthorizationPrecedesRotation`, `Review.DecisionAuthorizationPrecedesSuspension` |
| Storage wait and competing reviewers | `Review.SessionExpiresWhileStorageIsHeld`, `Review.IndependentReviewersHaveOneDecision`, `Review.DurableHeadChangeRejectsOldInspection` |

## Reproduce

In the existing non-root Linux build directory, run

```sh
cmake -S /mnt/c/Users/Asus/OneDrive/Documents/ChatGPT/AgentGuard -B "$BUILD"
cmake --build "$BUILD" --target review_demo review_tests
"$BUILD/review_demo"
ctest --test-dir "$BUILD" -R '^Review\.|^ReviewDemo\.' --output-on-failure
```

Set `BUILD` to the existing Debug build configured with management enabled.
The demo creates a private temporary synthetic fixture and checks actual
document effects and audit records. No inference or external service is used.

| Acceptance | Evidence |
| --- | --- |
| Session identity, permissions, substitution | `Review.PermissionsAndSessionSubstitution` |
| Self-approval | `Review.SelfApprovalIsRejected` |
| Exact action, replay, execution boundary | `Review.DecisionAndReplayRequireMatchingGatewayAction`, `Review.RejectionNeverDispatches` |
| Material, legacy and policy identity | `Review.MaterialMustMatchAndBeSynthetic`, `Review.LegacyMaterialCannotBeUpgraded`, `Review.SuspensionAndNewPolicyInvalidateOldReview`, `Review.TamperedApprovalCannotUseInspectedHandle` |
| Session and approval expiry, clock rollback | `Review.SessionExpiryRotationAndRevocation`, `Review.ExpiryAndClockRollbackRemainFailClosed` |
| Concurrent decisions, audit failure, commit contention | `Review.ConcurrentConflictingDecisionsHaveOneWinner`, `Review.AuditFailureRollsBackDecision`, `Review.IndependentReaderCommitContentionIsUncertain` |
| Persistence, privacy, limits | `Review.DurableDecisionAndNoPayloadInDatabase`, `Review.CapacityAndInvalidHandles` |
| Migration rollback and historical ambiguity | `Review.V6MigrationIsAtomicAndDoesNotClassifyAmbiguousApprovals` |
| End-to-end synthetic effects | `ReviewDemo.Synthetic` |

The management executable remains read-only and has no execution symbols.
The coordinator is a trusted host interface. Production payload retention,
human identity provisioning, HTTP CSRF handling for future writable routes,
and deployment-wide activation coordination require separate review.
