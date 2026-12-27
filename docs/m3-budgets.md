# M3C durable budgets and data controls

This standalone subsystem combines policy, replay, approval, budget and audit
checks in one SQLite write transaction. It performs no tool execution. The
M3D integrates these primitives into the protected gateway transaction.
The standalone API remains available to trusted host code.

## Design checkpoint

The trusted host supplies an immutable configuration when constructing the
service. It contains exact principal (issuer and subject) limits, global
document-ID limits and an allowlist of document IDs. Every supported action
requires one principal limit and one document limit. The service installs
the configuration once in the private database and checks its fingerprint
on subsequent opens. There is no request-facing mutation or reset API.
Changing limits requires a future reviewed administrative migration.

Each operation costs one integer unit against both accounts. Limits are
1 through 1,000,000,000 units. Available equals limit minus spent minus
reserved. No agent-supplied cost is accepted. At most 1,024 configured
accounts and 10,000 permanent request bindings are supported. Database
page and operation limits also apply. A missing account fails closed.
For example, with a principal limit of 3 and document limit of 2, two
reservations exhaust that document even if the principal has one unit left.
Success moves a unit from reserved to spent. Confirmed no-effect releases
it. Uncertainty retains it indefinitely.

The transaction validates the complete action and current policy, enforces
the document allowlist, checks the principal-scoped request binding and
approval where required, checks both accounts, claims the request, consumes
the approval, reserves units and appends typed audit events. The transaction
commits once. Direct ALLOW uses the same replay table as M3B. An existing
pending approval cannot be bypassed by switching to ALLOW. A matching
expired approval is durably expired even when budget is unavailable.
Denied policy and invalid data never reserve. An uncertain commit is never
retried automatically. M3B's standalone API remains available for its
existing callers. M3D must use only this integrated path for dispatch.

Reservations move from RESERVED to CONFIRMED_SUCCESS, CONFIRMED_NO_EFFECT
or UNCERTAIN. Trusted reconciliation may move UNCERTAIN to either confirmed
outcome. Repeating the same outcome is idempotent. Conflicting terminal
outcomes are rejected. Settlement requires a trusted authority to authorize
the exact reservation ID, outcome and reconciliation mode. Proofs are never
stored. A no-effect result never restores approval or replay eligibility.
There is no timer-based release or recovery worker.

Only document.read and document.write are supported. The M3B canonical
action validator checks IDs, argument consistency, UTF-8, NUL and the
65,536-byte content bound. The allowlist restricts exact document IDs.
Email remains synthetic approval data and cannot reserve. These controls
do not classify content, detect prompt injection or provide comprehensive
DLP. Filesystem confinement remains the executor's responsibility.

Schema v3 extends typed audit outcomes and adds configuration, accounts and
reservations. Schema v4 adds principal and document ledger indexes.
The v1-to-v2 migration remains supported. The v2-to-v3
migration preserves existing records and sequence values in one immediate
transaction, copying audit rows in bounded sequence batches under the
existing page and progress limits. Failure rolls back the whole migration.
Each copied audit row is validated against the source version, including
its types, positive sequence and timestamp, correlation and event pair.
The v3-to-v4 index migration is transactional. It checks the 10,000
reservation cap before building indexes and uses a one-time finite
1,000,000-VM-instruction progress budget per index. Ordinary statements
retain their 100,000-instruction budget.
The trusted private database, clock, policy publisher, authenticated
principal and settlement authority remain deployment assumptions. No
external effect is established by a reservation or settlement record.

## Error precedence

Unsupported tools, malformed actions and invalid request IDs fail data
validation first. The current policy is checked before the allowlist,
replay and approval checks. A policy denial always prevents a reservation.
Approval binding and expiry are checked before budget availability.
Matching expired approvals are committed as expired. Missing accounts and
exhausted accounts have distinct errors. A failed transaction never returns
a reservation. Storage and clock errors propagate and uncertain commits
require inspection before any new attempt.

## Synthetic demonstration

From the native Debug build directory, use a new private directory.

```bash
demo_dir=$(mktemp -d)
./budget_demo "$demo_dir/demo.db"
```

The demo reserves two units, records success and no-effect outcomes,
retains an uncertain hold, rejects a replay and an oversized payload,
and reopens the database. It leaves the synthetic database in the new
directory for inspection. Remove that directory when finished.

## Acceptance evidence

| Requirement | Tests |
| --- | --- |
| Accounts and limits | `Budget.AccountsForPrincipalAndDocumentTogether`, `PrincipalLimitAndIndependentPrincipals`, `MissingAccountAndMaximumIntegerLimit`, `TrustedConfigurationIsBoundAndValidated` |
| Atomic authorization | `ApprovalIsConsumedOnlyWithBudgetAndAudit`, `DenyBindingAndExpirationFailClosed`, `ExistingM3BReplayCannotBeBypassed`, `AuthorizationAuditFailureRollsBackAllClaims`, `StorageFailureAndUncertainCommitDoNotClaim` |
| Settlement | `SettlementIsAuthorizedIdempotentAndTerminal`, `UncertainRetainsUntilTrustedReconciliation`, `SettlementAuditFailureRollsBackAccounting`, `SettlementAuthorityMustBindIdOutcomeAndReconciliation` |
| Concurrency | `FinalUnitContentionOneStore`, `FinalUnitContentionIndependentStores`, `ConcurrentReleaseAndReservationRemainBounded` |
| Data controls | `DataControlsRejectInvalidFlowsBeforeReservation`, `PermittedDocumentBoundaryAndValidReadWrite` |
| Persistence and migration | `DirectReplayConflictAndReopen`, `MigratesV2PreservingApprovalsReplayAuditAndClock`, `FailedV2MigrationLeavesOriginalIntact`, `MalformedAccountsAndReservationsFailClosed` |

Each final-unit test starts four contenders against one available unit,
then four callers settle the winning reservation. The independent-store
test uses two SQLite connections. A separate two-thread test races release
against a new reservation. These exercise selected schedules.

## Accounting validation

Before reservation, settlement or a balance read, the service compares
stored counters with the relevant principal and document ledger ranges.
Confirmed success contributes to spent. RESERVED and UNCERTAIN contribute
to reserved. Confirmed no-effect contributes neither. It also checks the
reservation state, configured counterpart accounts, replay link and
binding digest. Inconsistency fails closed without repairing records.

The two indexes support keyset batches of 256 rows. Each affected range
contains at most 10,000 reservations, so validation is linear in the
relevant ledger size, with indexed replay lookups and SHA-256 checks per
row. A busy principal or document can make a transaction substantially
more expensive and hold the write lock longer. The full-capacity test
exercises 10,000 valid reservations and index migration. The database
remains trusted. These checks do not protect against an administrator
rewriting the ledger and its hashes together.
