# M3 staged plan

M2 is approved. M3A supplies standalone durable state and audit primitives.
M3B and M3C are approved. M3D is implemented and awaits independent review.
See [durable approvals](m3-approvals.md)
and [durable budgets](m3-budgets.md).

| Stage | Proposed transitions and transaction boundary | Acceptance |
| --- | --- | --- |
| M3A | A transaction changes bounded state and appends typed events, then commits both or rolls back. A failed required audit write poisons the transaction. Commit errors are uncertain until inspected. | Reopen, schema rejection, rollback, contention, invalid inputs and audit failure tests pass. |
| M3B | A trusted human decision moves a pending approval to approved or rejected. Approved records expire or transition once to consumed. Bind principal, tool, canonical arguments and immutable policy version. In one write transaction recheck expiry and binding, claim the replay ID, consume approval and append required audit. | Concurrent consumers cannot both claim; expired, changed, rejected and replayed actions never claim. Approval cannot override a deny. |
| M3C | A proposed action moves from unreserved to reserved against bounded principal and resource budgets. Reserve and record the claim in the same transaction as approval/replay checks. Settle confirmed outcomes; hold uncertain reservations for reconciliation. | Concurrent reservations cannot exceed limits. Reject disallowed data flows and oversize payloads before dispatch. |
| M3D | Reevaluate policy, atomically persist the dispatch intent with claims and required audit, then dispatch only after commit is confirmed. Record confirmed success, confirmed no-effect failure or uncertain outcome in a later transaction. Recover pending intents without automatic replay. | Audit failure prevents dispatch. Crash and uncertain-commit tests require reconciliation. External side effects require service idempotency or manual resolution. |

The database transaction cannot atomically commit an external side effect.
A crash after intent commit can leave dispatch or execution unknown.
M3B implements standalone approval claims. M3C combines claims with budget
reservations and typed audit events. The M3D gateway fails closed before
dispatch if required storage fails. It preserves the exact validated action and never retries an
uncertain non-idempotent operation automatically. M3A alone implements no
approval consumption, budget enforcement or gateway dispatch integration.
M3D provides the [integrated boundary](m3-durable-gateway.md). M4 remains
unstarted.
