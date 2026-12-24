# Policy semantics

The policy engine is a pure function of the authenticated principal, tool, validated arguments and immutable policy snapshot. Any additional decision input must be explicit. Evaluation has no clock, random, network or filesystem dependency.

The [policy input design](policy-inputs.md) specifies principal and action identifiers, exact resource matching and rule precedence. Resource extraction must be trusted and validated before evaluation.

## Decisions

1. Reject invalid requests, unknown tools and unsupported policy versions with DENY.
2. Apply explicit denials before grants. No match yields DENY.
3. Return REQUIRE_APPROVAL for a matching approval-required grant, otherwise ALLOW for an explicit permitted grant. Where multiple grants match, approval-required takes precedence over allow.
4. Return a stable reason code and policy version with each decision. Planned codes include `INVALID_REQUEST`, `UNKNOWN_TOOL`, `EXPLICIT_DENY`, `NO_MATCH`, `APPROVAL_REQUIRED` and `PERMITTED`.

## Stateful approvals

The gateway handles approval state separately from pure evaluation. A trusted approver must authorize the exact principal, tool, canonical arguments and policy version. The server issues an opaque reference with an expiry and a unique identifier. An approval cannot override DENY.

Before dispatch, reevaluate against the current policy and reject stale or expired approvals. Consume approval and record the execution claim atomically so concurrent requests cannot both claim it. Check replay identifiers on all execution paths. A crash after claiming may leave the outcome unknown; do not automatically retry non-idempotent actions. Reconcile using executor state or service idempotency support. Exactly-once external effects are not guaranteed by approval consumption alone.
