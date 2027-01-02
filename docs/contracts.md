# Contracts

The legacy M2A in-process request contract uses `tool` and `arguments`
with the credential passed separately. See [gateway core](gateway-core.md)
for exact schemas and limits and [local transport](local-transport.md) for
the implemented M2C framing. The following JSON examples illustrate a
future application-level contract.

The operational M3D wire contract adds a principal-scoped `request_id` and
optional `approval_id` to `tool` and `arguments`. See the
[durable gateway contract](m3-durable-gateway.md). The email example below
is illustrative and has no executor.

M2B implements the typed executor interface for registered Linux files. The
host supplies the immutable ID mapping and private storage directory. See the
[filesystem contract](filesystem-executor.md) for permissions and outcomes.

These JSON examples describe a proposed application-level contract.

## Request

```json
{
  "schema_version": 1,
  "request_id": "example-request-001",
  "tool": "email.send",
  "arguments": {
    "to": "recipient@example.test",
    "subject": "Synthetic update",
    "body": "Local demonstration only."
  }
}
```

The gateway obtains the principal from verified credentials and selects the policy snapshot. Neither is trusted from caller arguments. Request IDs are correlation values scoped to the authenticated principal and validated server-side. Approval references are opaque server-issued values passed through a separately authenticated approval flow.

## Decision

```json
{
  "schema_version": 1,
  "request_id": "example-request-001",
  "decision": "REQUIRE_APPROVAL",
  "reason_code": "APPROVAL_REQUIRED",
  "policy_version": "example-policy-v1",
  "approval_reference": "example-opaque-reference"
}
```

The reference is present only for an approval workflow and is never sufficient without authentication and binding checks. A decision is not a reusable execution credential.

## Validation and binding

Define an allowlisted schema and size limits per tool. Reject unknown fields, duplicate JSON keys, invalid encoding and unsupported versions. Define a single canonical representation for validated arguments, including string and number handling, before implementing approval binding. Reject ambiguous representations. Use established serialization and cryptographic libraries if hashing is needed. Store the immutable validated action server-side and dispatch that same action. Policy versions must identify immutable snapshots.

The standalone [M3C budget contract](m3-budgets.md) accepts document actions,
a principal-scoped request ID and a trusted policy snapshot. Its reservation
reference is not an execution credential. Settlement requires an authorized
outcome proof bound to the reservation and outcome.
## Authenticated approval review

The trusted [M6B2 coordinator](m6b2-human-approval.md) accepts an authenticated
server session and a scoped, single-attempt review handle. It verifies the
exact managed-policy action binding and commits the decision with typed audit
evidence. The handle confers no execution permission. An agent must submit
the matching request through the durable gateway after approval.

The opt-in [M6B3 HTTP contract](m6b3-management.md) maps server-authenticated
publisher and reviewer sessions to bounded policy and review operations.
Mutation responses distinguish confirmed results, conflicts and uncertainty.
