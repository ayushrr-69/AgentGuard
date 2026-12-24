# Policy input design

This is the proposed M1 contract. No evaluator or policy loader exists yet. The gateway will authenticate the caller and construct validated inputs. The future pure evaluator receives the principal, registered action, resolved resources and an immutable policy snapshot.

## Identifiers and resources

- A principal is an opaque, case-sensitive `(issuer, subject)` pair from verified identity. Both fields are nonempty strings. The gateway supplies them from its authentication context. Tool arguments cannot set them.
- A `tool_id` is a registered, case-sensitive identifier such as `email.send`. The registry maps it to an `action_id`, such as `send`, and a validation and resource-extraction contract. The caller cannot choose an independent action identifier.
- A resource is a typed pair such as `(email_recipient, recipient@example.test)`. Each action supplies at least one resource through its trusted extractor. For multiple resources, evaluate every resource. Unknown types or missing resources are invalid.
- M1 uses exact matching of canonical identifiers. No glob, substring, regular expression or path-prefix matching is supported. Each resource type defines its canonical form before use. For email, preserve the local part and normalize the domain to lowercase. Filesystem tools require a separate safe resolution design before use. A string match alone cannot prevent traversal or filesystem races.

## Rules and snapshots

A rule has a unique `rule_id`, `effect` (`deny`, `allow` or `require_approval`), one exact principal, one `tool_id`, one `action_id` and one typed resource. A rule matches only when every field matches. For example, a `require_approval` rule can match the principal `(local, agent-1)`, tool `email.send`, action `send` and resource `(email_recipient, recipient@example.test)`.

The policy snapshot contains a schema version, an immutable `policy_version` and a collection of rules. The trusted policy publisher assigns a unique version to each snapshot and must never reuse it for different content. The gateway chooses the snapshot. The client cannot override it. Reject an entire snapshot with duplicate rule IDs, unknown fields, unsupported versions, invalid effects or invalid identifiers. Do not partially load it.

## Evaluation

Validate inputs and reject unknown fields, duplicate keys, invalid encoding and unsupported identifiers. An unknown tool is denied. For valid input, any matching deny rule on any resource yields DENY. Otherwise every resource must match at least one grant. If any resource lacks a grant, return DENY. If any matching grant requires approval, return REQUIRE_APPROVAL. Otherwise return ALLOW.

Use stable reason codes in this order of precedence: `INVALID_REQUEST`, `UNKNOWN_TOOL`, `EXPLICIT_DENY`, `NO_MATCH`, `APPROVAL_REQUIRED`, `PERMITTED`. Invalid snapshots are rejected at load time and never evaluated. Return the snapshot version with a decision when a valid snapshot is available.

Evaluation depends only on explicit inputs and the snapshot. Rule order must not affect the result. No clock, random source, I/O or mutable global state may influence the decision. Approval expiry, replay tracking and execution are stateful gateway responsibilities. See [policy semantics](policy-semantics.md) and [contracts](contracts.md).
