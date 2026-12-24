# Policy input contract

The M1 library accepts policy JSON in memory and structured evaluation requests. It does not authenticate principals or extract resources from external tool arguments. A future gateway must do both using trusted context before calling the evaluator.

## Schema

The root has exactly `schema_version` (integer 1), `policy_version` (identifier) and `rules` (array). Each rule has exactly `rule_id`, `effect`, `principal`, `tool_id`, `action_id` and `resource`. A principal has exactly `issuer` and `subject`. A resource has exactly `type` and `id`. Effects are `allow`, `deny` and `require_approval`. See [example](../examples/policy.json).

Principal identity is the exact case-sensitive issuer/subject pair. Both are nonempty printable ASCII without spaces, up to 128 bytes. Other identifiers use ASCII letters, digits, `.`, `_`, `:` and `-`, start with a letter or digit and have a maximum length of 128 bytes. Resource IDs use nonempty printable ASCII without spaces, up to 128 bytes. The trusted registry defines resource types and validates their IDs. The synthetic email type requires one `@` and a lowercase domain. Document IDs use the identifier syntax. The caller must supply canonical resource IDs. The library rejects noncanonical values and performs no normalization.

The built-in immutable registry maps `email.send` to `send` and `email_recipient`, `document.read` to `read` and `document_id`, and `document.write` to `write` and `document_id`. Rules must name the matching action and resource type. Requests contain a tool ID and resources; the evaluator derives the action from this same registry. There is no registry injection or alternate registry at evaluation time. These entries describe synthetic operations and provide no adapters.

## Limits and errors

Policy input is limited to 1 MiB, 8 nested containers, 4096 rules and 256 bytes per JSON string or key. The tighter identifier limit is 128 bytes. Requests contain 1–64 unique typed resources. These bounds limit memory consumption and linear scan work. JSON must be valid UTF-8. Duplicate keys are rejected as each key is read, before the DOM can overwrite a value. Unknown or missing fields, wrong types, invalid identifiers and duplicate rule IDs reject the entire snapshot. Empty rules are valid and deny all requests.

The byte limit is checked before parsing. The nlohmann/json DOM parser invokes the callback on container start, keys and scalar values. We count array elements before their DOM insertion, limiting every array to 4096 elements and returning `too_many_rules` for the root rules array. Objects are limited to six members, the largest valid schema object. Depth is checked at container start. The callback rejects long strings and duplicate keys before insertion, but the lexer has already decoded and may have allocated the entire token. The DOM and temporary key sets can also consume more memory than the input size. The 1 MiB input bound limits the source size, not peak heap usage. This is not a streaming parser or a strict allocation budget.

`PolicySnapshot::parse` returns a variant of a snapshot or `ParseError` with a stable error code and optional zero-based rule index. Errors omit raw policy values. Unexpected failures such as allocation failure propagate. Callers must fail closed on exceptions.

## Ownership and evaluation

Snapshots own their strings and rules through shared immutable storage. Copies and moves retain valid snapshots, including the source of a move. References returned by accessors remain valid while a snapshot sharing that storage lives. No mutable rule access is exposed. Concurrent reads and evaluations are safe when callers do not concurrently assign to the same snapshot object or mutate request data.

Policy versions identify immutable snapshots. A future trusted publisher must ensure global uniqueness and never reuse a version for different content. The library cannot enforce uniqueness across separate parses. The registry is fixed for the compiled library, so a snapshot cannot be evaluated with an alternate registry.

Rules match exact principal, registered tool, derived action and typed resource. Every resource needs a grant. Any explicit deny wins, then any missing grant denies, then any approval-required grant requires approval. Rule and resource order do not affect the result. No wildcard, prefix or substring matching is supported. See [policy semantics](policy-semantics.md).

## Public API

Include `agentguard/policy.hpp` and link `agentguard_policy`. `PolicySnapshot::parse` accepts a string view and returns `std::variant<PolicySnapshot, ParseError>`. A parse error contains a `ParseErrorCode` and an optional zero-based rule index. Errors include size, depth, string length, JSON syntax, duplicate keys, schema, version, identifier, tool, action, resource, duplicate rule ID and rule count failures. Rule indices are available for rule validation failures. Allocation failures may throw.

`evaluate` accepts a const snapshot and const `Request`. A request contains a `Principal`, tool ID and vector of `Resource` values. The returned `Result` contains `Decision`, `Reason` and the policy version. `to_string` converts the enums to stable uppercase names. `find_tool` returns a pointer to a static definition or null. The snapshot's `version()` and `rules()` views borrow storage from the snapshot.

Request validation first checks principal, tool and resource identifier structure, resource count and duplicate entries. Failure yields `INVALID_REQUEST`, even if the tool is unknown. For a structurally valid request, an unregistered tool yields `UNKNOWN_TOOL`. A registered tool with an incompatible resource type or noncanonical resource ID yields `INVALID_REQUEST`. Tool-specific checks require a known tool and therefore follow lookup.

```cpp
using namespace agentguard::policy;
auto parsed = PolicySnapshot::parse(policy_json); // caller supplies JSON bytes
if (const auto* snapshot = std::get_if<PolicySnapshot>(&parsed)) {
    Request request{{"local", "agent"}, "document.read", {{"document_id", "public"}}};
    Result result = evaluate(*snapshot, request);
    // Dispatch is outside this library. Handle exceptions by denying access.
}
```

The [example policy](../examples/policy.json) grants `public`, requires approval for `reviewed` and denies `restricted`. The `PolicyEvaluator` tests demonstrate all three decisions using the actual evaluator. The engine does not prove that request identity or resources are authentic.
