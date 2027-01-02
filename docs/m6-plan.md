# M6 implementation plan

M6A is [closed](m6a-closure.md) for controlled synthetic local development.
M6B1 provides the [policy publication foundation](m6b1-policy-publication.md).
M6B3 is independently approved at
[`ca2cfa7`](https://github.com/ayushrr-69/AgentGuard/commit/ca2cfa7530b4089cd8e1eba41719aa6d7f562f84)
with [integration CI](https://github.com/ayushrr-69/AgentGuard/actions/runs/53320115387).
The
[security design](m6a-management-security.md) and
[dependency preflight](m6a-dependency-preflight.md) describe the proposed
service and frontend. See the [dashboard guide](m6a-dashboard.md) for the
implemented boundary and browser verification checkpoint. Each stage requires
independent review before the next begins.

## Existing boundaries

The [gateway](m3-durable-gateway.md) authenticates tool callers and owns
authorization, durable intent, execution and settlement. The
[policy snapshot](policy-inputs.md) is immutable and parsed by
`policy::PolicySnapshot::parse`. `policy::evaluate` requires a trusted
principal. `approval::Service` binds decisions to an exact action and uses
`ApproverAuthority` to authenticate the reviewer and authorize the decision.
That interface needs a real trusted management identity implementation.
`budget::Service` exposes balances and protects reservations. The
[store](m3-storage.md) offers bounded, sequence-based audit pages for a
correlation ID. It lacks a general audit browsing API and management queries
for approvals, reservations and policy inventory. The gateway status API
is principal-scoped and does not provide administrative enumeration.

## Proposed deployment and trust boundaries

Use a React and TypeScript browser application served as static assets by a
separate local C++ management service. Prefer a small bounded HTTP adapter
with a reviewed, pinned library after evaluating existing dependencies.
The service owns management sessions and exposes a versioned JSON API.
Bind to loopback by default. Serve assets and API from the same origin.
Use authenticated operator sessions, explicit role checks on every route,
short lifetimes, revocation, secure cookie attributes appropriate to the
chosen TLS deployment, CSRF protection for mutations, strict Origin and Host
checks and no permissive CORS. Require TLS for any non-loopback deployment
and review that deployment separately. Loopback alone is not authentication.
Choose and review the concrete local login and session mechanism before
implementation. Never embed credentials in assets, URLs, logs or responses.

The management service is a trusted process with narrowly scoped access to
typed management interfaces. The browser cannot open SQLite, read protected
files or reach the credential-bearing gateway socket. Keep the agent identity,
operator identity, policy publisher and reviewer permissions distinct.
Use a separate protected management channel and OS permissions where deployed
across UIDs. Browser roles and hidden buttons are never enforcement. Do not
give the web tier arbitrary SQL, shell execution or filesystem paths.
Only the existing gateway can dispatch tools. Management status adapters
return bounded health information and never expose socket paths or tokens.

## M6A — Read-only management

Provide overview cards for gateway and model availability, active policy
version, budget summaries and pending approval count. Show explicit empty,
loading, stale, unavailable and error states. Distinguish a zero count from
an unavailable source. Display source timestamps and pagination state.
Provide audit browsing by authorized correlation and bounded sequence cursor.
Add typed, read-only C++ projections for global audit pages, pending approvals,
reservation balances and active policy summaries. Use parameterized queries,
fixed filters, stable ordering, maximum page sizes and bounded reads.
Return only authorized, redacted fields. No payloads or credentials.

Acceptance requires server-side read permissions, denied unauthenticated and
cross-role requests, pagination without duplicates, safe behavior during
concurrent appends, bounded query and response sizes, unavailable dependency
handling and accessible keyboard navigation. Test C++ projections with
synthetic databases, HTTP authorization and origin checks, and browser
loading, empty, error and pagination states. Ordinary CI uses fixtures.

## M6B1 — Policy publication foundation

Validate and durably publish immutable versions with expected-head comparison
and required audit evidence. A synthetic activation gate demonstrates
acknowledgement and blocked admission during uncertainty. Publication alone
does not activate a running gateway. See the
[transaction and activation contract](m6b1-policy-publication.md).

## M6B2 — Authenticated human approval authority

The [review coordinator](m6b2-human-approval.md) implements the synthetic
trusted-session and durable decision foundation for review. HTTP and browser
controls remain reserved for M6B3.

Integrate a separately authenticated reviewer with exact action binding,
expiry, self-approval prevention and durable decision evidence. Review
authority must remain distinct from agent and publisher authority.

## M6B3 — Secure management API and React integration

The [synthetic management implementation](m6b3-management.md) is submitted
for independent review. It retains a separate read-only deployment and has
no production activation or tool execution endpoint.

Add separate publisher and reviewer permissions. Parse proposed policy text
with the existing strict parser, show validation errors and a bounded diff,
and publish only after server authorization. Store immutable versions and
their digests. Use compare-and-swap on the published version and commit the
publication and required audit together. Reject stale edits and duplicate
versions with conflicting contents. Define gateway activation and recovery
explicitly before enabling publication. Existing requests retain their
bound policy version and stale approvals cannot authorize a changed action.

Expose pending approvals through scoped opaque management handles. Show
the authenticated principal, tool, resource, exact bound arguments where
authorized, policy version, expiry and action digest. Treat content as
untrusted display text. The server resolves the handle and obtains a
decision-specific proof through `ApproverAuthority`; never accept a
reviewer name or proof supplied by the agent. `approval::Service::decide`
enforces state transitions, expiry and distinct reviewer identity. Review
decisions do not execute tools. Record typed audit evidence without secrets
or document payloads.

Acceptance requires tests for unauthorized publication and review, self
approval, stale versions, exact binding, expiry, replay, concurrent decisions,
CSRF, failed audit commits and uncertain outcomes. Fail closed on storage
or authority errors. Test restart persistence and policy activation races.

## M6C — Synthetic interactive lab

M6C1 uses deterministic model fixtures in an isolated synthetic deployment.
M6C2 requires separate owner authorization for real-model acceptance.

Allow an authorized operator to submit bounded natural-language tasks to
the existing local model adapter. Display the actual bounded proposal,
adapter validation, gateway decision and reason, budget effects and correlated
durable audit evidence. Distinguish model refusal, invalid proposal, policy
denial, approval required, execution and uncertain outcomes. Never invent
results. Use a fresh isolated synthetic fixture with explicit policy,
documents, budgets and identities. The model never receives credentials,
approval references or trusted configuration. The lab cannot read arbitrary
paths or dispatch outside the protected gateway.

Review pending approvals through M6B authority. A decision alone never
automatically redispatches. Require an explicit bound request through the
gateway, and never retry an uncertain execution. Provide bounded adversarial
scenarios for policy override, identity substitution, traversal, unsupported
tools and budget exhaustion. Record actual observations and intended coverage
separately. Test with deterministic mock model responses in CI and run
real-model acceptance separately with owner authorization. Detect unexpected
effects and stop the lab immediately.

## Verification and deployment gates

For each stage preserve existing CTest profiles and add management API,
authorization, schema, browser and integration tests. Exercise bounded input,
malformed JSON, unsafe origins, session expiry, role separation, audit failure,
concurrent operations and service outages. Run Debug, ASan/UBSan and TSan for
C++, deterministic frontend tests and production build checks in ordinary CI.
Use separate synthetic fixtures for cross-UID deployment checks. Any privileged
hosted verification needs separate authorization and cleanup evidence.
Review dependencies, threat model and actual logs before promotion.

## Proposed toolchain and owner actions

The Windows preflight found Windows 11 build 26300, Node 24.14.0,
npm 11.9.0, CMake 4.1.2 and Git 2.50.1. WSL Ubuntu 22.04.5 runs as
ayush, UID 1000, with CMake 3.22.1, GCC 11.4, Python 3.10.12 and Git
2.34.1. WSL version was 2.5.9. Native Linux Node was absent. npm and npx resolved to Windows
shims from WSL. pkg-config and Clang were unavailable. No installation
was performed. The existing CMake cache points to separately extracted
SQLite headers and the system SQLite shared library. OpenSSL development
package 3.0.2 was present. Keep native build output outside OneDrive.

Provisional exact pins for review are Node 24.14.0, its bundled npm 11.9.0
if verified, React and React DOM 19.3.1, TypeScript 5.9.3, Vite 8.4.6,
`@types/react` 19.3.4 and `@types/react-dom` 19.3.0. Verify the bundled
npm version, package availability, peer dependencies, supported Node
engines and current advisories before approving any installation. These
are proposals, not a resolved or security-approved lockfile. Vite documents
its Node requirements in the [guide](https://vite.dev/guide/). See the
[Node release](https://nodejs.org/en/blog/release/v24.14.0),
[React releases](https://react.dev/versions),
[TypeScript 5.9](https://www.typescriptlang.org/docs/handbook/release-notes/typescript-5-9.html)
and [React type packages](https://www.npmjs.com/package/@types/react-dom).
The [Vite registry metadata](https://registry.npmjs.org/vite/latest) was
consulted for the proposed version. Recheck pins against security releases
before installation.

After authorization, install a verified native Linux Node archive in a
dedicated user-owned directory outside the repository and OneDrive. Verify
the signed Node SHASUMS against trusted release keys and the archive hash.
Resolve npm packages from the official registry in a controlled environment,
review the complete dependency tree and advisories, and commit the exact
lockfile with integrity hashes. Use `npm ci` with lifecycle scripts disabled
until individually reviewed. Keep dependency caches and generated builds
outside Git. Review any native build dependency and HTTP library before
approval. The owner must authorize installation, choose the operator login
and deployment boundary, and separately authorize any model or privileged
cross-UID verification. No paid service or API key is planned.

Suggested native location is `/home/ayush/.local/opt/node-v24.14.0`.
Keep the existing Windows installation unchanged. Check the Linux archive
architecture and signed checksums before extraction. Resolve the final
lockfile only after owner approval. Review npm audit results and registry
signatures where available. Record the resolved versions and integrity
values in the review evidence.

Owner actions are estimated at 15–30 minutes for toolchain and dependency
review, 15–30 minutes for local certificate and operator identity decisions,
and 15–30 minutes per later hosted or real-model verification authorization.
These estimates exclude implementation and remediation time. Installation,
certificate provisioning and identity setup require explicit approval.

## Residual limitations

The current store and gateway assume trusted host ownership. The management
read projections, session authority, policy publication transaction and
activation protocol do not yet exist. The audit store is not tamper-evident.
UID separation is not a network or syscall sandbox. Model behavior and
approval deception remain risks. The intermittent durable concurrency
failure remains unresolved in the [verification record](verification.md).

## Proposed management contracts

The following routes are proposals for versioned, bounded server APIs.
Their names do not grant authority.

| Route | Required permission | Result |
| --- | --- | --- |
| GET /v1/overview | observe | Health, active version and freshness |
| GET /v1/audit | audit.read | Sequence cursor, typed events and next cursor |
| GET /v1/policy | policy.read | Immutable version and rule summary |
| GET /v1/budgets | budget.read | Scoped balances and reservation states |
| GET /v1/approvals | approval.read | Scoped pending items and review handles |
| POST /v1/policy/validate | policy.publish | Bounded validation result |
| POST /v1/policy/publish | policy.publish | Expected version and new immutable version |
| POST /v1/approvals/{handle}/decision | approval.decide | Bound decision and committed state |
| POST /v1/lab/turns | lab.run | One bounded synthetic turn and observed outcome |

Use server-selected scopes, not a client-supplied principal. Apply maximum
page sizes and filter allowlists. An audit page uses a monotonic sequence
cursor and a documented live or fixed upper bound. Reject invalid cursors.
Return typed error codes and correlation IDs without internal paths. Set
cache controls to prevent caching protected responses. Enforce request size,
timeouts and rate limits before expensive operations.

The initial local login proposal uses owner-provisioned operator credentials
with a reviewed Argon2id implementation and private verifier storage.
Rate-limit login attempts and define credential rotation and recovery.
Use a server-side session, rotation, expiry, revocation and a per-session
CSRF token. Review the concrete authentication library and HTTPS certificate
provisioning before implementation. No default accounts or passwords.
Keep session secrets out of browser storage. A reviewer decision must be
bound server-side to the authenticated reviewer, exact approval and decision.
The existing authority interface needs this integration and a separately
reviewed way to issue and verify the proof.

Existing approvals store binding digests. Exact argument display requires
an additional protected review projection or immutable action record.
For the synthetic lab, store only explicitly permitted synthetic review
material in protected storage, bind it to the digest and verify it on read.
If a binding cannot be reconstructed and validated, show it as unavailable
and refuse the decision. Do not copy payloads into audit events. General
production payload review needs a separate retention and access design.

Policy publication needs a new durable version registry and activation
protocol. Define a single transaction for version insertion, active pointer
and required audit evidence. A running gateway holds an immutable snapshot,
so plan an explicit activation acknowledgement and reconcile failures before
reporting the version active. Concurrent publication uses an expected version
check. Existing approvals remain bound to their original version. Require
fresh authorization when the active policy changes.

## Stage review evidence

M6A requires a threat review of the chosen HTTP and authentication libraries,
read-projection schema tests, session and access-control tests, browser
accessibility checks and a synthetic end-to-end read demonstration.
M6B requires transactional failure, restart, race and stale-version tests
plus distinct reviewer and publisher tests. M6C requires actual gateway
outcomes and durable effects, including no execution on rejected proposals
and no automatic retry of uncertain operations. Real inference requires
separate owner authorization. Preserve all failed and mismatched cases.

The frontend is a display and input surface. Treat all model text, policy
labels and document content as untrusted text. Avoid raw HTML rendering.
Serve compiled assets from the management service in deployment. A Vite
development server may be used only for local synthetic development with
restricted host and origin settings.
