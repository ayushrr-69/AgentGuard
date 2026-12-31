# M6A management security design

The read foundation and the candidate [HTTPS management backend](m6a-backend.md)
implement the read-only portion of this design. The candidate
[dashboard](m6a-dashboard.md) uses embedded static assets. The policy
publisher and approval decision endpoints remain unimplemented.
The backend document records the implemented contract and remaining limits.

## Read projections

`management::Reader` opens a separate SQLite read-only connection per call.
It never constructs a `storage::Store`, initializes a database or migrates it.
The trusted host supplies an absolute path in a protected native directory.
Protect the directory and all ancestors against replacement. Use the existing
rollback-journal deployment; do not deploy this reader against an arbitrary
database or assume SQLite WAL sidecar handling is mutation-free. The final
database symlink is rejected. Ancestor integrity remains a host obligation.

Queries use fixed SQL and bound values, a short busy timeout, SQLite length
limits, a progress budget and a read transaction. The application ID, schema
version, strict table columns and returned field types are checked. A busy,
interrupted, missing or malformed store is unavailable or incompatible, never
a fabricated empty result. Observation time is the time of the query, not a
claim about gateway liveness. Permission flags must be constructed by the
trusted server after authentication. They are not request parameters.

Global audit access is required even when filtering by correlation. Existing
audit rows do not establish principal ownership. Pages are ordered by
sequence, with an optional validated correlation filter. The first page
captures the maximum sequence in its transaction. Continuations retain that
upper bound and filter, so later appends appear only in a new browse. The
future HTTP layer must authenticate or integrity-protect cursors and bind them
to the session and scope. A cursor is not an authorization grant.

Pending approvals expose only principal, request ID and deadline to operators
with global approval visibility. Budget accounts and reservation counts require
global budget visibility. Lists have a 128-item cap and report truncation.
Queries never select document payloads, credential material or approval secrets.
Policy summaries require an explicitly acknowledged runtime snapshot from a
trusted gateway host. No config-file version is assumed active. If no snapshot
is available, report unavailable. The library does not establish that provenance
itself. The host must supply it and an activation timestamp.

## Proposed service

Use [cpp-httplib v0.73.0](https://github.com/yhirose/cpp-httplib/releases/tag/v0.73.0)
(MIT), pinned to commit `ed77289bd395e72632b1b6870521cce2a590ad41`.
The upstream Git blob ID for `httplib.h` is
`0ebc64674ff292a565437bf6c534816f06341bf5`. Verify the commit/tree and blob
before vendoring and record a SHA-256 of the reviewed bytes before building.
Enable OpenSSL HTTPS with the existing OpenSSL 3.x dependency. Review the
[upstream advisories](https://github.com/yhirose/cpp-httplib/security/advisories)
and supported TLS library patch level again before installation. The public
advisory API search was incomplete for C++ packages, so absence of matches is
not proof of safety.

The [upstream advisory list](https://github.com/yhirose/cpp-httplib/security/advisories)
includes historical request-smuggling and TLS issues. For example,
[GHSA-jv63-rm9j-6jwc](https://github.com/yhirose/cpp-httplib/security/advisories/GHSA-jv63-rm9j-6jwc)
identifies version 0.38.0. Do not enable proxy trust, compression or arbitrary
static file serving. Reject ambiguous framing and unexpected bodies, close
connections after requests, and test these cases before exposing the service.

Use [libsodium 1.0.23](https://doc.libsodium.org/) (ISC), upstream tag
`1.0.23-RELEASE` resolving to commit
`b31e16007ab367999aa20228e6e47bb069dd0693`. Verify the upstream signed
release and independently record its archive SHA-256 before any build.
Review [upstream security information](https://github.com/jedisct1/libsodium/security)
and distribution advisories again at the installation gate. No package was
installed in this phase. Use `crypto_pwhash_str_alg` with Argon2id13 and
`crypto_pwhash_str_verify`, calibrated resource limits and
`crypto_pwhash_str_needs_rehash`. Never implement password hashing or
cryptographic primitives locally. Use `randombytes_buf` for tokens and
`sodium_memcmp` for constant-time token comparisons.

[CVE-2025-69277](https://www.cve.org/CVERecord?id=CVE-2025-69277)
concerns older Ed25519 point validation. The proposed password and token
operations do not use that API. Review release fixes and distribution notices
before selecting the actual build. The upstream advisory page reported no
published advisories during this preflight, which does not cover all CVE feeds.

The service binds only to `127.0.0.1:18443` using HTTPS. Require the exact
Host `127.0.0.1:18443`, and exact Origin
`https://127.0.0.1:18443` for browser mutations. Reject cross-origin browser
requests and cross-site Fetch Metadata. Do not enable CORS. Validate Host
before routing and reject malformed or duplicate security headers. Localhost
alone is not authentication. A certificate with IP SAN `127.0.0.1` is required.
The owner may generate a local certificate outside the repository with
`openssl req -x509 -newkey rsa:3072 -sha256 -days 30 -nodes -keyout server.key -out server.crt -subj /CN=127.0.0.1 -addext subjectAltName=IP:127.0.0.1`
in a fresh private directory with umask 077. Review and explicitly trust the
certificate in the intended browser using the owner's approved procedure.
Never disable TLS verification or silently modify system trust. Rotate before
expiry and revoke trust when retiring the deployment.

Operator accounts are provisioned out of band in a private server-side store.
Use distinct operator IDs and explicit permissions `audit.global.read`,
`approvals.global.read`, `budgets.global.read` and `policy.read`.
Read-only viewers receive only assigned permissions. Future publishers and
reviewers require separate permissions and authority checks; the agent cannot
act as reviewer. Do not trust client-provided identity or role fields.
The production identity store, enrollment, recovery and account lifecycle need
their own review before enabling login.

Login verifies Argon2id hashes with bounded concurrent verification, generic
failure messages and rate limits. Use a per-source and per-account limiter
with bounded memory, at most 5 attempts per minute and a 15-minute cooldown
after repeated failures. Rate-limit all routes to 60 requests per minute per
session and cap concurrent requests. Avoid account enumeration. Restrict
headers to 8 KiB, bodies to 16 KiB, response pages to 128 rows, and socket
read/write deadlines to 5 seconds. Bound the worker pool to 4 and queue to 16.
Verify library support and test rejection under load before deployment.

Create a random 256-bit opaque session token after successful login. Store
only its keyed digest server-side, with operator ID, permissions and expiry.
Use a `__Host-agentguard` cookie with Secure, HttpOnly, SameSite=Strict and
Path=/, without Domain. Rotate on login and reauthentication. Expire after
15 minutes idle or 8 hours absolute, and revoke on logout, account disable,
permission changes or server restart. Cap active sessions and expire them
server-side. Never log cookies or tokens. Require a separate random
session-bound CSRF token in a custom header for mutations, checked in constant
time. For login require exact Origin and a short-lived pre-session CSRF token.
Rotate CSRF tokens with the session. No credentials appear in URLs.

Serve static assets from an immutable allowlisted build directory. Use
Content-Security-Policy with default-src 'self', object-src 'none',
base-uri 'none', frame-ancestors 'none', and no inline scripts. Add
X-Content-Type-Options nosniff, Referrer-Policy no-referrer, a restrictive
Permissions-Policy and Cache-Control no-store for authenticated responses.
Render all text as text. No external fonts, scripts or URLs.

Proposed GET routes are `/api/v1/overview`, `/api/v1/audit`,
`/api/v1/approvals`, `/api/v1/budgets` and `/api/v1/policy`.
Each checks server-side permissions and returns a typed bounded projection,
availability and observation time. Missing status is unavailable, never
healthy by default. Use 401 for unauthenticated, 403 for forbidden, 400 for
invalid filters and 503 for unavailable sources. No arbitrary SQL or paths.
Do not expose the gateway socket or its credentials to the browser or web
process. A separate trusted status bridge may supply bounded runtime status
and acknowledged policy snapshots without execution authority. Its IPC and
OS permissions need deployment review. Only the gateway dispatches tools.

## Acceptance gates

M6A read tests cover permissions, malformed cursors and filters, append-stable
pages, invalid storage, bounded output and unchanged database bytes. Future
HTTP tests must cover TLS, Host/Origin, CSRF, session expiry and revocation,
rate limits, role separation, unavailable and empty states. Browser tests
must cover keyboard navigation, focus, accessible labels and pagination.
M6B and M6C remain unstarted. Cross-UID deployment and the complete web
boundary require separate verification. The historical intermittent durable
concurrency failure remains unresolved.

## Read foundation correction contract

Every query checks the exact shared v5 DDL for all 13 named objects, including
primary keys, uniqueness, CHECK constraints and required indexes. Additional
objects and altered definitions are rejected. This matches the durable store's
strict schema contract without opening a writable Store. The lookahead row
is validated before returning a continuation. This assumes a trusted database
file and filesystem; DDL checks do not authenticate a hostile SQLite file.

Principal parts, request IDs and document IDs use the same internal validators
as durable approval and budget operations. Principal parts allow printable
ASCII including colon. Request IDs use the durable 64-byte limit. Document
IDs use the durable 128-byte limit and reject reserved names.

The reservation count query has a separate bounded progress allowance of
10,000 callbacks at 100 SQLite instructions per callback, after checking the
10,000-row ledger bound. Other queries retain the 1,000-callback allowance.
The busy timeout remains 50 ms. An interrupted query fails closed.

Persisted pending means state 1 in storage. A past deadline does not change
that state in this reader and does not establish current approval eligibility.
The gateway and approval service remain authoritative for expiration, binding
and authorization. Ledger observations are not gateway health, permission to
execute, or a guarantee that a live request will succeed.
