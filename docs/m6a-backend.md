# M6A secure management backend

The Linux management executable is a separate read-only HTTPS process. It has
no gateway credential, socket client, executor or policy mutation route. Its
only ledger interface is `management::Reader`. Browser authentication grants
management read permissions only. The process does not establish gateway
health or an active policy snapshot, so both remain unavailable until a trusted
status bridge is separately designed and verified.

## Build

Set `AGENTGUARD_MANAGEMENT=ON` and
`AGENTGUARD_DEPENDENCY_PREFIX` to the absolute path of the reviewed private
prefix. The header hash and sodium header version are checked by CMake.
The hosted ordinary workflow builds the pinned source archives into runner
temporary storage with `scripts/prepare-management-deps.sh`. The libsodium
archive hash identifies the reviewed release whose GPG signature was checked
at the installation checkpoint. The cpp-httplib commit was unsigned. The
static library and prefix must be trusted by the builder. Keep them outside
the repository. Build without this option retains the previous components.

```bash
cmake -S . -B /home/ayush/agentguard-build/management \
  -DCMAKE_BUILD_TYPE=Debug -DAGENTGUARD_MANAGEMENT=ON \
  -DAGENTGUARD_DEPENDENCY_PREFIX=/home/ayush/agentguard-m6a-cpp-install-YlwxRI/prefix \
  -DSQLite3_INCLUDE_DIR=/home/ayush/agentguard-build/sqlite-deps/extracted/usr/include \
  -DSQLite3_LIBRARY=/usr/lib/x86_64-linux-gnu/libsqlite3.so.0
cmake --build /home/ayush/agentguard-build/management --parallel 2
ctest --test-dir /home/ayush/agentguard-build/management --output-on-failure
```

## Operator configuration

Launch with `agentguard_management DB OPERATORS CERT KEY`. Supply absolute
paths in trusted native directories. The operators file must be a regular,
single-link file owned by the service UID with no group or other permissions.
The host must protect every ancestor against replacement. The database must
meet the existing trusted-directory and rollback-journal contract. The TLS
certificate needs IP SAN 127.0.0.1. Protect its private key and ancestors.
No default operator exists.

The operators file is a JSON array of at most 64 objects with exactly `id`,
`verifier` and `permissions`. IDs use up to 64 ASCII letters, digits, dots,
underscores or hyphens. Verifiers use libsodium Argon2id13 strings with
m=65536, t=2, p=1 and fixed salt and output lengths. Permissions are independent
strings from `audit.global.read`, `approvals.global.read`,
`budgets.global.read` and `policy.read`. Unknown fields and permissions fail
startup. Operators are enrolled out of band using a reviewed libsodium
`crypto_pwhash_str_alg` implementation. Never put passwords on command lines.
Replace the protected configuration and restart to rotate, disable or change
permissions. Restart invalidates all sessions. Enrollment and recovery require
an owner-controlled procedure before production use.

## HTTP contract

Listen only on HTTPS 127.0.0.1:18443, TLS 1.2 or later. The exact Host is
127.0.0.1:18443 and mutation Origin is https://127.0.0.1:18443. Cross-site and
same-site Fetch Metadata are rejected. No CORS is enabled. POST bodies are
limited to 16 KiB; responses are bounded to 2 MiB. Responses use no-store and
restrictive security headers. No static files are served yet.

| Route | Contract |
| --- | --- |
| POST /api/v1/auth/init | Empty body, exact Origin. Returns a short-lived CSRF value and a secure pre-session cookie. |
| POST /api/v1/auth/login | JSON object with id and password, pre-session cookie and X-CSRF-Token. Returns session CSRF and sets the session cookie. |
| GET /api/v1/auth/session | Returns authenticated operator and server-selected permissions. |
| POST /api/v1/auth/rotate | Empty body, session cookie and CSRF header. Rotates token and CSRF without extending absolute lifetime. |
| POST /api/v1/auth/logout | Empty body, session cookie and CSRF header. Revokes the session. |
| POST /api/v1/auth/restore | Empty body, exact Origin, session cookie and X-AgentGuard-Request: 1. Returns the session CSRF value without rotating the session. |
| GET /api/v1/overview | Only permitted ledger summaries. Gateway and model status unavailable. |
| GET /api/v1/audit | Requires global audit permission. Optional correlation and opaque next cursor. |
| GET /api/v1/approvals | Requires global approvals permission. Persisted pending does not establish eligibility. |
| GET /api/v1/budgets | Requires global budgets permission. Bounded accounts and reservation counts. |
| GET /api/v1/policy | Requires policy permission. Unavailable without an acknowledged runtime snapshot. |

Login failures are generic. Invalid requests return 400, missing or expired
sessions 401, forbidden projections or failed CSRF checks 403, rate exhaustion
429, and unavailable sources 503. Parser errors use a generic code. Source
errors include availability and observation time. Range requests are rejected.
Error bodies contain sanitized codes. Audit cursors
are keyed to the session and filter. Pages retain the captured sequence
upper bound. Responses never contain document payloads or gateway credentials.

After a page reload, POST to `/api/v1/auth/restore` with the browser's
same-origin credentials and `X-AgentGuard-Request: 1`. Keep the returned
`csrf` value in memory and send it as `X-CSRF-Token` on logout or rotation.
The HttpOnly cookie stays in the browser. No local storage is needed.
For example, a same-origin client can restore its in-memory value with

```js
const response = await fetch("/api/v1/auth/restore", {
  method: "POST",
  credentials: "same-origin",
  headers: { "X-AgentGuard-Request": "1" }
});
if (!response.ok) throw new Error("Session restoration failed");
const { csrf } = await response.json();
```

An example forbidden response is HTTP 403 with `{"error":"forbidden"}`.
An unavailable source returns HTTP 503 with `error`, `availability` and
`observed_ms` fields. A rate-limited request returns HTTP 429 with
`{"error":"rate_limited"}`. An expired session returns HTTP 401 with
`{"error":"session_expired"}` while its bounded diagnostic record exists.

## Sessions and request boundary

The session cookie is Secure, HttpOnly, SameSite=Strict, Path=/, with no Domain.
Random 256-bit tokens are stored as keyed digests. Session CSRF values use
a domain-separated keyed hash of the token and a separate verification digest.
Restoration requires exact Origin and the custom header, and returns the same
CSRF value until rotation or expiry. Pre-login tokens are independently random
and expire after two
minutes and are single-use. Sessions expire after 15 minutes idle and eight
hours absolute. The process caps sessions and pre-sessions at 128, login
verification at two concurrent Argon2id operations, and login attempts at five
per source and account per fixed 60-second window. Five failed verifications
trigger a 15-minute cooldown. The bounded limiter includes unknown accounts.
Session requests are capped at 60 per fixed 60-second window. Rotation retains
the count, window and original expiry. CSRF-authorized logout bypasses the
quota. Expired-token diagnostics retain at most 256 digests for 15 minutes.
Session state and permissions are protected by a mutex. Permission changes
require restart. Local callers can exhaust limiter and worker capacity.
The browser must keep CSRF values in memory and never store session tokens.

The HTTP library checks framing before routing and bounds header field length
and count. The application rejects transfer encoding, content encoding,
duplicate security headers, mismatched Host/Origin and unexpected bodies.
The 8 KiB aggregate header check occurs after parsing. The library checks
the 2048-byte field length after reading each line and has a separate
32768-byte line limit. Its header count is capped at 32. Four workers and sixteen queued
connections bound concurrent work. Five-second read/write timeouts bound
individual I/O waits. They do not establish an absolute request deadline;
slow-drip clients can occupy workers longer. An independently verified absolute
deadline or additional trusted front-end boundary is a deployment obligation.
TLS handshake and parser behavior depend on the pinned library and OpenSSL.
No proxy headers are trusted by this application.
Host-only cookies are not isolated by port. The HTTPS origin and other
services on the host must be trusted. Deployment remains restricted to
controlled synthetic local testing.

## Synthetic verification

CTest uses private temporary directories, generated IP-SAN certificates and
clients that verify the certificate. No trust store is modified. The test-only
server permits an ephemeral loopback port; the production executable has no
port override. The fixture creates a synthetic ledger and synthetic operators.
Run `ctest -R 'Management(Security|HTTPS)' --output-on-failure` from the build
directory. The tests exercise all permission combinations, login, CSRF,
rotation, expiry, revocation, cursors, framing, certificate rejection, bounded
capacity and unchanged ledger bytes. The management executable does not link a
gateway dispatch interface.

For a local synthetic demonstration, run the named test cases from the build
directory. These start the test-only service, verify its certificate and
remove the temporary fixture after shutdown.

```bash
ctest -R '^ManagementHTTPS\.(auth_boundary|cursor|permissions_low)$' -V
```

To inspect the production listener with synthetic data, first choose a free
127.0.0.1:18443 port and create a fresh private directory. The fixture prints
a verifier for the synthetic password documented in the test source.

```bash
umask 077
d=$(mktemp -d)
export DEMO_DIR="$d"
python3 - <<'PY'
import json, os, subprocess
from pathlib import Path
d = Path(os.environ["DEMO_DIR"])
v = subprocess.check_output(["./management_fixture", str(d / "ledger.db")], text=True)
(d / "operators.json").write_text(json.dumps([{
    "id": "synthetic", "verifier": v,
    "permissions": ["audit.global.read"]
}]))
PY
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -days 1 -keyout "$d/key.pem" -out "$d/cert.pem" -subj /CN=127.0.0.1 \
  -addext subjectAltName=IP:127.0.0.1
./agentguard_management "$d/ledger.db" "$d/operators.json" "$d/cert.pem" "$d/key.pem"
```

Stop with Ctrl-C. The automated HTTPS test client in
`tests/management_https_test.py` demonstrates login and verified requests.
After stopping, remove only the fresh directory named by `d`. This procedure
uses synthetic credentials and never changes system certificate trust.

## Deployment obligations

The service currently has no trusted policy/status bridge, browser assets or
operator enrollment UI. It does not publish policies, decide approvals or
execute tools. The React application will use same-origin API requests,
render all values as text and display unavailable and empty states distinctly.
A production deployment needs reviewed enrollment, certificate distribution
and rotation, native filesystem permissions, resource exhaustion testing and
separate OS identity isolation. Same-UID access is not a sandbox. Ledger
observations do not establish authorization or runtime health. The historical
intermittent durable-concurrency failure remains unresolved.
