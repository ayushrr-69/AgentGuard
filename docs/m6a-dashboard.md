# M6A synthetic management dashboard

The dashboard is a read-only React and TypeScript client for the existing
loopback HTTPS management service. The service remains the authority for
operator permissions. The browser receives a secure HttpOnly session cookie
and an in-memory CSRF value. It never receives gateway credentials, database
paths or tool execution interfaces. The browser cannot publish policy or
decide approvals.

## Boundaries

Vite produces one JavaScript bundle, one stylesheet and an HTML entry point.
The optional CMake build step validates and embeds these assets into the
management executable. Runtime serving uses exact allowlisted paths and fixed
MIME types. The service never resolves a request against the filesystem.
Same-origin requests, restrictive CSP, no redirects, bounded JSON responses
and text-only rendering reduce exposure. UI navigation is a convenience and
server-side authorization applies to every API route.

Session restoration uses the existing CSRF restoration endpoint. A limited
restoration does not imply authentication. Logout failures remain unconfirmed
until the service confirms revocation. Rotation failures require restoration.
No session secrets or passwords are stored in browser storage. Requests are
not automatically retried. Views refresh on demand without polling.

Gateway and model status remain unavailable until a trusted status bridge
exists. Policy status requires a runtime-acknowledged snapshot. Persisted
pending approvals may already have expired. Ledger observations do not establish
current authorization or gateway health. Pagination cursors are server-issued
and reset when the filter or session changes.

## Build and demonstration

Use the approved native Node runtime and already verified dependency tree.
These commands assume the repository is at the path shown in the example.
They create only a fresh native staging directory and do not install packages.

```bash
export PATH=/home/ayush/agentguard-m6a-node-ViYrtK/runtime/bin:/usr/bin:/bin
repo=/mnt/c/Users/Asus/OneDrive/Documents/ChatGPT/AgentGuard
stage=$(mktemp -d /home/ayush/agentguard-dashboard-XXXXXX)
cp -R "$repo/dashboard/." "$stage/"
ln -s /home/ayush/agentguard-m6a-frontend-install-nyQB8a/project/node_modules "$stage/node_modules"
cd "$stage"
node node_modules/typescript/bin/tsc --noEmit
node --test tests/*.test.mjs
node node_modules/vite/bin/vite.js build
```

Configure and build using the previously verified dependencies. These
commands assume the existing backend build's dependency source directories
are still present.

```bash
build=$(mktemp -d /home/ayush/agentguard-build/dashboard-demo-XXXXXX)
base=/home/ayush/agentguard-build/m6a-backend-debug-93kWq5
cmake -S "$repo" -B "$build" -DCMAKE_BUILD_TYPE=Debug \
  -DAGENTGUARD_MANAGEMENT=ON \
  -DAGENTGUARD_DEPENDENCY_PREFIX=/home/ayush/agentguard-m6a-cpp-install-YlwxRI/prefix \
  -DAGENTGUARD_DASHBOARD_DIR="$stage/dist" \
  -DFETCHCONTENT_SOURCE_DIR_GOOGLETEST="$base/_deps/googletest-src" \
  -DFETCHCONTENT_SOURCE_DIR_NLOHMANN_JSON="$base/_deps/nlohmann_json-src" \
  -DSQLite3_INCLUDE_DIR=/home/ayush/agentguard-build/sqlite-deps/extracted/usr/include \
  -DSQLite3_LIBRARY=/usr/lib/x86_64-linux-gnu/libsqlite3.so.0
cmake --build "$build" --parallel 2 --target agentguard_management management_fixture
```

Start the synthetic fixture with

```bash
python3 "$repo/scripts/m6a-dashboard-demo.py" --build "$build"
```

The launcher creates a private temporary directory, a synthetic ledger, a
random operator password and a one-day local certificate. It prints the
login file location and certificate fingerprint without printing the password.
Open the login file privately using Windows Explorer via
`\\wsl.localhost\Ubuntu-22.04\tmp` and the displayed directory name.
Open `https://127.0.0.1:18443/` in the Windows browser. Compare the certificate
SHA-256 fingerprint in the browser with the terminal value before using any
browser-provided local certificate exception. If the browser or organization
does not permit a per-site exception, stop and arrange an independently approved
local certificate procedure. Do not disable TLS verification globally or
install a trust anchor for this demonstration. WSL localhost forwarding must
be available for Windows access.

Sign in as the displayed operator, inspect Overview, Audit explorer, Approvals,
Budgets and Policy status. Use the audit filter and next/previous controls.
The policy and runtime health sources are intentionally unavailable. Rotate the
session or sign out using the top bar. Press Ctrl+C in WSL to stop the service
and remove its private temporary fixture. The launcher never modifies system
trust. The native staging directory remains for reuse and may be removed after
checking its exact path and confirming it is the directory created above.
Do not remove the approved dependency directory.

## Browser test checkpoint

The Playwright and axe tests are prepared in `dashboard/browser` and use a
local synthetic API mock. They are not a substitute for the HTTPS integration
tests. Browser binaries require separate authorization. The approved Playwright
1.66.1 expects Chromium headless shell revision 1260, version 161.0.8219.4,
and ffmpeg revision 1013. The official Playwright CDN sources are
`https://cdn.playwright.dev/builds/cft/161.0.8219.4/linux64/chrome-headless-shell-linux64.zip`
and `https://cdn.playwright.dev/dbazure/download/playwright/builds/ffmpeg/1013/ffmpeg-linux.zip`.
The reported archive sizes were 138014538 and 2302701 bytes. Allow roughly
400–600 MiB extracted plus archive space. The default WSL cache is
`/home/ayush/.cache/ms-playwright/`. Verify the package pin, official source,
available published integrity metadata and any independently approved hashes
before installation. A locally calculated hash alone does not authenticate an
archive. Stop for review if trusted verification evidence is unavailable.
Cleanup must target only the newly installed revision directories after
checking ownership and contents. No browser download or screenshot verification
has been performed in this checkpoint.

## Limits

This is synthetic local development. Absolute slow-client deadlines,
host-wide cookie exposure assumptions, production enrollment and cross-UID
management deployment remain open. The historical intermittent durable
concurrency failure remains unexplained. There is no policy publishing,
approval decision or model execution UI.

## Focused correction verification

Ordinary CI builds the locked dashboard on disposable runners for each
sanitizer profile. The reviewed Node archive and both manifests are
SHA-256 pinned. npm runs in an isolated home and cache with lifecycle scripts
disabled. Browser binaries are excluded. The workflow requires both embedded
asset tests to be discovered before running CTest.

Authentication transitions abort the previous generation before clearing the
workspace. Late responses are ignored even if a transport ignores cancellation.
Rotation revalidates the session and resets navigation. Logout clears rendered
data immediately and reports an unconfirmed result if revocation cannot be
verified. Same-origin tabs notify one another using a non-secret
BroadcastChannel message, and a visible tab restores its session after a
visibility change. Server authorization remains authoritative. Browser
notifications are advisory, and a suspended tab may retain old display data
until it resumes.

Audit pages are retained in a bounded 32-page history. Back and forward use
the original returned pages. Refresh discards the history and starts a new
snapshot. An invalid cursor fails visibly. A local 30-second clock updates
freshness labels without requesting additional data.

## Browser authorization checkpoint

Playwright 1.66.1 requests Chromium headless shell revision 1260,
161.0.8219.4, and ffmpeg revision 1013. The official
[Playwright browser guide](https://playwright.dev/docs/browsers) and
[Chrome for Testing metadata](https://github.com/GoogleChromeLabs/chrome-for-testing)
describe the sources. The Playwright dry run reports these archives

- `https://cdn.playwright.dev/builds/cft/161.0.8219.4/linux64/chrome-headless-shell-linux64.zip` — 138014538 bytes
- `https://cdn.playwright.dev/dbazure/download/playwright/builds/ffmpeg/1013/ffmpeg-linux.zip` — 2302701 bytes

HTTPS HEAD responses confirmed the sizes and redirects to Google storage and
Microsoft's Playwright CDN respectively. No archive was downloaded. The
responses expose ETags, which are not independently trusted SHA-256 values.
No published signed checksum was established for these exact archives. A
locally calculated hash only records the bytes received. Obtain independently
authenticated hashes or explicitly review the upstream HTTPS provenance before
approving installation.

Windows C: reported 84053651456 free bytes at this check. The Playwright
dependency dry run reported 29 missing packages, including fonts, X11 helpers,
`libnss3`, `libasound2` and related libraries. This list includes optional
desktop dependencies. A separate `ldconfig -p` check did not find
`libnss3.so`, `libnspr4.so` or `libasound.so.2`; it found the checked
DBus, ATK, CUPS, X11, GBM and XKB libraries. Exact headless runtime needs
cannot be confirmed with `ldd` until the approved archive is available.
No packages were installed.

Propose a fresh private `/home/ayush/agentguard-m6a-browser-XXXXXX`
directory using `PLAYWRIGHT_BROWSERS_PATH` for the separately authorized
installation. Do not use `--with-deps` or modify the shared cache. After
approval, verify archive provenance and hashes, inspect archive paths, and
check the extracted executable with `ldd`. Stop if libraries are missing;
system package installation requires separate authorization. Remove only the
newly created private directory after verifying its path and ownership.

The prepared mock suite includes desktop/mobile axe checks for login and every
view. The separate integration suite launches the real HTTPS service with
generated private operators and a synthetic ledger. Its disposable Chromium
process accepts only the generated certificate's SPKI pin using
`--ignore-certificate-errors-spki-list`. It keeps
`ignoreHTTPSErrors: false`, never changes system trust, and verifies the
ledger hash after shutdown. This is a narrow certificate exception for a
disposable browser, not general TLS validation for production.

After authorization and installation, run from the private frontend staging
directory with the approved runtime on PATH

```bash
export PLAYWRIGHT_BROWSERS_PATH=/home/ayush/agentguard-m6a-browser-REPLACE
export AGENTGUARD_REPO=/mnt/c/Users/Asus/OneDrive/Documents/ChatGPT/AgentGuard
export AGENTGUARD_DASHBOARD_BUILD=/home/ayush/agentguard-build/REPLACE
node node_modules/@playwright/test/cli.js test -c playwright.config.ts
node node_modules/@playwright/test/cli.js test -c playwright.integration.config.mjs
```

The integration fixture uses port 18443 exclusively and checks ledger bytes
after shutdown. Test artifacts and browser files must remain outside Git.
This section records the initial preflight. The subsequent authorized browser
execution, private dependencies and visual review are recorded in
[the browser verification record](m6a-browser-preflight.md).

M6A was independently approved for controlled synthetic local development.
See the [closure record](m6a-closure.md) for the integrated commit and CI.
