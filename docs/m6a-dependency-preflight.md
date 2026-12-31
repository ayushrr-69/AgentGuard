# M6A dependency preflight

Metadata checked 2026-12-31. No Node archive, npm package or browser was
downloaded or installed. No lifecycle scripts were run. These are proposed
pins, subject to owner authorization and a fresh advisory check at install time.

## Environment and pins

Ubuntu 22.04 WSL runs as ayush, UID 1000, x86_64. CMake 3.22.1, GCC 11.4,
Python 3.10.12, OpenSSL 3.0.2 and gpgv are present. Native Node is absent;
npm and npx resolve to Windows shims. Windows Node 24.14.0 and npm 11.9.0
were left untouched. The Linux virtual filesystem reports 945 GiB free;
this is not a measurement of physical Windows disk space. Windows CIM
inspection was unavailable in this session. Verify physical free space before
installing.

The official [Node 24 release directory](https://nodejs.org/dist/v24.24.0/)
lists `node-v24.24.0-linux-x64.tar.xz`, 32,331,820 bytes.
[SHASUMS256.txt](https://nodejs.org/dist/v24.24.0/SHASUMS256.txt) gives

```text
e18f625c59096773a08eabc889e41a9b44a265478ca3ad36441b66f8216dde17
```

The bundled npm version is 11.21.3 in the
[tagged Node source](https://github.com/nodejs/node/blob/v24.24.0/deps/npm/package.json).
This is a Node 24 LTS line release. Confirm support and security status again
before installation. Verify the signed checksum file using an independently
trusted [Node release keyring](https://github.com/nodejs/release-keys).
The keyring must be obtained and its fingerprints verified through an
owner-approved trusted channel. Do not trust a key merely because it arrived
with the archive.

| Package | Proposed version | License |
| --- | --- | --- |
| react | 19.3.1 | MIT |
| react-dom | 19.3.1 | MIT |
| typescript | 5.9.3 | Apache-2.0 |
| vite | 8.4.6 | MIT |
| @types/react | 19.3.4 | MIT |
| @types/react-dom | 19.3.0 | MIT |
| @playwright/test | 1.66.1 | Apache-2.0 |
| @axe-core/playwright | 4.14.1 | MPL-2.0 |

Use Node's built-in test runner for pure logic, Playwright for browser
behavior and axe for automated accessibility checks. Manual keyboard and
screen-reader checks remain necessary. Browser binaries require separate
authorization. Vite requires Node `^20.19.0 || >=22.12.0`. TypeScript 5.9.3
avoids the native platform package set of the newer 7.1.2 candidate.
The proposed versions and licenses were checked against official
[npm registry metadata](https://registry.npmjs.org/). Exact-version
[OSV](https://api.osv.dev/) queries returned no matches for the proposed
top-level npm packages, including bundled npm. This is a limited metadata
scan, not a complete transitive dependency or supply-chain assessment.
Review licenses and advisories for the resolved lockfile before installation.

## Proposed installation after authorization

These commands are a proposal only. Run as ayush in native WSL. First obtain
an independently verified release keyring at the path below and confirm
physical disk space. The commands stop on any failure and do not touch Windows
Node. A fresh private directory avoids overwriting an existing installation.

```bash
set -euo pipefail
umask 077
test "$(id -u)" -ne 0
test "$(uname -m)" = x86_64
KEYRING=/home/ayush/agentguard-m6a-trust/node-release-keys.gpg
test -f "$KEYRING"
stage=$(mktemp -d /home/ayush/agentguard-m6a-node-XXXXXX)
cd "$stage"
base=https://nodejs.org/dist/v24.24.0
curl --fail --location --proto '=https' --tlsv1.2 -O "$base/SHASUMS256.txt.asc"
gpgv --keyring "$KEYRING" --output verified-sums.txt SHASUMS256.txt.asc
archive=node-v24.24.0-linux-x64.tar.xz
hash=e18f625c59096773a08eabc889e41a9b44a265478ca3ad36441b66f8216dde17
test "$(awk -v f="$archive" '$2==f {print $1}' verified-sums.txt)" = "$hash"
curl --fail --location --proto '=https' --tlsv1.2 -O "$base/$archive"
printf '%s  %s\n' "$hash" "$archive" | sha256sum --check -
mkdir runtime
tar -xJf "$archive" -C runtime --strip-components=1
export PATH="$stage/runtime/bin:$PATH"
node --version
npm --version
```

Record the new directory name. Allow roughly 32 MB for the archive and
additional space for extraction, npm cache and browser binaries. The extracted
runtime size and full frontend dependency footprint are estimates until
authorized installation. Do not use a Windows npm shim.

After separate authorization, prepare a private native frontend staging
directory. Generate a lock without executing scripts, inspect every resolved
URL, integrity field, license and lifecycle script, then approve the lock
before installing.

```bash
frontend=$(mktemp -d /home/ayush/agentguard-m6a-frontend-XXXXXX)
cd "$frontend"
export npm_config_cache="$frontend/npm-cache"
cat > package.json <<'EOF'
{
  "name": "agentguard-management",
  "private": true,
  "type": "module",
  "dependencies": {
    "react": "19.3.1",
    "react-dom": "19.3.1"
  },
  "devDependencies": {
    "@types/react": "19.3.4",
    "@types/react-dom": "19.3.0",
    "@playwright/test": "1.66.1",
    "@axe-core/playwright": "4.14.1",
    "typescript": "5.9.3",
    "vite": "8.4.6"
  }
}
EOF
npm install --package-lock-only --ignore-scripts --save-exact \
  --registry=https://registry.npmjs.org
npm audit --package-lock-only --audit-level=low
# Only after review and approval of package-lock.json
npm ci --ignore-scripts --registry=https://registry.npmjs.org
npm audit --audit-level=low
npm audit signatures
```

The manifest must pin each direct version exactly. Check lockfile integrity
for every package and platform-specific optional dependency. Vite uses
Rolldown native platform packages. Review their provenance and whether
scripts are required. Do not enable scripts or invoke browser installers
until separately reviewed. Playwright browser binaries and any OS packages
need a separate owner decision. No native compiler installation is proposed
for the initial prebuilt Linux package path. If prebuilt artifacts fail,
stop and review the toolchain requirement.

Cleanup is limited to the freshly created, recorded staging directories after
confirming their ownership and contents. Keep the verified runtime if the
owner chooses to use it. Never remove an existing environment or alter system
Python, Node, Conda or global configuration.
