#!/usr/bin/env bash
# Hosted runner only. Installs the pinned runtime and locked packages privately.
set -euo pipefail
: "${RUNNER_TEMP:?}" "${GITHUB_ENV:?}"
root="$RUNNER_TEMP/agentguard-dashboard"
mkdir -m 700 "$root"
mkdir -m 700 "$root/home" "$root/cache" "$root/project"
touch "$root/user.npmrc" "$root/global.npmrc"
archive="$root/node.tar.xz"
curl --proto '=https' --tlsv1.2 -fsSL \
  https://nodejs.org/dist/v24.24.0/node-v24.24.0-linux-x64.tar.xz -o "$archive"
echo "e18f625c59096773a08eabc889e41a9b44a265478ca3ad36441b66f8216dde17  $archive" | sha256sum -c -
tar -xJf "$archive" -C "$root"
nodebin="$root/node-v24.24.0-linux-x64/bin"
cp -R dashboard/. "$root/project/"
cd "$root/project"
echo '08d4c3061a7281c2ad1de2669fb01ee99332f4524a1f5ae410de3f13d5510d5d  package.json' | sha256sum -c -
echo 'b71cb5611f0eb1b2c18e63547003310e3fc56952e292e5511f6b6327ed7e20ca  package-lock.json' | sha256sum -c -
env -i HOME="$root/home" PATH="$nodebin:/usr/bin:/bin" \
  NPM_CONFIG_USERCONFIG="$root/user.npmrc" NPM_CONFIG_GLOBALCONFIG="$root/global.npmrc" \
  NPM_CONFIG_CACHE="$root/cache" PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 \
  bash --noprofile --norc -euo pipefail -c '
    test "$(node --version)" = v24.24.0
    test "$(npm --version)" = 11.21.3
    npm ci --ignore-scripts --no-audit --no-fund --registry=https://registry.npmjs.org \
      --allow-git=none --allow-file=none --allow-directory=none --allow-remote=none
    node node_modules/typescript/bin/tsc --noEmit
    node node_modules/typescript/bin/tsc -p tsconfig.browser.json
    node --test tests/*.test.mjs
    node node_modules/vite/bin/vite.js build
  '
echo "AGENTGUARD_DASHBOARD_DIR=$root/project/dist" >> "$GITHUB_ENV"
