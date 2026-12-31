#!/usr/bin/env bash
# Hosted CI only. Build the approved dependencies in a fresh private directory.
set -euo pipefail
umask 077
: "${RUNNER_TEMP:?RUNNER_TEMP must name the hosted runner temporary directory}"
work=$(mktemp -d "$RUNNER_TEMP/agentguard-management-deps-XXXXXX")
prefix="$work/prefix"
mkdir -p "$prefix/include" "$prefix/lib"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
  https://raw.githubusercontent.com/yhirose/cpp-httplib/ed77289bd395e72632b1b6870521cce2a590ad41/httplib.h \
  -o "$work/httplib.h"
echo "e319edbd4013038d77ed4ed682f82f9c143a656da5cd06cd7546495da76a6363  $work/httplib.h" | sha256sum -c - >&2
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
  https://download.libsodium.org/libsodium/releases/libsodium-1.0.23.tar.gz -o "$work/sodium.tar.gz"
echo "7a43b97568d3a6b6dbfe1ccef8f13a7a0a04d8ec06499c0353014d5bfe47adf4  $work/sodium.tar.gz" | sha256sum -c - >&2
cp "$work/httplib.h" "$prefix/include/httplib.h"
tar -xzf "$work/sodium.tar.gz" -C "$work"
(
  cd "$work/libsodium-1.0.23"
  ./configure --prefix="$prefix" --disable-shared --enable-static >&2
  make -j2 >&2
  make install >&2
)
printf '%s\n' "$prefix"
