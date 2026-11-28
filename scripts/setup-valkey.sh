#!/usr/bin/env bash
# Build/install Valkey (reference server for differential tests, benchmarks
# and memory comparison). Cached by CI via ~/.valkey.
#
# Usage: scripts/setup-valkey.sh [version]   (default: $VALKEY_VERSION or 8.1.1)
# Installs valkey-server / valkey-cli / valkey-benchmark into ~/.valkey/bin.
set -euo pipefail

V="${1:-${VALKEY_VERSION:-8.1.1}}"
BIN="$HOME/.valkey/bin"

if [[ -x "$BIN/valkey-server" ]] && "$BIN/valkey-server" --version 2>/dev/null | grep -q "valkey $V"; then
  echo "valkey $V already installed"
  exit 0
fi

echo "building valkey $V from source..."
rm -rf "$HOME/.valkey-src"
git clone --depth 1 --branch "$V" https://github.com/valkey-io/valkey "$HOME/.valkey-src" >&2
# MALLOC=libc: the bundled jemalloc fails to build with the runner gcc.
make -C "$HOME/.valkey-src" MALLOC=libc -j"$(nproc)" valkey-server valkey-cli valkey-benchmark >&2
mkdir -p "$BIN"
cp "$HOME/.valkey-src/src/valkey-server" \
   "$HOME/.valkey-src/src/valkey-cli" \
   "$HOME/.valkey-src/src/valkey-benchmark" "$BIN/"
rm -rf "$HOME/.valkey-src"
echo "installed: $($BIN/valkey-server --version)"
