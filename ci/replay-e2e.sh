#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Jurgen Kobierczynski
#
# Step 1f end to end: record a page with Chrome through the proxy, then
# replay it in Offline mode inside a network namespace that has only
# loopback. Any attempt to reach the network fails there, and the test also
# checks the proxy made none. Linux only; needs sudo and Chrome.

set -euo pipefail

: "${CHROME:=$(command -v google-chrome || command -v chromium || true)}"
[ -n "$CHROME" ] || { echo "::error title=replay e2e::no Chrome found"; exit 1; }
export CHROME FEROVAULT_E2E=1
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
export FEROVAULT_E2E_DIR=$dir

bin=$(cargo test --locked -p ferovault-proxy --test browser_e2e --no-run --color never 2>&1 \
  | sed -n 's/.*Executable tests\/browser_e2e\.rs (\(.*\))$/\1/p' | tail -n 1)
[ -x "$bin" ] || { echo "::error title=replay e2e::test binary not found"; exit 1; }

# Logs need a token to read; a failing phase becomes an annotation.
fail() {
  msg=$(grep -E -A30 'panicked|^error|::error' "$dir/$1.log" | head -n 60 | sed 's/%/%25/g' | awk '{printf "%s%%0A", $0}')
  [ -n "$msg" ] || msg=$(tail -n 60 "$dir/$1.log" | sed 's/%/%25/g' | awk '{printf "%s%%0A", $0}')
  echo "::error title=replay e2e, $1 failed::${msg}"
  exit 1
}

echo "== record (network up)"
FEROVAULT_E2E_PHASE=record "$bin" --nocapture 2>&1 | tee "$dir/record.log" || fail record

echo "== replay (network namespace, loopback only)"
sudo unshare --net -- sh -c 'ip link set lo up && exec "$@"' sh env \
  PATH="$PATH" HOME="$HOME" CHROME="$CHROME" FEROVAULT_E2E=1 \
  FEROVAULT_E2E_DIR="$dir" FEROVAULT_E2E_PHASE=replay \
  setpriv --reuid="$(id -u)" --regid="$(id -g)" --init-groups -- \
  bash -euo pipefail -c '
    # The namespace must really be cut off before the test means anything.
    [ "$(id -u)" != 0 ] || { echo "::error title=replay e2e::still root"; exit 1; }
    if ip -o link show | grep -v " lo:" | grep -q .; then
      echo "::error title=replay e2e::the namespace has a network interface"; ip -o link show; exit 1
    fi
    if getent hosts example.com >/dev/null 2>&1; then
      echo "::error title=replay e2e::DNS works in the namespace"; exit 1
    fi
    exec "$0" --nocapture
  ' "$bin" 2>&1 | tee "$dir/replay.log" || fail replay
