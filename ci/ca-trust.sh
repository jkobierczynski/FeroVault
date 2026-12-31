#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Jurgen Kobierczynski
#
# End-to-end certificate trust check for CI (step 1d): a new CA is not
# trusted; after installing it the operating system and Chrome trust a leaf;
# after removing it they no longer do. Needs administrator rights (sudo on
# Linux; the Windows runner is elevated already). On macOS only the
# untrusted half runs; see below. It changes the
# runner's certificate stores, so do not run it on your own machine.

set -euo pipefail
# Logs need a token to read; make any failure outside check() visible too.
trap 'printf "::error title=certificate trust (%s): line %s failed (exit %s)::%s\n" "${RUNNER_OS:-?}" "$LINENO" "$?" "$BASH_COMMAND"' ERR

cargo build -p ferovault-ca --example ca-trust --locked
bin=target/debug/examples/ca-trust
[ -f "$bin.exe" ] && bin="$bin.exe"

tmp=$(mktemp -d)
command -v cygpath >/dev/null && tmp=$(cygpath -m "$tmp")
data="$tmp/data"
secret="$tmp/secret/ca.secret"
cert="$data/ca/ca.crt"
nss="$HOME/.pki/nssdb"

case "$RUNNER_OS" in
  Linux | macOS) sudo=(sudo -E) ;;
  *) sudo=() ;;
esac

log="$tmp/check.log"

# Run a check with a time limit; on failure or timeout, write its output as
# an annotation and stop. (macOS has no `timeout`, and its bash is 3.2.)
check() {
  local what=$1
  shift
  echo "running: $what"
  "$@" >"$log" 2>&1 &
  local pid=$!
  (sleep 180 && kill -9 "$pid") >/dev/null 2>&1 &
  local watcher=$!
  local rc=0
  wait "$pid" || rc=$?
  kill "$watcher" >/dev/null 2>&1 || true
  wait "$watcher" 2>/dev/null || true
  local out
  out=$(cat "$log")
  if [ "$rc" -eq 0 ]; then
    echo "ok: $what: $out"
  else
    [ "$rc" -eq 137 ] && out="timed out after 180 s (a dialog waiting for input?)
$out"
    echo "$out"
    printf '::error title=certificate trust (%s): %s::%s\n' "$RUNNER_OS" "$what" \
      "$(printf '%s' "$out" | sed 's/%/%25/g' | awk '{printf "%s%%0A", $0}')"
    exit 1
  fi
}

check "create CA" "$bin" init "$data" "$secret"
check "new CA not trusted by the OS" "$bin" os-verify "$data" "$secret" untrusted
check "new CA not trusted by Chrome" "$bin" browser "$data" "$secret" untrusted

if [ "$RUNNER_OS" = macOS ]; then
  # Since macOS 11, trusting a root needs an approval in a dialog, even as
  # root, and the runner has no user to give it. Apple's only unattended
  # way is an MDM profile, and the known authorizationdb bypass is refused
  # on current runners (errAuthorizationDenied). So install and trust are
  # checked by hand on a Mac (docs/ca-macos-check.md); the command lines
  # and the "stored but not approved" case are covered by tests/trust.rs.
  check "macOS version" sw_vers
  echo "::warning title=certificate trust (macOS)::install and trust not checked here: macOS needs an approval in a dialog. See docs/ca-macos-check.md."
  exit 0
fi

check "install in the system store" ${sudo[@]+"${sudo[@]}"} "$bin" install "$cert" system
check "system store has it" "$bin" status "$cert" system
if [ "$RUNNER_OS" = Linux ]; then
  # Chrome on Linux reads only its NSS database.
  check "install in Chrome's NSS database" "$bin" install "$cert" "nss:$nss"
fi
check "OS trusts the leaf" "$bin" os-verify "$data" "$secret" trusted
check "Chrome trusts the leaf" "$bin" browser "$data" "$secret" trusted

check "remove from the system store" ${sudo[@]+"${sudo[@]}"} "$bin" remove "$cert" system
if [ "$RUNNER_OS" = Linux ]; then
  check "remove from Chrome's NSS database" "$bin" remove "$cert" "nss:$nss"
fi
check "system store no longer has it" bash -c '! "$0" status "$1" system' "$bin" "$cert"
check "OS no longer trusts the leaf" "$bin" os-verify "$data" "$secret" untrusted
check "Chrome no longer trusts the leaf" "$bin" browser "$data" "$secret" untrusted
