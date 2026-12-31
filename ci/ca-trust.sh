#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Jurgen Kobierczynski
#
# End-to-end certificate trust check for CI (step 1d): a new CA is not
# trusted; after installing it the operating system and Chrome trust a leaf;
# after removing it they no longer do. Needs administrator rights (sudo on
# Linux and macOS; the Windows runner is elevated already). It changes the
# runner's certificate stores, so do not run it on your own machine.

set -euo pipefail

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

# Run a check; on failure, write its output as an annotation and stop.
check() {
  local what=$1
  shift
  local out
  if out=$("$@" 2>&1); then
    echo "ok: $what: $out"
  else
    echo "$out"
    printf '::error title=certificate trust (%s): %s::%s\n' "$RUNNER_OS" "$what" \
      "$(printf '%s' "$out" | sed 's/%/%25/g' | awk '{printf "%s%%0A", $0}')"
    exit 1
  fi
}

check "create CA" "$bin" init "$data" "$secret"
check "new CA not trusted by the OS" "$bin" os-verify "$data" "$secret" untrusted
check "new CA not trusted by Chrome" "$bin" browser "$data" "$secret" untrusted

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
