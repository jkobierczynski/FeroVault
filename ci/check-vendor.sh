#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Jurgen Kobierczynski
#
# vendor/hudsucker must be exactly hudsucker 0.25.0 from crates.io with
# vendor/hudsucker.patch applied, so that no other change slips in.

set -euo pipefail

version=0.25.0
sha256=3a1d7c1c828ff6db12ddafb16768ecbac920df6301778d0eb78e95da0e44d94b

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -sSfL -o "$tmp/h.crate" "https://static.crates.io/crates/hudsucker/hudsucker-$version.crate"
echo "$sha256  $tmp/h.crate" | sha256sum -c --quiet
tar -xzf "$tmp/h.crate" -C "$tmp"
src="$tmp/hudsucker-$version"
rm -f "$src/Cargo.lock" "$src/.cargo_vcs_info.json" "$src/.cargo-ok"
patch -s -d "$src" -p1 < vendor/hudsucker.patch
if ! out=$(diff -r "$src" vendor/hudsucker); then
  echo "$out"
  echo "::error title=vendor/hudsucker differs from $version plus vendor/hudsucker.patch::$(printf '%s' "$out" | head -n 40 | sed 's/%/%25/g' | awk '{printf "%s%%0A", $0}')"
  exit 1
fi
echo "vendor/hudsucker is hudsucker $version plus vendor/hudsucker.patch"
