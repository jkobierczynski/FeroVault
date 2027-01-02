#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Jurgen Kobierczynski
#
# Step 1g on a real small volume: mount a 64 MiB ext4 loop file system,
# fill a store on it until the free-space reserve stops recording, and
# check the volume kept the reserve, reading went on and recording started
# again after gc (crates/store/tests/reserve.rs, on_a_real_small_volume).
# Linux only; needs sudo.

set -euo pipefail

img=$(mktemp)
mnt=$(mktemp -d)
log=$(mktemp)
cleanup() {
  sudo umount "$mnt" 2>/dev/null || true
  rm -rf "$img" "$mnt" "$log"
}
trap cleanup EXIT

truncate -s 64M "$img"
# No blocks kept back for root: the reserve must come from the store.
mkfs.ext4 -q -F -m 0 "$img"
sudo mount -o loop "$img" "$mnt"
sudo chown "$(id -u):$(id -g)" "$mnt"
df -B1 "$mnt"

if ! FEROVAULT_RESERVE_DIR=$mnt cargo test --locked -p ferovault-store --test reserve \
    on_a_real_small_volume -- --exact --nocapture 2>&1 | tee "$log"; then
  msg=$(grep -E -A20 'panicked|^error' "$log" | head -n 60 | sed 's/%/%25/g' | awk '{printf "%s%%0A", $0}')
  echo "::error title=reserve e2e failed::${msg}"
  exit 1
fi
# The test must have run on the volume, not skipped.
if grep -q 'skipped' "$log" || ! grep -q '1 passed' "$log"; then
  echo "::error title=reserve e2e::the test did not run on the volume"
  exit 1
fi
df -B1 "$mnt"
echo "reserve e2e: ok"
