#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# pstore round trip (stretch): boot with a tiny flag disk (virtio serial "wcospstore"); the
# selftest arms a marker and triggers a panic with sysrq-c; the kernel reboots (panic=5) inside
# the same QEMU process (RAM, and so ramoops, survives a warm reset) and the second boot must
# find a dmesg-ramoops record (in /sys/fs/pstore, or moved by systemd-pstore to
# /var/lib/systemd/pstore). Log: $QEMU_LOG (default work/pstore-test.log, flocked)
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; WORK="$HERE/work"
[ -e "$WORK/wcos-systemd.img" ] || "$HERE/build-image.sh" || exit 1
LOG="${QEMU_LOG:-$WORK/pstore-test.log}"
mkdir -p "$(dirname "$LOG")" "$WORK"
if command -v flock >/dev/null 2>&1; then
  exec 9>"$LOG.lock"
  flock -n 9 || { echo "waiting for lock on $LOG.lock..." >&2; flock 9; }
fi
FLAG=$(mktemp "$WORK/pstore-flag.XXXXXX.img")
CLEAN=$(mktemp "$WORK/pstore-test.clean.XXXXXX")
trap 'rm -f "$FLAG" "$CLEAN"' EXIT
truncate -s 1M "$FLAG"
start=$(date +%s)
WCOS_LOG_LOCKED=1 QEMU_LOG="$LOG" QEMU_REBOOT=1 QEMU_EXTRA="-drive file=$FLAG,if=none,id=wcosflag,format=raw,readonly=on -device virtio-blk-pci,drive=wcosflag,serial=wcospstore" \
  "$HERE/run-uefi-qemu.sh"; rc=$?
echo "boots finished in $(( $(date +%s) - start ))s (qemu exit $rc), log: $LOG"
tr -d '\r' < "$LOG" > "$CLEAN"
pass=0; fail=0
expect() { if grep -aEq "$2" "$CLEAN"; then pass=$((pass+1)); echo "  ok   $1"; else fail=$((fail+1)); echo "  FAIL $1"; fi; }
expect "crash armed, sysrq-c sent"        "WCOS-PSTORE: crashing"
expect "kernel panicked"                  "Kernel panic - not syncing: sysrq triggered crash"
boots=$(grep -ac "BdsDxe: starting" "$CLEAN")   # firmware boot count (kernel banner is below loglevel=4)
if [ "$boots" -ge 2 ]; then pass=$((pass+1)); echo "  ok   rebooted ($boots boots)"; else fail=$((fail+1)); echo "  FAIL rebooted ($boots boots)"; fi
expect "dmesg-ramoops found after reboot" "(^|: )WCOS-PSTORE-OK"
grep -a "WCOS-PSTORE" "$CLEAN" | sed 's/^/  | /'
echo "pstore-test: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
