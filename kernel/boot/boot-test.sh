#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Boot smoke test: build initramfs, boot in QEMU, assert markers. Log in work/boot-<kernel>.log
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; WORK="$HERE/work"
"$HERE/build-initramfs.sh" || exit 1
K="${1:-}"
if [ -z "$K" ]; then
  if [ -e "$WORK/bzImage-wcos" ]; then K="$WORK/bzImage-wcos"; else
    [ -e "$WORK/vmlinuz-distro" ] || "$HERE/fetch-distro-kernel.sh" || exit 1
    K="$WORK/vmlinuz-distro"; fi
fi
LOG="$WORK/boot-$(basename "$K").log"
start=$(date +%s)
"$HERE/run-qemu.sh" "$K" > "$LOG" 2>&1 < /dev/null
echo "boot finished in $(( $(date +%s) - start ))s, log: $LOG"
grep -a "^initrd .* sha256 " "$LOG" || echo "initrd: (no initrd line in log)"   # from run-qemu.sh stderr; smoke.py records it
pass=0; fail=0
expect() { if grep -q "$1" "$LOG"; then pass=$((pass+1)); echo "  ok   $1"; else fail=$((fail+1)); echo "  FAIL $1"; fi; }
expect "WCOS-INIT: started on kernel"
expect "cpus ${QEMU_SMP:-4}[[:space:]]*\$"   # SMP: every vCPU came online
expect "Hello from a Windows PE executable"
expect "hello_min.exe exit=42"
expect "WCOS-BOOT-OK"
# Console regression: a kernel module message (e.g. the old stale binfmt_misc.ko) must never appear;
# it interleaves with guest lines under KVM. Counts only as a failure so the "5 passed" total is unchanged.
if grep -aqE 'module binfmt_misc:|section size must match' "$LOG"; then
  fail=$((fail+1)); echo "  FAIL console has stale-module kernel messages:"; grep -aE 'module binfmt_misc:|section size must match' "$LOG" | head -3 | sed 's/^/  | /'
else echo "  ok   console free of stale-module messages"; fi
grep "WCOS-INIT" "$LOG" | sed 's/^/  | /'
echo "boot-test: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
