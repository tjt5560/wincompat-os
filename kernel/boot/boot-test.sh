#!/usr/bin/env bash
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
pass=0; fail=0
expect() { if grep -q "$1" "$LOG"; then pass=$((pass+1)); echo "  ok   $1"; else fail=$((fail+1)); echo "  FAIL $1"; fi; }
expect "WCOS-INIT: started on kernel"
expect "cpus ${QEMU_SMP:-4}[[:space:]]*\$"   # SMP: every vCPU came online
expect "Hello from a Windows PE executable"
expect "hello_min.exe exit=42"
expect "WCOS-BOOT-OK"
grep "WCOS-INIT" "$LOG" | sed 's/^/  | /'
echo "boot-test: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
