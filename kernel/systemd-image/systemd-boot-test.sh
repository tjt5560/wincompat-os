#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# systemd UEFI guest test: boot work/wcos-systemd.img via run-uefi-qemu.sh and check the markers
# printed by wcos-selftest.service on the serial console. Log: $QEMU_LOG (default work/systemd-boot-test.log, flocked)
# Usage: systemd-boot-test.sh [--extra-units DIR]
#   --extra-units DIR: test-only, passed to run-uefi-qemu.sh; DIR (laid out like the guest root) is
#   injected into the guest for this boot only. See README.md "Test-only guest-unit injection".
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; WORK="$HERE/work"
[ -e "$WORK/wcos-systemd.img" ] || "$HERE/build-image.sh" || exit 1
EXTRA=()
if [ "${1:-}" = --extra-units ]; then
  [ $# -ge 2 ] && [ -d "$2" ] || { echo "usage: $0 [--extra-units DIR]"; exit 2; }
  EXTRA=(--extra-units "$2")
elif [ $# -gt 0 ]; then echo "usage: $0 [--extra-units DIR]"; exit 2
fi
LOG="${QEMU_LOG:-$WORK/systemd-boot-test.log}"
mkdir -p "$(dirname "$LOG")" "$WORK"
if command -v flock >/dev/null 2>&1; then
  exec 9>"$LOG.lock"
  flock -n 9 || { echo "waiting for lock on $LOG.lock..." >&2; flock 9; }
fi
CLEAN=$(mktemp "$WORK/systemd-boot-test.clean.XXXXXX")
trap 'rm -f "$CLEAN"' EXIT
start=$(date +%s)
WCOS_LOG_LOCKED=1 QEMU_LOG="$LOG" "$HERE/run-uefi-qemu.sh" "${EXTRA[@]}"; rc=$?
echo "boot finished in $(( $(date +%s) - start ))s (qemu exit $rc), log: $LOG"
tr -d '\r' < "$LOG" > "$CLEAN"
pass=0; fail=0
expect() { if grep -aEq "$2" "$CLEAN"; then pass=$((pass+1)); echo "  ok   $1"; else fail=$((fail+1)); echo "  FAIL $1"; fi; }
expect "systemd-boot loaded the kernel"    "WCOS-SELFTEST: loader=systemd-boot "
expect "kernel is ours (7.3.9)"            "WCOS-SELFTEST: kernel=7\.3\.9"
expect "systemd is PID 1"                  "WCOS-SELFTEST: pid1=systemd"
expect "cpus ${QEMU_SMP:-4}"               "WCOS-SELFTEST: nproc=${QEMU_SMP:-4}\$"
expect "multi-user.target reached"         "WCOS-SELFTEST: multi-user.target=active"
expect "LSM list has landlock"             "WCOS-SELFTEST: lsm=(.*,)?landlock(,|\$)"
expect "LSM list has bpf"                  "WCOS-SELFTEST: lsm=(.*,)?bpf(,|\$)"
expect "pstore mounted (ramoops backend)"  "WCOS-SELFTEST: pstore=mounted backend=ramoops"
expect "watchdog present, systemd arms it" "WCOS-SELFTEST: watchdog=present .*runtime=30s"
expect "heartbeat restarted after kill -9" "WCOS-SELFTEST: heartbeat restarted "
expect "heartbeat restart within 2000 ms"  "WCOS-SELFTEST: supervision heartbeat restart_ms=[0-9]+ limit_ms=2000 PASS\$"
expect "WCOS-SYSTEMD-OK"                   "(^|: )WCOS-SYSTEMD-OK$"
expect "guest powered off cleanly"         "reboot: Power down"
grep -a "WCOS-" "$CLEAN" | sed 's/^/  | /'
echo "systemd-boot-test: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
