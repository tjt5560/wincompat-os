#!/usr/bin/env bash
# shellcheck disable=SC2319  # "$?" right after [ ] is the check result passed to res
# A/B rollback test for the systemd image (Phase 1 exit 5). Passed on TCG at e1d3a3f: bootcheck 10/0,
# watchdog 9/0. It needs a QEMU slot (about 4 boots, 2-4 min on the shared box). It builds the rollback-test image variant
# (work/wcos-systemd-abtest.img; the normal image is not touched) and boots it with guest reboots
# kept inside one QEMU process (QEMU_REBOOT=1), so systemd-boot's boot counting on the ESP of the
# run's qcow2 overlay carries over from boot to boot.
#   MODE=bootcheck (default): slot A's wcos-boot-check fails -> boot-complete.target fails ->
#        systemd-bless-boot does not run -> wcos-selftest reboots. After 3 tries slot A is marked
#        bad (wcos-a+0-3.conf) and systemd-boot boots slot B, which completes and is blessed.
#   MODE=watchdog: slot A's check freezes PID 1 (init.scope cgroup.freeze), so systemd stops
#        pinging the i6300esb watchdog and the hardware resets the machine (RuntimeWatchdogSec=30s).
#        Same expectation: 3 failed tries on A, then B boots and is blessed.
# Prints "ab-rollback-test: N passed, M failed". Log: work/ab-rollback-<mode>.log
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../.." && pwd)"; WORK="$HERE/work"
MODE="${MODE:-bootcheck}"
case "$MODE" in bootcheck|watchdog) ;; *) echo "MODE must be bootcheck or watchdog"; exit 2;; esac
skip() { echo "SKIP: $1"; exit 77; }
KERNEL="${KERNEL:-$ROOT/kernel/boot/work/bzImage-wcos}"
OVMF_CODE="${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}"
OVMF_VARS="${OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}"
[ -e "$KERNEL" ] || skip "kernel missing at $KERNEL (run kernel/boot/build-kernel.sh)"
if ! [ -r "$OVMF_CODE" ] || ! [ -r "$OVMF_VARS" ]; then skip "OVMF firmware missing ($OVMF_CODE, $OVMF_VARS)"; fi
for tool in qemu-system-x86_64 qemu-img mmdebstrap sudo; do
  command -v "$tool" >/dev/null 2>&1 || skip "missing host tool: $tool"
done
sudo -n true 2>/dev/null || skip "passwordless sudo unavailable (needed by build-image.sh)"
mkdir -p "$WORK"
AB_TEST="$MODE" "$HERE/build-image.sh" > "$WORK/build-abtest.log" 2>&1 || { echo "build failed, see $WORK/build-abtest.log"; exit 1; }
LOG="$WORK/ab-rollback-$MODE.log"
start=$(date +%s)
QEMU_REBOOT=1 QEMU_TIMEOUT="${QEMU_TIMEOUT:-1800}" QEMU_STALL_SECS="${QEMU_STALL_SECS:-120}" QEMU_LOG="$LOG" "$HERE/run-uefi-qemu.sh" "$WORK/wcos-systemd-abtest.img"; rc=$?
echo "boots finished in $(( $(date +%s) - start ))s (qemu exit $rc), log: $LOG"
CLEAN="$WORK/ab-rollback-$MODE.clean.log"; tr -d '\r' < "$LOG" > "$CLEAN"
# A rare TCG boot stall after a reset was seen once (log kept as ab-rollback-watchdog.hung-1.log); the
# harness then dumps the CPU state to "$LOG.stall" and sends system_reset. Say so, never hide it.
[ ! -s "$LOG.stall" ] || echo "  NOTE harness sent $(grep -c '^stall ' "$LOG.stall") system_reset after a serial stall, see $LOG.stall"
pass=0; fail=0
res() { if [ "$2" = 0 ]; then pass=$((pass+1)); echo "  ok   $1"; else fail=$((fail+1)); echo "  FAIL $1"; fi; }
expect() { grep -aEq "$2" "$CLEAN"; res "$1" $?; }
count() { grep -acE "$1" "$CLEAN"; }
if [ "$MODE" = bootcheck ]; then
  n=$(count "WCOS-BOOTCHECK: FAIL forced by wcos.abtest=bootcheck"); [ "$n" -eq 3 ]; res "slot A failed its health check 3 times (got $n)" $?
  n=$(count "WCOS-AB: boot not complete, rebooting"); [ "$n" -eq 3 ]; res "3 reboots after incomplete boots (got $n)" $?
else
  n=$(count "WCOS-BOOTCHECK: freezing PID 1"); [ "$n" -eq 3 ]; res "slot A froze PID 1 3 times (got $n)" $?
fi
boots=$(count "BdsDxe: starting"); [ "$boots" -ge 4 ]; res "4 or more firmware boots (got $boots)" $?
expect "slot B booted"                   "WCOS-SELFTEST: boot-assessment entry=wcos-b(\+[0-9-]+)?\.conf "
expect "boot-complete reached on B"      "WCOS-SELFTEST: boot-assessment entry=wcos-b.* boot-complete=active "
expect "B blessed by systemd-bless-boot" "WCOS-SELFTEST: boot-assessment entry=wcos-b.* bless=good"
expect "slot A marked bad on the ESP"    "WCOS-SELFTEST: loader-entries=.*wcos-a\+0-3\.conf"
expect "slot B renamed to a good entry"  "WCOS-SELFTEST: loader-entries=.*wcos-b\.conf"
expect "WCOS-AB on slot B"               "WCOS-AB: boot complete on entry wcos-b"
expect "guest powered off cleanly"       "reboot: Power down"
grep -aE "WCOS-(AB|BOOTCHECK|SELFTEST: (boot-assessment|loader-entries))" "$CLEAN" | sed 's/^/  | /'
echo "ab-rollback-test: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
