#!/usr/bin/env bash
# Zero-sudo power-loss / crash-recovery test for WCOS systemd UEFI images.
#
# 1. Creates a temporary persistent qcow2 overlay + private OVMF_VARS copy on top
#    of wcos-systemd.img (so the base image is never modified).
# 2. Boot 1: boots the overlay, waits for wcos-firewall.service to finish (ext4
#    mounted rw and state written, before systemd-bless-boot completes), and
#    abruptly kills QEMU with SIGKILL (kill -9) to simulate sudden power loss.
# 3. Boot 2: reboots the exact same overlay and verifies ext4 journal recovery
#    (EXT4-fs ... recovery complete), zero ext4/JBD2/panic errors,
#    multi-user.target=active, bless=good, firewall=active, and WCOS-SYSTEMD-OK.
#
# Offline log verification mode (used by unit tests):
#   power-loss-test.sh --check-logs BOOT1.log BOOT2.log
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMG="${IMG:-$HERE/work/wcos-systemd.img}"
ACCEL="${QEMU_ACCEL:-${WCOS_QEMU_ACCEL:-auto}}"
MEM="${QEMU_MEM:-2048}"
SMP="${QEMU_SMP:-4}"
TIMEOUT_S="${POWER_LOSS_TIMEOUT:-180}"
LOG_DIR=""
CHECK_BOOT1=""
CHECK_BOOT2=""

usage() {
  cat <<'USAGE'
Usage: power-loss-test.sh [options]

Options:
  --image PATH              Base UEFI image (default: work/wcos-systemd.img)
  --accel auto|kvm|tcg      QEMU acceleration (default: auto)
  --mem MB                  Guest RAM in MiB (default: 2048)
  --smp N                   Guest vCPUs (default: 4)
  --timeout SEC             Per-boot timeout in seconds (default: 180)
  --log-dir DIR             Copy boot1.log and boot2.log into DIR
  --check-logs B1 B2        Offline mode: evaluate existing boot1/boot2 logs
  -h, --help                Show this help
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --image)      IMG="$2"; shift 2 ;;
    --accel)      ACCEL="$2"; shift 2 ;;
    --mem)        MEM="$2"; shift 2 ;;
    --smp)        SMP="$2"; shift 2 ;;
    --timeout)    TIMEOUT_S="$2"; shift 2 ;;
    --log-dir)    LOG_DIR="$2"; shift 2 ;;
    --check-logs) CHECK_BOOT1="$2"; CHECK_BOOT2="$3"; shift 3 ;;
    -h|--help)    usage; exit 0 ;;
    *)            echo "power-loss-test: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

PASS=0
FAIL=0
expect() {
  local desc="$1" pat="$2" file="$3"
  if grep -Eq "$pat" "$file"; then
    printf '  ok   %s\n' "$desc"
    PASS=$((PASS + 1))
  else
    printf '  FAIL %s (missing: %s)\n' "$desc" "$pat" >&2
    FAIL=$((FAIL + 1))
  fi
}
forbid() {
  local desc="$1" pat="$2" file="$3"
  if grep -Eq "$pat" "$file"; then
    printf '  FAIL %s (unexpected match: %s)\n' "$desc" "$pat" >&2
    FAIL=$((FAIL + 1))
  else
    printf '  ok   %s\n' "$desc"
    PASS=$((PASS + 1))
  fi
}

check_logs() {
  local b1="$1" b2="$2"
  expect "boot1 reached userspace rw (wcos-firewall) before SIGKILL" "Finished .*wcos-firewall\.service|WCOS-SELFTEST: multi-user\.target=active" "$b1"
  forbid "boot1 did not cleanly power off (abrupt SIGKILL)" "reboot: Power down" "$b1"
  expect "boot2 completed fsck/ext4 recovery cleanly" "Finished .*systemd-fsck@|EXT4-fs \([^)]+\): recovery complete" "$b2"
  forbid "boot2 has no EXT4-fs/JBD2/fsck errors" "EXT4-fs error|JBD2:.*error|Buffer I/O error|Failed to start .*systemd-fsck@" "$b2"
  forbid "boot2 has no kernel panic or emergency shell" "Kernel panic|emergency\.target|rescue\.target" "$b2"
  expect "boot2 reached multi-user.target" "WCOS-SELFTEST: multi-user\.target=active" "$b2"
  expect "boot2 has no failed systemd units" "WCOS-SELFTEST: failed-units=\[\]" "$b2"
  expect "boot2 boot-complete and bless=good" "WCOS-SELFTEST: boot-assessment .*boot-complete=active.*bless=good" "$b2"
  expect "boot2 firewall active and bless=good" "WCOS-SELFTEST: phase1-slot3 firewall=active .* bless=good" "$b2"
  expect "boot2 self-test verdict OK" "WCOS-SYSTEMD-OK" "$b2"
  expect "boot2 powered down cleanly" "reboot: Power down" "$b2"
}

if [ -n "$CHECK_BOOT1" ]; then
  [ -r "$CHECK_BOOT1" ] || { echo "power-loss-test: unreadable boot1 log: $CHECK_BOOT1" >&2; exit 2; }
  [ -r "$CHECK_BOOT2" ] || { echo "power-loss-test: unreadable boot2 log: $CHECK_BOOT2" >&2; exit 2; }
  check_logs "$CHECK_BOOT1" "$CHECK_BOOT2"
  echo "power-loss-test: $PASS passed, $FAIL failed"
  [ "$FAIL" -eq 0 ]
  exit $?
fi

if [ ! -r "$IMG" ]; then
  echo "SKIP: prebuilt systemd image not found or unreadable ($IMG)"
  exit 77
fi

command -v qemu-system-x86_64 >/dev/null 2>&1 || { echo "power-loss-test: qemu-system-x86_64 not found" >&2; exit 1; }
command -v qemu-img >/dev/null 2>&1 || { echo "power-loss-test: qemu-img not found" >&2; exit 1; }

find_ovmf() {
  if [ -n "${OVMF_CODE:-}" ] && [ -n "${OVMF_VARS:-}" ] && [ -r "$OVMF_CODE" ] && [ -r "$OVMF_VARS" ]; then
    return 0
  fi
  local pair c v
  for pair in \
    "/usr/share/OVMF/OVMF_CODE_4M.fd:/usr/share/OVMF/OVMF_VARS_4M.fd" \
    "/usr/share/OVMF/OVMF_CODE.fd:/usr/share/OVMF/OVMF_VARS.fd" \
    "/usr/share/edk2/ovmf/OVMF_CODE.fd:/usr/share/edk2/ovmf/OVMF_VARS.fd" \
    "/usr/share/edk2/x64/OVMF_CODE.4m.fd:/usr/share/edk2/x64/OVMF_VARS.4m.fd" \
    "/usr/share/ovmf/OVMF.fd:/usr/share/ovmf/OVMF_VARS.fd"; do
    c="${pair%%:*}"; v="${pair#*:}"
    if [ -r "$c" ] && [ -r "$v" ]; then
      OVMF_CODE="$c"; OVMF_VARS="$v"
      return 0
    fi
  done
  return 1
}
find_ovmf || { echo "power-loss-test: OVMF firmware not found (install ovmf)" >&2; exit 1; }

if [ "$ACCEL" = "auto" ]; then
  if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then ACCEL="kvm"; else ACCEL="tcg"; fi
fi

IMG_ABS="$(realpath "$IMG")"
BASE_FMT="raw"
case "$IMG_ABS" in *.qcow2) BASE_FMT="qcow2" ;; esac

TMP="$(mktemp -d "${TMPDIR:-/tmp}/wcos-powerloss.XXXXXX")"
QEMU_PID=""
cleanup() {
  if [ -n "$QEMU_PID" ] && kill -0 "$QEMU_PID" 2>/dev/null; then
    kill -9 "$QEMU_PID" 2>/dev/null || true
    wait "$QEMU_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

OVERLAY="$TMP/overlay.qcow2"
VARS_COPY="$TMP/OVMF_VARS.fd"
BOOT1_LOG="$TMP/boot1.log"
BOOT2_LOG="$TMP/boot2.log"

qemu-img create -q -f qcow2 -F "$BASE_FMT" -b "$IMG_ABS" "$OVERLAY"
cp "$OVMF_VARS" "$VARS_COPY"

QEMU_COMMON=(
  qemu-system-x86_64
  -machine q35
  -m "$MEM"
  -smp "$SMP"
  -nographic
  -no-reboot
  -device "i6300esb,id=wdt0"
  -watchdog-action reset
  -drive "if=pflash,format=raw,readonly=on,file=$OVMF_CODE"
  -drive "if=pflash,format=raw,file=$VARS_COPY"
  -drive "if=virtio,format=qcow2,file=$OVERLAY"
)
if [ "$ACCEL" = "kvm" ]; then
  QEMU_COMMON+=(-accel kvm -cpu host)
else
  QEMU_COMMON+=(-accel tcg -cpu max)
fi

# --- Boot 1: boot overlay, then abruptly SIGKILL once multi-user.target is active ---
: > "$BOOT1_LOG"
"${QEMU_COMMON[@]}" -serial "file:$BOOT1_LOG" >/dev/null 2>&1 &
QEMU_PID=$!

DEADLINE=$(( $(date +%s) + TIMEOUT_S ))
KILLED=0
while kill -0 "$QEMU_PID" 2>/dev/null; do
  if grep -Eq "Finished .*wcos-firewall\.service" "$BOOT1_LOG" 2>/dev/null; then
    kill -9 "$QEMU_PID" 2>/dev/null || true
    KILLED=1
    break
  fi
  if [ "$(date +%s)" -ge "$DEADLINE" ]; then
    kill -9 "$QEMU_PID" 2>/dev/null || true
    echo "power-loss-test: boot1 timed out after ${TIMEOUT_S}s waiting for multi-user.target" >&2
    break
  fi
  sleep 0.2
done
wait "$QEMU_PID" 2>/dev/null || true
QEMU_PID=""

if [ "$KILLED" -eq 1 ]; then
  printf '  ok   boot1 abruptly killed via SIGKILL after wcos-firewall.service (mid-boot)\n'
  PASS=$((PASS + 1))
else
  printf '  FAIL boot1 did not reach wcos-firewall.service before exit/timeout\n' >&2
  FAIL=$((FAIL + 1))
fi

# --- Boot 2: reboot the exact same overlay and verify recovery ---
: > "$BOOT2_LOG"
timeout "$TIMEOUT_S" "${QEMU_COMMON[@]}" -serial "file:$BOOT2_LOG" >/dev/null 2>&1 || true

if [ -n "$LOG_DIR" ]; then
  mkdir -p "$LOG_DIR"
  cp "$BOOT1_LOG" "$LOG_DIR/boot1.log"
  cp "$BOOT2_LOG" "$LOG_DIR/boot2.log"
fi

check_logs "$BOOT1_LOG" "$BOOT2_LOG"

if qemu-img check -q "$OVERLAY" >/dev/null 2>&1; then
  printf '  ok   qcow2 overlay clean after recovery boot\n'
  PASS=$((PASS + 1))
else
  printf '  FAIL qcow2 overlay check failed\n' >&2
  FAIL=$((FAIL + 1))
fi

echo "power-loss-test: $PASS passed, $FAIL failed (accel=$ACCEL)"
[ "$FAIL" -eq 0 ]
