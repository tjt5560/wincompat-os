#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# systemd UEFI guest test: boot work/wcos-systemd.img via run-uefi-qemu.sh and check the markers
# printed by wcos-selftest.service on the serial console. Log: $QEMU_LOG (default work/systemd-boot-test.log, flocked)
# Usage: systemd-boot-test.sh [--extra-units DIR]
#   --extra-units DIR: test-only, passed to run-uefi-qemu.sh; DIR (laid out like the guest root) is
#   injected into the guest for this boot only. See README.md "Test-only guest-unit injection".
set -euo pipefail
IFS=$'\n\t'
umask 077

_reject_unsafe_path() {
  local label="$1" p="$2"
  if [ -z "${p//[[:space:]]/}" ]; then
    echo "error: ${label} path must not be empty" >&2
    exit 2
  fi
  case "$p" in
    *[[:cntrl:]]*)
      echo "error: refusing control character in ${label}: $p" >&2
      exit 2
      ;;
  esac
  case "$p" in
    *".."*)
      local old_ifs="$IFS" comp
      IFS='/'
      for comp in $p; do
        if [ "$comp" = ".." ]; then
          IFS="$old_ifs"
          echo "error: refusing '..' traversal in ${label}: $p" >&2
          exit 2
        fi
      done
      IFS="$old_ifs"
      ;;
  esac
  case "$p" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "error: refusing virtual system path in ${label}: $p" >&2
      exit 2
      ;;
  esac
  if [ -L "$p" ]; then
    echo "error: refusing symlink in ${label}: $p" >&2
    exit 2
  fi
  if [ -e "$p" ] && [ ! -f "$p" ] && [ ! -d "$p" ]; then
    echo "error: refusing special file in ${label}: $p" >&2
    exit 2
  fi
  local cur="$p" parent=""
  while :; do
    parent="$(dirname -- "$cur")"
    if [ "$parent" = "$cur" ] || [ "$parent" = "." ] || [ "$parent" = "/" ]; then
      break
    fi
    if [ -L "$parent" ]; then
      echo "error: refusing symlinked ancestor in ${label}: $parent" >&2
      exit 2
    fi
    cur="$parent"
  done
  local check_dir
  check_dir="$(dirname -- "$p")"
  if [ -d "$check_dir" ]; then
    local rp
    rp="$(realpath -m -- "$p" 2>/dev/null || true)"
    case "$rp" in
      /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
        echo "error: refusing resolved virtual system path in ${label}: $rp" >&2
        exit 2
        ;;
    esac
  fi
}
HERE="$(cd "$(dirname "$0")" && pwd)"; WORK="$HERE/work"
EXTRA=()
if [ "${1:-}" = --extra-units ]; then
  [ $# -eq 2 ] || { echo "usage: $0 [--extra-units DIR]" >&2; exit 2; }
  _reject_unsafe_path "--extra-units" "$2"
  [ ! -L "$2" ] && [ -d "$2" ] || { echo "usage: $0 [--extra-units DIR]" >&2; exit 2; }
  EXTRA=(--extra-units "$2")
elif [ $# -gt 0 ]; then
  echo "usage: $0 [--extra-units DIR]" >&2; exit 2
fi
SMP_VAL="${QEMU_SMP:-4}"
if ! [[ "$SMP_VAL" =~ ^[1-9][0-9]*$ ]] || [ "$SMP_VAL" -gt 128 ]; then
  echo "error: QEMU_SMP must be an integer 1..128 (got '$SMP_VAL')" >&2; exit 2
fi
if [ "${QEMU_LOG+set}" = "set" ]; then LOG="$QEMU_LOG"; else LOG="$WORK/systemd-boot-test.log"; fi
_reject_unsafe_path "QEMU_LOG" "$LOG"
if [ -d "$LOG" ] || [ -p "$LOG" ]; then
  echo "error: refusing non-regular QEMU_LOG target: $LOG" >&2; exit 2
fi
[ -e "$WORK/wcos-systemd.img" ] || "$HERE/build-image.sh" || exit 1
mkdir -p "$(dirname "$LOG")" "$WORK"
if command -v flock >/dev/null 2>&1; then
  exec 9>"$LOG.lock"
  flock -n 9 || { echo "waiting for lock on $LOG.lock..." >&2; flock 9; }
fi
CLEAN=$(mktemp "$WORK/systemd-boot-test.clean.XXXXXX")
chmod 600 "$CLEAN"
trap 'rm -f "$CLEAN"' EXIT INT TERM
start=$(date +%s)
rc=0; WCOS_LOG_LOCKED=1 QEMU_LOG="$LOG" "$HERE/run-uefi-qemu.sh" "${EXTRA[@]}" || rc=$?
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
grep -a "WCOS-" "$CLEAN" | sed 's/^/  | /' || true
echo "systemd-boot-test: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
