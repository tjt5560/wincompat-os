#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Zero-sudo power-loss / crash-recovery test for WCOS systemd UEFI images.
#
# 1. Creates a temporary persistent qcow2 overlay + private OVMF_VARS copy on top
#    of wcos-systemd.img (so the base image is never modified).
# 2. Boot 1: boots the overlay with cache=writethrough, waits for
#    wcos-firewall.service to finish (ext4 mounted rw and state written, before
#    systemd-bless-boot completes), and abruptly kills QEMU with SIGKILL
#    (kill -9) to simulate sudden power loss.
# 3. Repairs any host-side qcow2 cluster leaks from SIGKILL (keeping guest ext4
#    dirty) and reboots the exact same overlay in Boot 2 to verify ext4 journal
#    recovery, zero ext4/JBD2/panic errors, multi-user.target=active, bless=good,
#    firewall=active, and WCOS-SYSTEMD-OK.
# 4. On any failure, automatically prints boot1/boot2 serial & QEMU stderr tails
#    and persists logs to --log-dir (or POWER_LOSS_FAIL_DIR) for diagnosis.
#
# Offline log verification mode (used by unit tests):
#   power-loss-test.sh --check-logs BOOT1.log BOOT2.log
set -euo pipefail
IFS=$'\n\t'
umask 077

_scrub_path() {
  local s="${1:-}"
  local sed_bin="" tr_bin=""
  local dec="" dec_out="" pct_matched=0
  sed_bin="$(command -v sed 2>/dev/null || true)"
  if [ -z "$sed_bin" ] && [ -x /usr/bin/sed ]; then sed_bin=/usr/bin/sed; fi
  if [ -z "$sed_bin" ] && [ -x /bin/sed ]; then sed_bin=/bin/sed; fi
  tr_bin="$(command -v tr 2>/dev/null || true)"
  if [ -z "$tr_bin" ] && [ -x /usr/bin/tr ]; then tr_bin=/usr/bin/tr; fi
  if [ -z "$tr_bin" ] && [ -x /bin/tr ]; then tr_bin=/bin/tr; fi
  if [ -n "$sed_bin" ]; then
    pct_matched=0
    case "$s" in
      *%*|*\&*)
        dec="$(printf '%s' "$s" | "$sed_bin" -E \
          -e 's#%25#%#gI' -e 's#%25#%#gI' -e 's#%25#%#gI' \
          -e 's#%u002[fF]#/#gI' -e 's#%u005[cC]#\\#gI' \
          -e 's@&#92;|&#x0*5[cC];|&bsol;@\\@gI' -e 's@&#47;|&#x0*2[fF];|&sol;@/@gI' \
          -e 's#%2[fF]#/#g' -e 's#%5[cC]#\\#g' -e 's#%72#r#g' -e 's#%52#R#g' -e 's#%3[aA]#:#g')"
        if [ "$dec" != "$s" ]; then
          dec_out="$(printf '%s' "$dec" | "$sed_bin" -E \
      -e 's#[/\\](home|Users|run[/\\]media|media|mnt)[/\\][^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#(^|file://localhost|[^A-Za-z0-9_])[/\\]root([/\\][^/\\[:space:]:",;'\'')]*)?([^A-Za-z0-9_-]|$)#\1/<user-dir>\3#gI' \
      -e 's#[A-Za-z]:[/\\]+Users[/\\]+[^/\\[:space:]:",;'\'']+#/<user-dir>#gI')"
          if [ "$dec_out" != "$dec" ]; then
            s="$dec_out"
            pct_matched=1
          fi
        fi
        ;;
    esac
    if [ "$pct_matched" -eq 0 ]; then
      s="$(printf '%s' "$s" | "$sed_bin" -E \
      -e 's#[/\\](home|Users|run[/\\]media|media|mnt)[/\\][^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#(^|file://localhost|[^A-Za-z0-9_])[/\\]root([/\\][^/\\[:space:]:",;'\'')]*)?([^A-Za-z0-9_-]|$)#\1/<user-dir>\3#gI' \
      -e 's#[A-Za-z]:[/\\]+Users[/\\]+[^/\\[:space:]:",;'\'']+#/<user-dir>#gI')"
    fi
  fi
  if [ -n "$tr_bin" ]; then
    s="$(printf '%s' "$s" | "$tr_bin" '\000-\037\177' ' ')"
  fi
  printf '%s' "$s"
}

_reject_readonly_dir() {
  local label="$1" p="$2"
  local probe="$p"
  while [ ! -e "$probe" ] && [ ! -L "$probe" ] && [ "$probe" != "/" ] && [ "$probe" != "." ]; do
    local next_p
    next_p="$(dirname -- "$probe")"
    if [ "$next_p" = "$probe" ]; then
      break
    fi
    probe="$next_p"
  done
  if [ -L "$probe" ] || [ ! -d "$probe" ]; then
    return 0
  fi
  if command -v python3 >/dev/null 2>&1; then
    if ! python3 - "$probe" <<'PY'
import os, stat, sys
p = sys.argv[1]
try:
    st = os.lstat(p)
except OSError:
    sys.exit(1)
if stat.S_ISLNK(st.st_mode):
    sys.exit(0)
if (stat.S_IMODE(st.st_mode) & 0o222) == 0:
    sys.exit(1)
try:
    stv = os.statvfs(p)
    fl = getattr(stv, "f_flag", None)
    st_rdonly = getattr(os, "ST_RDONLY", 1)
    if isinstance(fl, int) and (fl & st_rdonly) != 0:
        sys.exit(1)
except OSError:
    pass
sys.exit(0)
PY
    then
      echo "error: refusing read-only ${label} directory: $(_scrub_path "$p")" >&2
      exit 2
    fi
  else
    local mode
    mode="$(stat -c '%a' "$probe" 2>/dev/null || true)"
    if [ -n "$mode" ] && (( (8#$mode & 8#222) == 0 )); then
      echo "error: refusing read-only ${label} directory: $(_scrub_path "$p")" >&2
      exit 2
    fi
    if [ ! -w "$probe" ]; then
      echo "error: refusing read-only ${label} directory: $(_scrub_path "$p")" >&2
      exit 2
    fi
  fi
}

_reject_unreadable_file() {
  local label="$1" p="$2"
  [ -e "$p" ] || return 0
  if [ ! -r "$p" ]; then
    echo "error: refusing unreadable ${label}: $(_scrub_path "$p")" >&2
    exit 2
  fi
  if command -v python3 >/dev/null 2>&1; then
    if ! python3 - "$p" <<'PY'
import os, stat, sys
p = sys.argv[1]
try:
    st = os.lstat(p)
except OSError:
    sys.exit(1)
if stat.S_ISREG(st.st_mode) and (stat.S_IMODE(st.st_mode) & 0o444) == 0:
    sys.exit(1)
sys.exit(0)
PY
    then
      echo "error: refusing unreadable ${label}: $(_scrub_path "$p")" >&2
      exit 2
    fi
  fi
}

_reject_unsafe_path() {
  local label="$1" p="$2"
  local sp
  sp="$(_scrub_path "$p")"
  if [ -z "${p//[[:space:]]/}" ]; then
    echo "error: ${label} path must not be empty" >&2
    exit 2
  fi
  case "$p" in
    *[[:cntrl:]]*)
      echo "error: refusing control character in ${label}: $sp" >&2
      exit 2
      ;;
  esac
  local norm_p="${p//\\/\/}"
  case "$norm_p" in
    *".."*)
      local old_ifs="$IFS" comp
      IFS='/'
      for comp in $norm_p; do
        if [ "$comp" = ".." ]; then
          IFS="$old_ifs"
          echo "error: refusing '..' traversal in ${label}: $sp" >&2
          exit 2
        fi
      done
      IFS="$old_ifs"
      ;;
  esac
  local p_slash="$norm_p"
  while [[ "$p_slash" == //* ]]; do
    p_slash="${p_slash#/}"
  done
  case "$p_slash" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "error: refusing virtual system path in ${label}: $sp" >&2
      exit 2
      ;;
  esac
  if [ -L "$p" ]; then
    echo "error: refusing symlink in ${label}: $sp" >&2
    exit 2
  fi
  if [ -e "$p" ] && [ ! -f "$p" ] && [ ! -d "$p" ]; then
    echo "error: refusing special file in ${label}: $sp" >&2
    exit 2
  fi
  local cur="$p" parent=""
  while :; do
    parent="$(dirname -- "$cur")"
    if [ "$parent" = "$cur" ] || [ "$parent" = "." ] || [ "$parent" = "/" ]; then
      break
    fi
    if [ -L "$parent" ]; then
      echo "error: refusing symlinked ancestor in ${label}: $(_scrub_path "$parent")" >&2
      exit 2
    fi
    if [ -e "$parent" ] && [ ! -d "$parent" ]; then
      echo "error: refusing non-directory ancestor in ${label}: $(_scrub_path "$parent")" >&2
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
        echo "error: refusing resolved virtual system path in ${label}: $(_scrub_path "$rp")" >&2
        exit 2
        ;;
    esac
  fi
}

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMG="${IMG:-$HERE/work/wcos-systemd.img}"
ACCEL="${QEMU_ACCEL:-${WCOS_QEMU_ACCEL:-auto}}"
MEM="${QEMU_MEM:-2048}"
SMP="${QEMU_SMP:-4}"
TIMEOUT_S="${POWER_LOSS_TIMEOUT:-180}"
LOG_DIR=""
FAIL_DIR="${POWER_LOSS_FAIL_DIR:-$HERE/work/power-loss-failures}"
CHECK_BOOT1=""
CHECK_BOOT2=""

usage() {
  cat <<'USAGE'
Usage: power-loss-test.sh [options]

Options:
  --image PATH              Base UEFI image (default: work/wcos-systemd.img)
  --accel auto|kvm|tcg      QEMU acceleration (default: auto)
  --mem MB                  Guest RAM in MiB (default: 2048)
  --smp N                   Guest vCPUs (default: 4; matches wcos-selftest nproc=4)
  --timeout SEC             Per-boot timeout in seconds (default: 180)
  --log-dir DIR             Copy boot1/boot2 logs into DIR
  --check-logs B1 B2        Offline mode: evaluate existing boot1/boot2 logs
  -h, --help                Show this help
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --image)      [ $# -ge 2 ] || { echo "power-loss-test: --image needs a value" >&2; exit 2; }; _reject_unsafe_path "--image" "$2"; IMG="$2"; shift 2 ;;
    --accel)      [ $# -ge 2 ] || { echo "power-loss-test: --accel needs a value" >&2; exit 2; }; ACCEL="$2"; shift 2 ;;
    --mem)        [ $# -ge 2 ] || { echo "power-loss-test: --mem needs a value" >&2; exit 2; }; MEM="$2"; shift 2 ;;
    --smp)        [ $# -ge 2 ] || { echo "power-loss-test: --smp needs a value" >&2; exit 2; }; SMP="$2"; shift 2 ;;
    --timeout)    [ $# -ge 2 ] || { echo "power-loss-test: --timeout needs a value" >&2; exit 2; }; TIMEOUT_S="$2"; shift 2 ;;
    --log-dir)    [ $# -ge 2 ] || { echo "power-loss-test: --log-dir needs a value" >&2; exit 2; }; _reject_unsafe_path "--log-dir" "$2"; LOG_DIR="$2"; shift 2 ;;
    --check-logs) [ $# -ge 3 ] || { echo "power-loss-test: --check-logs needs BOOT1 and BOOT2 paths" >&2; exit 2; }; _reject_unsafe_path "--check-logs boot1" "$2"; _reject_unsafe_path "--check-logs boot2" "$3"; CHECK_BOOT1="$2"; CHECK_BOOT2="$3"; shift 3 ;;
    -h|--help)    usage; exit 0 ;;
    *)            echo "power-loss-test: unknown option: $(_scrub_path "$1")" >&2; usage >&2; exit 2 ;;
  esac
done

case "$ACCEL" in
  auto|kvm|tcg) ;;
  *) echo "power-loss-test: --accel must be auto, kvm, or tcg (got '$(_scrub_path "$ACCEL")')" >&2; exit 2 ;;
esac
if ! [[ "$MEM" =~ ^[1-9][0-9]*[MmGg]?$ ]]; then
  echo "power-loss-test: --mem must be a positive integer/size (got '$(_scrub_path "$MEM")')" >&2; exit 2
fi
if ! [[ "$SMP" =~ ^[1-9][0-9]*$ ]] || [ "$SMP" -gt 128 ]; then
  echo "power-loss-test: --smp must be an integer 1..128 (got '$(_scrub_path "$SMP")')" >&2; exit 2
fi
if ! [[ "$TIMEOUT_S" =~ ^[1-9][0-9]*$ ]] || [ "$TIMEOUT_S" -gt 86400 ]; then
  echo "power-loss-test: --timeout must be an integer 1..86400 (got '$(_scrub_path "$TIMEOUT_S")')" >&2; exit 2
fi
if [ -n "$LOG_DIR" ]; then
  _reject_unsafe_path "--log-dir" "$LOG_DIR"
  if [ -e "$LOG_DIR" ] && [ ! -d "$LOG_DIR" ]; then
    echo "power-loss-test: refusing non-directory --log-dir: $(_scrub_path "$LOG_DIR")" >&2; exit 2
  fi
  _reject_readonly_dir "--log-dir" "$LOG_DIR"
fi
_reject_unsafe_path "POWER_LOSS_FAIL_DIR" "$FAIL_DIR"
if [ -e "$FAIL_DIR" ] && [ ! -d "$FAIL_DIR" ]; then
  echo "power-loss-test: refusing non-directory POWER_LOSS_FAIL_DIR: $(_scrub_path "$FAIL_DIR")" >&2; exit 2
fi
if [ -n "${OVMF_CODE:-}" ]; then _reject_unsafe_path "OVMF_CODE" "$OVMF_CODE"; fi
if [ -n "${OVMF_VARS:-}" ]; then _reject_unsafe_path "OVMF_VARS" "$OVMF_VARS"; fi
MAX_LOG_BYTES=16777216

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

dump_failure_diagnostics() {
  local b1="$1" b2="$2" e1="${3:-}" e2="${4:-}"
  local b1_bytes b2_bytes b1_lines b2_lines
  b1_bytes="$(wc -c < "$b1" 2>/dev/null || echo 0)"
  b2_bytes="$(wc -c < "$b2" 2>/dev/null || echo 0)"
  b1_lines="$(wc -l < "$b1" 2>/dev/null || echo 0)"
  b2_lines="$(wc -l < "$b2" 2>/dev/null || echo 0)"
  {
    echo "--- power-loss-test failure diagnostics ---"
    echo "boot1.log: ${b1_bytes} bytes, ${b1_lines} lines (tail 20):"
    tail -n 20 "$b1" 2>/dev/null || true
    echo "boot2.log: ${b2_bytes} bytes, ${b2_lines} lines (tail 40):"
    tail -n 40 "$b2" 2>/dev/null || true
    if [ -n "$e1" ] && [ -s "$e1" ]; then
      echo "boot1.err (tail 20):"
      tail -n 20 "$e1" 2>/dev/null || true
    fi
    if [ -n "$e2" ] && [ -s "$e2" ]; then
      echo "boot2.err (tail 20):"
      tail -n 20 "$e2" 2>/dev/null || true
    fi
    echo "--- end power-loss-test diagnostics ---"
  } >&2
}

check_logs() {
  local b1="$1" b2="$2"
  expect "boot1 reached userspace rw before SIGKILL" "Finished .*systemd-journal-flush\.ser|Reached target .*local-fs\.target|Finished .*wcos-firewall\.service|WCOS-SELFTEST: multi-user\.target=active" "$b1"
  forbid "boot1 did not bless boot entry before SIGKILL" "Finished .*systemd-bless-boot\.servic" "$b1"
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
  _reject_unsafe_path "--check-logs boot1" "$CHECK_BOOT1"
  _reject_unsafe_path "--check-logs boot2" "$CHECK_BOOT2"
  for _lf in "$CHECK_BOOT1" "$CHECK_BOOT2"; do
    if [ -L "$_lf" ] || [ -p "$_lf" ] || [ -d "$_lf" ] || [ ! -f "$_lf" ]; then
      echo "power-loss-test: unreadable or non-regular log: $(_scrub_path "$_lf")" >&2; exit 2
    fi
    _reject_unreadable_file "--check-logs" "$_lf"
    if [ "$(stat -c %s "$_lf")" -gt "$MAX_LOG_BYTES" ]; then
      echo "power-loss-test: log exceeds ${MAX_LOG_BYTES} bytes: $(_scrub_path "$_lf")" >&2; exit 2
    fi
  done
  check_logs "$CHECK_BOOT1" "$CHECK_BOOT2"
  if [ "$FAIL" -ne 0 ]; then
    dump_failure_diagnostics "$CHECK_BOOT1" "$CHECK_BOOT2"
  fi
  echo "power-loss-test: $PASS passed, $FAIL failed"
  [ "$FAIL" -eq 0 ]
  exit $?
fi

_reject_unsafe_path "--image" "$IMG"
if [ -L "$IMG" ] || [ -p "$IMG" ] || [ -d "$IMG" ]; then
  echo "power-loss-test: refusing non-regular --image: $(_scrub_path "$IMG")" >&2
  exit 2
fi
_reject_unreadable_file "--image" "$IMG"
if [ ! -r "$IMG" ]; then
  echo "SKIP: prebuilt systemd image not found or unreadable ($(_scrub_path "$IMG"))"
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

_reject_readonly_dir "TMPDIR" "${TMPDIR:-/tmp}"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/wcos-powerloss.XXXXXX")"
chmod 700 "$TMP" 2>/dev/null || true
QEMU_PID=""
cleanup() {
  if [ -n "$QEMU_PID" ] && kill -0 "$QEMU_PID" 2>/dev/null; then
    kill -9 "$QEMU_PID" 2>/dev/null || true
    wait "$QEMU_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

OVERLAY="$TMP/overlay.qcow2"
VARS_COPY="$TMP/OVMF_VARS.fd"
BOOT1_LOG="$TMP/boot1.log"
BOOT2_LOG="$TMP/boot2.log"
BOOT1_ERR="$TMP/boot1.err"
BOOT2_ERR="$TMP/boot2.err"

qemu-img create -q -f qcow2 -F "$BASE_FMT" -b "$IMG_ABS" "$OVERLAY"
cp "$OVMF_VARS" "$VARS_COPY"

QEMU_COMMON=(
  qemu-system-x86_64
  -machine q35
  -m "$MEM"
  -smp "$SMP"
  -nographic
  -no-reboot
  -nic none
  -device "i6300esb,id=wdt0"
  -watchdog-action reset
  -drive "if=pflash,format=raw,readonly=on,file=$OVMF_CODE"
  -drive "if=pflash,format=raw,file=$VARS_COPY"
  -drive "if=virtio,format=qcow2,cache=writethrough,file=$OVERLAY"
)
if [ "$ACCEL" = "kvm" ]; then
  QEMU_COMMON+=(-accel kvm -cpu host)
else
  QEMU_COMMON+=(-accel tcg -cpu max)
fi

# --- Boot 1: boot overlay, then abruptly SIGKILL once wcos-firewall finishes ---
: > "$BOOT1_LOG"
: > "$BOOT1_ERR"
"${QEMU_COMMON[@]}" -serial "file:$BOOT1_LOG" >/dev/null 2>"$BOOT1_ERR" &
QEMU_PID=$!

DEADLINE=$(( $(date +%s) + TIMEOUT_S ))
KILLED=0
while kill -0 "$QEMU_PID" 2>/dev/null; do
  if grep -Eq "Finished .*systemd-journal-flush\.ser|Reached target .*local-fs\.target" "$BOOT1_LOG" 2>/dev/null; then
    kill -9 "$QEMU_PID" 2>/dev/null || true
    KILLED=1
    break
  fi
  if [ "$(date +%s)" -ge "$DEADLINE" ]; then
    kill -9 "$QEMU_PID" 2>/dev/null || true
    echo "power-loss-test: boot1 timed out after ${TIMEOUT_S}s waiting for systemd-journal-flush/local-fs.target" >&2
    break
  fi
  sleep 0.02
done
wait "$QEMU_PID" 2>/dev/null || true
QEMU_PID=""

if [ "$KILLED" -eq 1 ]; then
  printf '  ok   boot1 abruptly killed via SIGKILL after rw journal-flush/local-fs (before bless-boot)\n'
  PASS=$((PASS + 1))
else
  printf '  FAIL boot1 did not reach rw journal-flush/local-fs before exit/timeout\n' >&2
  FAIL=$((FAIL + 1))
fi

# Reconcile any host-side qcow2 cluster leaks caused by SIGKILL on QEMU while
# leaving the guest ext4 filesystem dirty for real journal recovery in Boot 2.
qemu-img check -r leaks -q "$OVERLAY" >/dev/null 2>&1 || true

# --- Boot 2: reboot the exact same overlay and verify recovery ---
: > "$BOOT2_LOG"
: > "$BOOT2_ERR"
BOOT2_RC=0
timeout -k 5 "$TIMEOUT_S" "${QEMU_COMMON[@]}" -serial "file:$BOOT2_LOG" >/dev/null 2>"$BOOT2_ERR" || BOOT2_RC=$?
if [ "$BOOT2_RC" -eq 124 ]; then
  echo "power-loss-test: boot2 timed out after ${TIMEOUT_S}s (accel=$ACCEL, smp=$SMP)" >&2
fi

if [ -n "$LOG_DIR" ]; then
  mkdir -p "$LOG_DIR"
  cp "$BOOT1_LOG" "$LOG_DIR/boot1.log"
  cp "$BOOT2_LOG" "$LOG_DIR/boot2.log"
  cp "$BOOT1_ERR" "$LOG_DIR/boot1.err"
  cp "$BOOT2_ERR" "$LOG_DIR/boot2.err"
fi

check_logs "$BOOT1_LOG" "$BOOT2_LOG"

if qemu-img check -q "$OVERLAY" >/dev/null 2>&1; then
  printf '  ok   qcow2 overlay clean after recovery boot\n'
  PASS=$((PASS + 1))
else
  printf '  FAIL qcow2 overlay check failed\n' >&2
  FAIL=$((FAIL + 1))
fi

if [ "$FAIL" -ne 0 ]; then
  dump_failure_diagnostics "$BOOT1_LOG" "$BOOT2_LOG" "$BOOT1_ERR" "$BOOT2_ERR"
  if [ -z "$LOG_DIR" ] && [ -n "$FAIL_DIR" ]; then
    SAVE_DIR="$FAIL_DIR/$(date +%Y%m%d-%H%M%S)-$$"
    if mkdir -p "$SAVE_DIR" 2>/dev/null; then
      cp "$BOOT1_LOG" "$SAVE_DIR/boot1.log" 2>/dev/null || true
      cp "$BOOT2_LOG" "$SAVE_DIR/boot2.log" 2>/dev/null || true
      cp "$BOOT1_ERR" "$SAVE_DIR/boot1.err" 2>/dev/null || true
      cp "$BOOT2_ERR" "$SAVE_DIR/boot2.err" 2>/dev/null || true
      echo "power-loss-test: saved failure logs to $SAVE_DIR" >&2
    fi
  fi
fi

echo "power-loss-test: $PASS passed, $FAIL failed (accel=$ACCEL, smp=$SMP)"
[ "$FAIL" -eq 0 ]
