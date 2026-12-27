#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Zero-sudo supervised-service crash & hang reliability test for WCOS systemd UEFI images.
#
# Injects a clean-room Type=notify supervised broker (wcos-secd-broker.service,
# WatchdogSec=3s, Restart=always, RestartSec=200ms) and an in-guest probe
# (wcos-supervision-probe.service) via wcos-extra-units (a temporary read-only
# ext4 disk with serial "wcosextra") onto a throwaway qcow2 overlay of
# wcos-systemd.img (never modifies the base image, needs zero sudo).
#
# Inside the booted guest, wcos-supervision-probe.service verifies BOTH halves
# of the M2 supervision reliability gate:
#   Stage 1 (Crash recovery): sends SIGKILL (kill -9) twice in sequence,
#     verifying each restart completes within <= LIMIT_MS (default 2000 ms).
#   Stage 2 (Hang recovery): freezes the broker with SIGSTOP so it stops
#     sending sd_notify WATCHDOG=1 pings, verifies systemd detects the
#     WatchdogSec=3s timeout ("Watchdog timeout" in journal) and restarts the
#     broker cleanly within <= LIMIT_MS of the watchdog timeout.
# Then wcos-selftest.service runs and verifies multi-user.target=active,
# failed-units=[], boot-complete=active, bless=good, firewall=active, and
# WCOS-SYSTEMD-OK before powering off cleanly.
#
# Offline log verification mode (used by unit tests):
#   service-supervision-test.sh --check-logs SERIAL.log [--limit-ms 2000]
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
  if [ -e "$p" ]; then
    if [ ! -r "$p" ] || ! python3 -c '
import os, stat, sys
st = os.stat(sys.argv[1])
if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
    sys.exit(1)
' "$p" 2>/dev/null; then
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
TIMEOUT_S="${SUPERVISION_TIMEOUT:-180}"
LIMIT_MS="${SUPERVISION_LIMIT_MS:-2000}"
WATCHDOG_SEC="${SUPERVISION_WATCHDOG_SEC:-3}"
LOG_DIR=""
FAIL_DIR="${SUPERVISION_FAIL_DIR:-$HERE/work/supervision-failures}"
CHECK_LOG=""

usage() {
  cat <<'USAGE'
Usage: service-supervision-test.sh [options]

Options:
  --image PATH              Base UEFI image (default: work/wcos-systemd.img)
  --accel auto|kvm|tcg      QEMU acceleration (default: auto)
  --mem MB                  Guest RAM in MiB (default: 2048)
  --smp N                   Guest vCPUs (default: 4; matches wcos-selftest nproc=4)
  --timeout SEC             Boot timeout in seconds (default: 180)
  --limit-ms MS             Max allowed restart latency in ms (default: 2000)
  --watchdog-sec SEC        WatchdogSec for Type=notify hang test (default: 3)
  --log-dir DIR             Copy serial.log and qemu.err into DIR
  --check-logs SERIAL.log   Offline mode: evaluate an existing serial log
  -h, --help                Show this help
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --image)        [ $# -ge 2 ] || { echo "service-supervision-test: --image needs a value" >&2; exit 2; }; _reject_unsafe_path "--image" "$2"; IMG="$2"; shift 2 ;;
    --accel)        [ $# -ge 2 ] || { echo "service-supervision-test: --accel needs a value" >&2; exit 2; }; ACCEL="$2"; shift 2 ;;
    --mem)          [ $# -ge 2 ] || { echo "service-supervision-test: --mem needs a value" >&2; exit 2; }; MEM="$2"; shift 2 ;;
    --smp)          [ $# -ge 2 ] || { echo "service-supervision-test: --smp needs a value" >&2; exit 2; }; SMP="$2"; shift 2 ;;
    --timeout)      [ $# -ge 2 ] || { echo "service-supervision-test: --timeout needs a value" >&2; exit 2; }; TIMEOUT_S="$2"; shift 2 ;;
    --limit-ms)     [ $# -ge 2 ] || { echo "service-supervision-test: --limit-ms needs a value" >&2; exit 2; }; LIMIT_MS="$2"; shift 2 ;;
    --watchdog-sec) [ $# -ge 2 ] || { echo "service-supervision-test: --watchdog-sec needs a value" >&2; exit 2; }; WATCHDOG_SEC="$2"; shift 2 ;;
    --log-dir)      [ $# -ge 2 ] || { echo "service-supervision-test: --log-dir needs a value" >&2; exit 2; }; _reject_unsafe_path "--log-dir" "$2"; LOG_DIR="$2"; shift 2 ;;
    --check-logs)   [ $# -ge 2 ] || { echo "service-supervision-test: --check-logs needs a value" >&2; exit 2; }; _reject_unsafe_path "--check-logs" "$2"; CHECK_LOG="$2"; shift 2 ;;
    -h|--help)      usage; exit 0 ;;
    *)              echo "service-supervision-test: unknown option: $(_scrub_path "$1")" >&2; usage >&2; exit 2 ;;
  esac
done

case "$ACCEL" in
  auto|kvm|tcg) ;;
  *) echo "service-supervision-test: --accel must be auto, kvm, or tcg (got '$(_scrub_path "$ACCEL")')" >&2; exit 2 ;;
esac
if ! [[ "$MEM" =~ ^[1-9][0-9]*[MmGg]?$ ]]; then
  echo "service-supervision-test: --mem must be a positive integer/size (got '$(_scrub_path "$MEM")')" >&2; exit 2
fi
if ! [[ "$SMP" =~ ^[1-9][0-9]*$ ]] || [ "$SMP" -gt 128 ]; then
  echo "service-supervision-test: --smp must be an integer 1..128 (got '$(_scrub_path "$SMP")')" >&2; exit 2
fi
if ! [[ "$TIMEOUT_S" =~ ^[1-9][0-9]*$ ]] || [ "$TIMEOUT_S" -gt 86400 ]; then
  echo "service-supervision-test: --timeout must be an integer 1..86400 (got '$(_scrub_path "$TIMEOUT_S")')" >&2; exit 2
fi
if ! [[ "$LIMIT_MS" =~ ^[1-9][0-9]*$ ]]; then
  echo "service-supervision-test: --limit-ms must be a positive integer (got '$(_scrub_path "$LIMIT_MS")')" >&2; exit 2
fi
if ! [[ "$WATCHDOG_SEC" =~ ^[1-9][0-9]*$ ]]; then
  echo "service-supervision-test: --watchdog-sec must be a positive integer (got '$(_scrub_path "$WATCHDOG_SEC")')" >&2; exit 2
fi
if [ -n "$LOG_DIR" ]; then
  _reject_unsafe_path "--log-dir" "$LOG_DIR"
  if [ -e "$LOG_DIR" ] && [ ! -d "$LOG_DIR" ]; then echo "service-supervision-test: --log-dir must be a directory: $(_scrub_path "$LOG_DIR")" >&2; exit 2; fi
  _reject_readonly_dir "--log-dir" "$LOG_DIR"
fi
_reject_unsafe_path "SUPERVISION_FAIL_DIR" "$FAIL_DIR"
if [ -e "$FAIL_DIR" ] && [ ! -d "$FAIL_DIR" ]; then echo "service-supervision-test: SUPERVISION_FAIL_DIR must be a directory: $(_scrub_path "$FAIL_DIR")" >&2; exit 2; fi
if [ -n "${OVMF_CODE:-}" ]; then _reject_unsafe_path "OVMF_CODE" "$OVMF_CODE"; fi
if [ -n "${OVMF_VARS:-}" ]; then _reject_unsafe_path "OVMF_VARS" "$OVMF_VARS"; fi
MAX_LOG_BYTES=16777216

WATCHDOG_MS=$(( WATCHDOG_SEC * 1000 ))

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

check_restart_latency() {
  local label="$1" tag="$2" file="$3"
  local line ms
  line="$(grep -E "WCOS-SUPERVISION: ${tag} .*restart_ms=[0-9]+ .*PASS" "$file" | tail -n 1 || true)"
  if [ -z "$line" ]; then
    printf '  FAIL %s (no PASS line for %s)\n' "$label" "$tag" >&2
    FAIL=$((FAIL + 1))
    return
  fi
  ms="$(printf '%s\n' "$line" | sed -nE 's/.*restart_ms=([0-9]+).*/\1/p')"
  if [ -n "$ms" ] && [ "$ms" -le "$LIMIT_MS" ]; then
    printf '  ok   %s (restart_ms=%s <= %s)\n' "$label" "$ms" "$LIMIT_MS"
    PASS=$((PASS + 1))
  else
    printf '  FAIL %s (restart_ms=%s > limit %s)\n' "$label" "${ms:-missing}" "$LIMIT_MS" >&2
    FAIL=$((FAIL + 1))
  fi
}

check_watchdog_recovery() {
  local file="$1"
  local line total_ms max_total_ms
  max_total_ms=$(( WATCHDOG_MS + LIMIT_MS ))
  line="$(grep -E "WCOS-SUPERVISION: watchdog .*total_ms=[0-9]+ .*watchdog_log=yes .*PASS" "$file" | tail -n 1 || true)"
  if [ -z "$line" ]; then
    printf '  FAIL WatchdogSec=%ss SIGSTOP hang recovery (no PASS line with watchdog_log=yes)\n' "$WATCHDOG_SEC" >&2
    FAIL=$((FAIL + 1))
    return
  fi
  total_ms="$(printf '%s\n' "$line" | sed -nE 's/.*total_ms=([0-9]+).*/\1/p')"
  if [ -n "$total_ms" ] && [ "$total_ms" -le "$max_total_ms" ]; then
    printf '  ok   WatchdogSec=%ss SIGSTOP hang detected and restarted within %sms of timeout (total_ms=%s <= %s)\n' \
      "$WATCHDOG_SEC" "$LIMIT_MS" "$total_ms" "$max_total_ms"
    PASS=$((PASS + 1))
  else
    printf '  FAIL WatchdogSec=%ss hang recovery exceeded budget (total_ms=%s > %s)\n' \
      "$WATCHDOG_SEC" "${total_ms:-missing}" "$max_total_ms" >&2
    FAIL=$((FAIL + 1))
  fi
}

dump_failure_diagnostics() {
  local log="$1" err="${2:-}"
  local bytes lines
  bytes="$(wc -c < "$log" 2>/dev/null || echo 0)"
  lines="$(wc -l < "$log" 2>/dev/null || echo 0)"
  {
    echo "--- service-supervision-test failure diagnostics ---"
    echo "serial.log: ${bytes} bytes, ${lines} lines (tail 40):"
    tail -n 40 "$log" 2>/dev/null || true
    if [ -n "$err" ] && [ -s "$err" ]; then
      echo "qemu.err (tail 20):"
      tail -n 20 "$err" 2>/dev/null || true
    fi
    echo "--- end service-supervision-test diagnostics ---"
  } >&2
}

check_logs() {
  local log="$1"
  expect "extra-units injected wcos-secd-broker.service" "WCOS-EXTRA: started wcos-secd-broker\.service" "$log"
  expect "wcos-secd-broker started and signaled ready" "WCOS-SECD-BROKER: ready pid=[0-9]+" "$log"
  check_restart_latency "SIGKILL #1 restarted wcos-secd-broker within ${LIMIT_MS}ms" "kill1" "$log"
  check_restart_latency "SIGKILL #2 restarted wcos-secd-broker within ${LIMIT_MS}ms" "kill2" "$log"
  check_watchdog_recovery "$log"
  expect "supervision probe verdict PASS" "WCOS-SUPERVISION: verdict=PASS service=wcos-secd-broker\.service" "$log"
  forbid "no supervision probe FAIL lines" "WCOS-SUPERVISION: .*FAIL" "$log"
  expect "guest reached multi-user.target" "WCOS-SELFTEST: multi-user\.target=active" "$log"
  expect "guest has zero failed systemd units" "WCOS-SELFTEST: failed-units=\[\]" "$log"
  expect "guest boot-complete and bless=good" "WCOS-SELFTEST: boot-assessment .*boot-complete=active.*bless=good" "$log"
  expect "guest firewall active and bless=good" "WCOS-SELFTEST: phase1-slot3 firewall=active .* bless=good" "$log"
  expect "guest self-test verdict OK" "WCOS-SYSTEMD-OK" "$log"
  expect "guest powered down cleanly" "reboot: Power down" "$log"
}

if [ -n "$CHECK_LOG" ]; then
  _reject_unsafe_path "--check-logs" "$CHECK_LOG"
  if [ -L "$CHECK_LOG" ] || [ -p "$CHECK_LOG" ] || [ -d "$CHECK_LOG" ] || [ ! -f "$CHECK_LOG" ]; then
    echo "service-supervision-test: unreadable or non-regular serial log: $(_scrub_path "$CHECK_LOG")" >&2; exit 2
  fi
  _reject_unreadable_file "--check-logs" "$CHECK_LOG"
  if [ "$(stat -c %s "$CHECK_LOG")" -gt "$MAX_LOG_BYTES" ]; then
    echo "service-supervision-test: serial log exceeds ${MAX_LOG_BYTES} bytes: $(_scrub_path "$CHECK_LOG")" >&2; exit 2
  fi
  check_logs "$CHECK_LOG"
  if [ "$FAIL" -ne 0 ]; then
    dump_failure_diagnostics "$CHECK_LOG"
  fi
  echo "service-supervision-test: $PASS passed, $FAIL failed"
  [ "$FAIL" -eq 0 ]
  exit $?
fi

_reject_unsafe_path "--image" "$IMG"
if [ -L "$IMG" ] || [ -p "$IMG" ] || [ -d "$IMG" ]; then
  echo "service-supervision-test: refusing non-regular --image: $(_scrub_path "$IMG")" >&2; exit 2
fi
if [ -e "$IMG" ]; then
  _reject_unreadable_file "--image" "$IMG"
else
  echo "SKIP: prebuilt systemd image not found or unreadable ($(_scrub_path "$IMG"))"
  exit 77
fi
if [ -n "$LOG_DIR" ]; then
  if [ -e "$LOG_DIR" ] && [ ! -d "$LOG_DIR" ]; then
    echo "service-supervision-test: --log-dir must be a directory: $(_scrub_path "$LOG_DIR")" >&2; exit 2
  fi
  _reject_readonly_dir "--log-dir" "$LOG_DIR"
fi

command -v qemu-system-x86_64 >/dev/null 2>&1 || { echo "service-supervision-test: qemu-system-x86_64 not found" >&2; exit 1; }
command -v qemu-img >/dev/null 2>&1 || { echo "service-supervision-test: qemu-img not found" >&2; exit 1; }
MKFS_EXT4="$(command -v mkfs.ext4 || echo /sbin/mkfs.ext4)"
[ -x "$MKFS_EXT4" ] || { echo "service-supervision-test: mkfs.ext4 not found" >&2; exit 1; }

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
find_ovmf || { echo "service-supervision-test: OVMF firmware not found (install ovmf)" >&2; exit 1; }

if [ "$ACCEL" = "auto" ]; then
  if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then ACCEL="kvm"; else ACCEL="tcg"; fi
fi

IMG_ABS="$(realpath "$IMG")"
BASE_FMT="raw"
case "$IMG_ABS" in *.qcow2) BASE_FMT="qcow2" ;; esac

TMP="$(mktemp -d "${TMPDIR:-/tmp}/wcos-supervision.XXXXXX")"
chmod 700 "$TMP" 2>/dev/null || true
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT INT TERM

STAGE="$TMP/extra"
mkdir -p "$STAGE/usr/local/sbin" \
         "$STAGE/etc/systemd/system" \
         "$STAGE/etc/systemd/system/wcos-selftest.service.d"

cat <<'BROKER' > "$STAGE/usr/local/sbin/wcos-secd-broker"
#!/bin/sh
set -eu
mkdir -p /run/wcos-secd
printf '%s\n' "$$" > /run/wcos-secd/ready.tmp
mv -f /run/wcos-secd/ready.tmp /run/wcos-secd/ready
systemd-notify --ready --status="wcos-secd-broker ready pid=$$"
echo "WCOS-SECD-BROKER: ready pid=$$"
while :; do
  sleep 0.5
  systemd-notify WATCHDOG=1 || true
done
BROKER
chmod 0755 "$STAGE/usr/local/sbin/wcos-secd-broker" 2>/dev/null || true

cat <<UNIT > "$STAGE/etc/systemd/system/wcos-secd-broker.service"
[Unit]
Description=WCOS supervised security broker daemon (crash & watchdog test)
After=local-fs.target

[Service]
Type=notify
NotifyAccess=all
WatchdogSec=${WATCHDOG_SEC}s
ExecStart=/usr/local/sbin/wcos-secd-broker
Restart=always
RestartSec=200ms
StartLimitIntervalSec=30
StartLimitBurst=6
RuntimeDirectory=wcos-secd
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
StandardOutput=journal+console
StandardError=journal+console

[Install]
WantedBy=multi-user.target
UNIT

cat <<PROBE > "$STAGE/usr/local/sbin/wcos-supervision-probe"
#!/bin/sh
set -eu
SVC="wcos-secd-broker.service"
LIMIT_MS="${LIMIT_MS}"
WATCHDOG_MS="${WATCHDOG_MS}"
say() { echo "WCOS-SUPERVISION: \$*"; }

uptime_ms() {
  awk '{printf "%d", \$1 * 1000}' /proc/uptime
}

wait_ready() {
  local want_restarts="\$1" prev_pid="\$2" deadline="\$3"
  while :; do
    state=\$(systemctl show "\$SVC" -p ActiveState --value 2>/dev/null || echo unknown)
    pid=\$(systemctl show "\$SVC" -p MainPID --value 2>/dev/null || echo 0)
    restarts=\$(systemctl show "\$SVC" -p NRestarts --value 2>/dev/null || echo 0)
    ready_pid=\$(cat /run/wcos-secd/ready 2>/dev/null || echo "")
    if [ "\$state" = "active" ] && [ "\$pid" != "0" ] && [ "\$pid" != "\$prev_pid" ] \
       && [ "\$restarts" -ge "\$want_restarts" ] && [ "\$ready_pid" = "\$pid" ]; then
      printf '%s %s\n' "\$pid" "\$restarts"
      return 0
    fi
    now=\$(uptime_ms)
    if [ "\$now" -ge "\$deadline" ]; then
      return 1
    fi
    sleep 0.05
  done
}

# Wait up to 10s for initial Type=notify startup
t_init=\$(uptime_ms)
if ! init_info=\$(wait_ready 0 0 \$((t_init + 10000))); then
  say "FAIL initial start of \$SVC timed out"
  exit 1
fi
cur_pid=\${init_info%% *}
cur_restarts=\${init_info##* }
say "initial service=\$SVC pid=\$cur_pid restarts=\$cur_restarts"

run_kill_cycle() {
  local tag="\$1" target_restarts="\$2"
  local t0 t1 dt new_info new_pid new_restarts
  t0=\$(uptime_ms)
  kill -9 "\$cur_pid"
  if ! new_info=\$(wait_ready "\$target_restarts" "\$cur_pid" \$((t0 + 10000))); then
    say "\$tag FAIL restart timed out after SIGKILL pid=\$cur_pid"
    exit 1
  fi
  t1=\$(uptime_ms)
  dt=\$((t1 - t0))
  new_pid=\${new_info%% *}
  new_restarts=\${new_info##* }
  if [ "\$dt" -le "\$LIMIT_MS" ]; then
    say "\$tag pid=\${cur_pid}->\${new_pid} restarts=\${cur_restarts}->\${new_restarts} restart_ms=\${dt} limit_ms=\${LIMIT_MS} PASS"
  else
    say "\$tag pid=\${cur_pid}->\${new_pid} restarts=\${cur_restarts}->\${new_restarts} restart_ms=\${dt} limit_ms=\${LIMIT_MS} FAIL"
    exit 1
  fi
  cur_pid="\$new_pid"
  cur_restarts="\$new_restarts"
}

run_watchdog_hang_cycle() {
  local target_restarts="\$1"
  local t0 t1 dt max_total new_info new_pid new_restarts wd_log
  max_total=\$((WATCHDOG_MS + LIMIT_MS))
  t0=\$(uptime_ms)
  # Freeze the entire broker process group/PID so WATCHDOG=1 pings stop
  kill -STOP "\$cur_pid"
  if ! new_info=\$(wait_ready "\$target_restarts" "\$cur_pid" \$((t0 + max_total + 5000))); then
    say "watchdog FAIL restart timed out after SIGSTOP pid=\$cur_pid"
    exit 1
  fi
  t1=\$(uptime_ms)
  dt=\$((t1 - t0))
  new_pid=\${new_info%% *}
  new_restarts=\${new_info##* }
  if journalctl -u "\$SVC" --no-pager 2>/dev/null | grep -qi "watchdog timeout"; then
    wd_log="yes"
  else
    wd_log="no"
  fi
  if [ "\$wd_log" = "yes" ] && [ "\$dt" -le "\$max_total" ]; then
    say "watchdog pid=\${cur_pid}->\${new_pid} restarts=\${cur_restarts}->\${new_restarts} total_ms=\${dt} watchdog_ms=\${WATCHDOG_MS} limit_ms=\${LIMIT_MS} watchdog_log=\${wd_log} PASS"
  else
    say "watchdog pid=\${cur_pid}->\${new_pid} restarts=\${cur_restarts}->\${new_restarts} total_ms=\${dt} watchdog_ms=\${WATCHDOG_MS} limit_ms=\${LIMIT_MS} watchdog_log=\${wd_log} FAIL"
    exit 1
  fi
  cur_pid="\$new_pid"
  cur_restarts="\$new_restarts"
}

run_kill_cycle "kill1" 1
run_kill_cycle "kill2" 2
run_watchdog_hang_cycle 3
say "verdict=PASS service=\$SVC"
PROBE
chmod 0755 "$STAGE/usr/local/sbin/wcos-supervision-probe" 2>/dev/null || true

cat <<'PUNIT' > "$STAGE/etc/systemd/system/wcos-supervision-probe.service"
[Unit]
Description=WCOS supervised-service crash & watchdog probe (M2 reliability gate)
After=multi-user.target wcos-secd-broker.service boot-complete.target systemd-bless-boot.service
Before=wcos-selftest.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/wcos-supervision-probe
StandardOutput=journal+console
StandardError=journal+console
TimeoutStartSec=60
PUNIT

cat <<'DROPIN' > "$STAGE/etc/systemd/system/wcos-selftest.service.d/10-after-supervision.conf"
[Unit]
After=wcos-supervision-probe.service
DROPIN

EXTRA_IMG="$TMP/extra-units.img"
truncate -s 8M "$EXTRA_IMG"
"$MKFS_EXT4" -q -F -L WCOSEXTRA -d "$STAGE" "$EXTRA_IMG"

OVERLAY="$TMP/overlay.qcow2"
VARS_COPY="$TMP/OVMF_VARS.fd"
SERIAL_LOG="$TMP/serial.log"
QEMU_ERR="$TMP/qemu.err"

qemu-img create -q -f qcow2 -F "$BASE_FMT" -b "$IMG_ABS" "$OVERLAY"
cp "$OVMF_VARS" "$VARS_COPY"

QEMU_CMD=(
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
  -drive "file=$EXTRA_IMG,if=none,id=wcosextra,format=raw,readonly=on"
  -device "virtio-blk-pci,drive=wcosextra,serial=wcosextra"
)
if [ "$ACCEL" = "kvm" ]; then
  QEMU_CMD+=(-accel kvm -cpu host)
else
  QEMU_CMD+=(-accel tcg -cpu max)
fi

: > "$SERIAL_LOG"
: > "$QEMU_ERR"
QEMU_RC=0
timeout -k 5 "$TIMEOUT_S" "${QEMU_CMD[@]}" -serial "file:$SERIAL_LOG" </dev/null >/dev/null 2>"$QEMU_ERR" || QEMU_RC=$?
if [ "$QEMU_RC" -eq 124 ]; then
  echo "service-supervision-test: boot timed out after ${TIMEOUT_S}s (accel=$ACCEL, smp=$SMP)" >&2
fi

if [ -n "$LOG_DIR" ]; then
  mkdir -p "$LOG_DIR"
  cp "$SERIAL_LOG" "$LOG_DIR/serial.log"
  cp "$QEMU_ERR" "$LOG_DIR/qemu.err"
fi

check_logs "$SERIAL_LOG"

if [ "$FAIL" -ne 0 ]; then
  dump_failure_diagnostics "$SERIAL_LOG" "$QEMU_ERR"
  if [ -z "$LOG_DIR" ] && [ -n "$FAIL_DIR" ]; then
    SAVE_DIR="$FAIL_DIR/$(date +%Y%m%d-%H%M%S)-$$"
    if mkdir -p "$SAVE_DIR" 2>/dev/null; then
      cp "$SERIAL_LOG" "$SAVE_DIR/serial.log" 2>/dev/null || true
      cp "$QEMU_ERR" "$SAVE_DIR/qemu.err" 2>/dev/null || true
      echo "service-supervision-test: saved failure logs to $SAVE_DIR" >&2
    fi
  fi
fi

echo "service-supervision-test: $PASS passed, $FAIL failed (accel=$ACCEL, smp=$SMP, limit_ms=$LIMIT_MS, watchdog_sec=$WATCHDOG_SEC)"
[ "$FAIL" -eq 0 ]
