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
HERE="$(cd "$(dirname "$0")" && pwd)"; WORK="${WORK:-$HERE/work}"
EXTRA=()
if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  echo "usage: $0 [--extra-units DIR]"
  exit 0
fi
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
  echo "error: QEMU_SMP must be an integer 1..128 (got '$(_scrub_path "$SMP_VAL")')" >&2; exit 2
fi
if [ "${QEMU_LOG+set}" = "set" ]; then LOG="$QEMU_LOG"; else LOG="$WORK/systemd-boot-test.log"; fi
_reject_unsafe_path "QEMU_LOG" "$LOG"
if [ -d "$LOG" ] || [ -p "$LOG" ]; then
  echo "error: refusing non-regular QEMU_LOG target: $(_scrub_path "$LOG")" >&2; exit 2
fi
_reject_unsafe_path "WORK" "$WORK"
if [ -e "$WORK" ] && [ ! -d "$WORK" ]; then echo "error: refusing non-directory WORK: $(_scrub_path "$WORK")" >&2; exit 2; fi
_reject_readonly_dir "WORK" "$WORK"
_reject_unsafe_path "QEMU_LOG lock" "$LOG.lock"
_reject_readonly_dir "QEMU_LOG parent" "$(dirname -- "$LOG")"
[ -e "$WORK/wcos-systemd.img" ] || "$HERE/build-image.sh" || exit 1
mkdir -p "$(dirname "$LOG")" "$WORK"
if command -v flock >/dev/null 2>&1; then
  exec 9>"$LOG.lock"
  flock -n 9 || { echo "waiting for lock on $(_scrub_path "$LOG.lock")..." >&2; flock 9; }
fi
CLEAN=$(mktemp "$WORK/systemd-boot-test.clean.XXXXXX")
chmod 600 "$CLEAN" 2>/dev/null || true
trap 'rm -f "$CLEAN"' EXIT INT TERM
start=$(date +%s)
rc=0; WCOS_LOG_LOCKED=1 QEMU_LOG="$LOG" "$HERE/run-uefi-qemu.sh" "${EXTRA[@]}" || rc=$?
echo "boot finished in $(( $(date +%s) - start ))s (qemu exit $rc), log: $(_scrub_path "$LOG")"
head -c 16777216 "$LOG" | tr -d '\r' > "$CLEAN"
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
