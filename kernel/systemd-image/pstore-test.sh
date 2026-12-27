#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# pstore round trip (stretch): boot with a tiny flag disk (virtio serial "wcospstore"); the
# selftest arms a marker and triggers a panic with sysrq-c; the kernel reboots (panic=5) inside
# the same QEMU process (RAM, and so ramoops, survives a warm reset) and the second boot must
# find a dmesg-ramoops record (in /sys/fs/pstore, or moved by systemd-pstore to
# /var/lib/systemd/pstore). Log: $QEMU_LOG (default work/pstore-test.log, flocked)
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
if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  echo "usage: QEMU_LOG=... $0"
  exit 0
fi
if [ "$#" -gt 0 ]; then
  echo "usage: QEMU_LOG=... $0" >&2
  exit 2
fi
HERE="$(cd "$(dirname "$0")" && pwd)"; WORK="${WORK:-$HERE/work}"
if [ "${QEMU_LOG+set}" = "set" ]; then LOG="$QEMU_LOG"; else LOG="$WORK/pstore-test.log"; fi
_reject_unsafe_path "QEMU_LOG" "$LOG"
if [ -L "$LOG" ] || [ -p "$LOG" ] || [ -d "$LOG" ]; then
  echo "error: refusing non-regular QEMU_LOG target: $(_scrub_path "$LOG")" >&2
  exit 2
fi
_reject_unsafe_path "WORK" "$WORK"
if [ -e "$WORK" ] && [ ! -d "$WORK" ]; then echo "error: refusing non-directory WORK: $(_scrub_path "$WORK")" >&2; exit 2; fi
_reject_unsafe_path "QEMU_LOG.lock" "$LOG.lock"
_reject_readonly_dir "QEMU_LOG" "$(dirname "$LOG")"
_reject_readonly_dir "WORK" "$WORK"
[ -e "$WORK/wcos-systemd.img" ] || "$HERE/build-image.sh" || exit 1
mkdir -p "$(dirname "$LOG")" "$WORK"
if command -v flock >/dev/null 2>&1; then
  exec 9>"$LOG.lock"
  flock -n 9 || { echo "waiting for lock on $(_scrub_path "$LOG.lock")..." >&2; flock 9; }
fi
FLAG=$(mktemp "$WORK/pstore-flag.XXXXXX.img")
CLEAN=$(mktemp "$WORK/pstore-test.clean.XXXXXX")
chmod 600 "$FLAG" "$CLEAN" 2>/dev/null || true
trap 'rm -f "$FLAG" "$CLEAN"' EXIT INT TERM
truncate -s 1M "$FLAG"
start=$(date +%s)
WCOS_LOG_LOCKED=1 QEMU_LOG="$LOG" QEMU_REBOOT=1 QEMU_EXTRA="-drive file=$FLAG,if=none,id=wcosflag,format=raw,readonly=on -device virtio-blk-pci,drive=wcosflag,serial=wcospstore" \
  rc=0; "$HERE/run-uefi-qemu.sh" || rc=$?
echo "boots finished in $(( $(date +%s) - start ))s (qemu exit $rc), log: $(_scrub_path "$LOG")"
head -c 16777216 "$LOG" | tr -d '\r' > "$CLEAN"
pass=0; fail=0
expect() { if grep -aEq "$2" "$CLEAN"; then pass=$((pass+1)); echo "  ok   $1"; else fail=$((fail+1)); echo "  FAIL $1"; fi; }
expect "crash armed, sysrq-c sent"        "WCOS-PSTORE: crashing"
expect "kernel panicked"                  "Kernel panic - not syncing: sysrq triggered crash"
boots=$(grep -ac "BdsDxe: starting" "$CLEAN" || true)   # firmware boot count (kernel banner is below loglevel=4)
if [ "$boots" -ge 2 ]; then pass=$((pass+1)); echo "  ok   rebooted ($boots boots)"; else fail=$((fail+1)); echo "  FAIL rebooted ($boots boots)"; fi
expect "dmesg-ramoops found after reboot" "(^|: )WCOS-PSTORE-OK"
grep -a "WCOS-PSTORE" "$CLEAN" | sed 's/^/  | /' || true
echo "pstore-test: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
