#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# shellcheck disable=SC2319  # "$?" right after [ ] is the check result passed to res
# A/B rollback test for the systemd image (Phase 1 exit 5). Verified on TCG and KVM: bootcheck 10/0,
# watchdog 9/0. It needs a QEMU slot (about 4 boots, 2-4 min on the shared box).
# When a prebuilt mode-specific image already exists at work/wcos-systemd-abtest-<mode>.img (or
# ABTEST_IMG, e.g. work/wcos-systemd-abtest.img) and AB_REBUILD!=1, it boots that image directly
# without sudo or mmdebstrap (normal-user safe). Otherwise it builds the rollback-test image variant
# via build-image.sh (the normal image is not touched) and boots it with guest reboots kept inside
# one QEMU process (QEMU_REBOOT=1), so systemd-boot's boot counting on the ESP of the run's qcow2
# overlay carries over from boot to boot.
#   MODE=bootcheck (default): slot A's wcos-boot-check fails -> boot-complete.target fails ->
#        systemd-bless-boot does not run -> wcos-selftest reboots. After 3 tries slot A is marked
#        bad (wcos-a+0-3.conf) and systemd-boot boots slot B, which completes and is blessed.
#   MODE=watchdog: slot A's check freezes PID 1 (init.scope cgroup.freeze), so systemd stops
#        pinging the i6300esb watchdog and the hardware resets the machine (RuntimeWatchdogSec=30s).
#        Same expectation: 3 failed tries on A, then B boots and is blessed.
# Prints "ab-rollback-test: N passed, M failed". Log: work/ab-rollback-<mode>.log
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
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../.." && pwd)"; WORK="${WORK:-$HERE/work}"
if [ "$#" -gt 0 ]; then
  echo "usage: MODE=bootcheck|watchdog $0" >&2
  exit 2
fi
MODE="${MODE:-bootcheck}"
case "$MODE" in bootcheck|watchdog) ;; *) echo "MODE must be bootcheck or watchdog" >&2; exit 2;; esac
case "${AB_REBUILD:-0}" in 0|1) ;; *) echo "AB_REBUILD must be 0 or 1" >&2; exit 2;; esac
if ! [[ "${QEMU_TIMEOUT:-1800}" =~ ^[1-9][0-9]*$ ]] || [ "${QEMU_TIMEOUT:-1800}" -gt 86400 ]; then
  echo "QEMU_TIMEOUT must be an integer 1..86400 (got '$(_scrub_path "${QEMU_TIMEOUT:-}")')" >&2; exit 2
fi
if ! [[ "${QEMU_STALL_SECS:-120}" =~ ^[0-9]+$ ]] || [ "${QEMU_STALL_SECS:-120}" -gt 86400 ]; then
  echo "QEMU_STALL_SECS must be an integer 0..86400 (got '$(_scrub_path "${QEMU_STALL_SECS:-}")')" >&2; exit 2
fi
skip() { echo "SKIP: $1"; exit 77; }
if [ "${KERNEL+set}" = "set" ]; then
  _reject_unsafe_path "KERNEL" "$KERNEL"
  if [ -p "$KERNEL" ] || [ -d "$KERNEL" ]; then echo "refusing non-regular KERNEL: $(_scrub_path "$KERNEL")" >&2; exit 2; fi
  _reject_unreadable_file "KERNEL" "$KERNEL"
else
  KERNEL="$ROOT/kernel/boot/work/bzImage-wcos"
fi
OVMF_CODE="${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}"
OVMF_VARS="${OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}"
_reject_unsafe_path "OVMF_CODE" "$OVMF_CODE"
_reject_unsafe_path "OVMF_VARS" "$OVMF_VARS"
if [ "${ABTEST_IMG+set}" = "set" ]; then
  IMG="$ABTEST_IMG"
else
  IMG="$WORK/wcos-systemd-abtest-$MODE.img"
fi
_reject_unsafe_path "ABTEST_IMG" "$IMG"
if [ -p "$IMG" ] || [ -d "$IMG" ]; then echo "refusing non-regular ABTEST_IMG: $(_scrub_path "$IMG")" >&2; exit 2; fi
_reject_unreadable_file "ABTEST_IMG" "$IMG"
_reject_unsafe_path "WORK" "$WORK"
if [ -e "$WORK" ] && [ ! -d "$WORK" ]; then echo "error: refusing non-directory WORK: $(_scrub_path "$WORK")" >&2; exit 2; fi
_reject_readonly_dir "WORK" "$WORK"
if [ "${AB_REBUILD:-0}" = 1 ]; then
  _reject_readonly_dir "ABTEST_IMG parent" "$(dirname -- "$IMG")"
fi
if ! [ -r "$OVMF_CODE" ] || ! [ -r "$OVMF_VARS" ]; then skip "OVMF firmware missing ($(_scrub_path "$OVMF_CODE"), $(_scrub_path "$OVMF_VARS"))"; fi
for tool in qemu-system-x86_64 qemu-img; do
  command -v "$tool" >/dev/null 2>&1 || skip "missing host tool: $tool"
done
mkdir -p "$WORK"
if [ "${AB_REBUILD:-0}" != 1 ] && [ -r "$IMG" ]; then
  echo "ab-rollback-test: using prebuilt image $IMG (no sudo needed)"
else
  [ -e "$KERNEL" ] || skip "kernel missing at $(_scrub_path "$KERNEL") (run kernel/boot/build-kernel.sh)"
  for tool in mmdebstrap sudo; do
    command -v "$tool" >/dev/null 2>&1 || skip "missing host tool: $tool (and no prebuilt $IMG)"
  done
  sudo -n true 2>/dev/null || skip "passwordless sudo unavailable (needed by build-image.sh; or supply prebuilt $IMG)"
  AB_TEST="$MODE" IMG_OUT="$IMG" "$HERE/build-image.sh" > "$WORK/build-abtest.log" 2>&1 || { echo "build failed, see $WORK/build-abtest.log"; exit 1; }
fi
LOG="$WORK/ab-rollback-$MODE.log"
_reject_unsafe_path "ab-rollback log" "$LOG"
_reject_unsafe_path "ab-rollback stall log" "$LOG.stall"
start=$(date +%s)
rc=0
QEMU_REBOOT=1 QEMU_TIMEOUT="${QEMU_TIMEOUT:-1800}" QEMU_STALL_SECS="${QEMU_STALL_SECS:-120}" QEMU_LOG="$LOG" "$HERE/run-uefi-qemu.sh" "$IMG" || rc=$?
echo "boots finished in $(( $(date +%s) - start ))s (qemu exit $rc), log: $LOG"
CLEAN="$(mktemp "$WORK/ab-rollback-$MODE.clean.XXXXXX")"
chmod 600 "$CLEAN" 2>/dev/null || true
trap 'rm -f "$CLEAN"' EXIT INT TERM
head -c 16777216 "$LOG" | tr -d '\r' > "$CLEAN"
# A rare TCG boot stall after a reset was seen once (log kept as ab-rollback-watchdog.hung-1.log); the
# harness then dumps the CPU state to "$LOG.stall" and sends system_reset. Say so, never hide it.
[ ! -s "$LOG.stall" ] || echo "  NOTE harness sent $(grep -c '^stall ' "$LOG.stall") system_reset after a serial stall, see $LOG.stall"
pass=0; fail=0
res() { if [ "$2" = 0 ]; then pass=$((pass+1)); echo "  ok   $1"; else fail=$((fail+1)); echo "  FAIL $1"; fi; }
expect() { local _rc=0; grep -aEq "$2" "$CLEAN" || _rc=$?; res "$1" "$_rc"; }
count() { grep -acE "$1" "$CLEAN" || true; }
check_rc() { local _rc=0; "$@" || _rc=$?; return "$_rc"; }
if [ "$MODE" = bootcheck ]; then
  n=$(count "WCOS-BOOTCHECK: FAIL forced by wcos.abtest=bootcheck"); _rc=0; [ "$n" -eq 3 ] || _rc=$?; res "slot A failed its health check 3 times (got $n)" "$_rc"
  n=$(count "WCOS-AB: boot not complete, rebooting"); _rc=0; [ "$n" -eq 3 ] || _rc=$?; res "3 reboots after incomplete boots (got $n)" "$_rc"
else
  n=$(count "WCOS-BOOTCHECK: freezing PID 1"); _rc=0; [ "$n" -eq 3 ] || _rc=$?; res "slot A froze PID 1 3 times (got $n)" "$_rc"
fi
boots=$(count "BdsDxe: starting"); _rc=0; [ "$boots" -ge 4 ] || _rc=$?; res "4 or more firmware boots (got $boots)" "$_rc"
expect "slot B booted"                   "WCOS-SELFTEST: boot-assessment entry=wcos-b(\+[0-9-]+)?\.conf "
expect "boot-complete reached on B"      "WCOS-SELFTEST: boot-assessment entry=wcos-b.* boot-complete=active "
expect "B blessed by systemd-bless-boot" "WCOS-SELFTEST: boot-assessment entry=wcos-b.* bless=good"
expect "slot A marked bad on the ESP"    "WCOS-SELFTEST: loader-entries=.*wcos-a\+0-3\.conf"
expect "slot B renamed to a good entry"  "WCOS-SELFTEST: loader-entries=.*wcos-b\.conf"
expect "WCOS-AB on slot B"               "WCOS-AB: boot complete on entry wcos-b"
expect "guest powered off cleanly"       "reboot: Power down"
grep -aE "WCOS-(AB|BOOTCHECK|SELFTEST: (boot-assessment|loader-entries))" "$CLEAN" | sed 's/^/  | /' || true
echo "ab-rollback-test: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
