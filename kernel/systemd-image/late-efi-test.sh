#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Boots a copy of the systemd image whose EFI partition stays hidden from systemd, so that the first wait for
# /efi times out (90 s). Not root: the hiding rule is written into the copy with debugfs. Three QEMU boots.
#   late:  the partition appears at 130 s. The healthy boot must still be marked good.
#   never: it never appears. The health check must still pass, with a separate WCOS-EFI error, and the boot
#          must not be marked good.
#   freeze: nothing is hidden, but the whole QEMU process is stopped for 95 s before systemd finds its devices.
#          This copies the stall seen once on Dec 22. The healthy boot must still be marked good.
# Usage: late-efi-test.sh [IMAGE]   (default work/wcos-systemd.img). MODES="late never freeze" picks the cases.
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
if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  echo "usage: late-efi-test.sh [IMAGE]"
  exit 0
fi
if [ "$#" -eq 1 ] && [[ "$1" == -* ]]; then
  echo "error: unknown option: $(_scrub_path "$1")" >&2
  exit 2
fi
if [ "$#" -gt 1 ]; then
  echo "usage: late-efi-test.sh [IMAGE]" >&2
  exit 2
fi
HERE="$(cd "$(dirname "$0")" && pwd)"; WORK="${WORK:-$HERE/work}"
if [ "$#" -eq 1 ]; then
  IMG="$1"
else
  IMG="$WORK/wcos-systemd.img"
fi
_reject_unsafe_path "image" "$IMG"
if [ -L "$IMG" ] || [ -p "$IMG" ] || [ -d "$IMG" ]; then
  echo "error: refusing non-regular image: $(_scrub_path "$IMG")" >&2
  exit 2
fi
_reject_unreadable_file "image" "$IMG"
_reject_unsafe_path "WORK" "$WORK"
if [ -e "$WORK" ] && [ ! -d "$WORK" ]; then echo "error: refusing non-directory WORK: $(_scrub_path "$WORK")" >&2; exit 2; fi
_reject_readonly_dir "WORK" "$WORK"
if ! [[ "${QEMU_TIMEOUT:-1200}" =~ ^[1-9][0-9]*$ ]] || [ "${QEMU_TIMEOUT:-1200}" -gt 86400 ]; then
  echo "error: QEMU_TIMEOUT must be an integer 1..86400 (got '$(_scrub_path "${QEMU_TIMEOUT:-}")')" >&2
  exit 2
fi
IFS=' ' read -r -a _modes <<< "${MODES:-late never freeze}"
if [ "${#_modes[@]}" -eq 0 ]; then
  echo "error: MODES must not be empty (allowed: late, never, freeze)" >&2
  exit 2
fi
for _m in "${_modes[@]}"; do
  case "$_m" in
    late|never|freeze) ;;
    *) echo "error: invalid mode in MODES: '$(_scrub_path "$_m")' (allowed: late, never, freeze)" >&2; exit 2 ;;
  esac
done
ESP=c12a7328-0000-4000-8000-00000000e5b0
OFFSET=$((264192 * 512))   # root partition, after the 128 MiB EFI partition (build-image.sh)
PATH="$PATH:/usr/sbin:/sbin"
for t in debugfs qemu-system-x86_64 qemu-img; do command -v $t >/dev/null || { echo "SKIP: missing $t"; exit 77; }; done
[ -r "$IMG" ] || { echo "SKIP: no image at $(_scrub_path "$IMG")"; exit 77; }
mkdir -p "$WORK"
T=$(mktemp -d "$WORK/late-efi.XXXXXX")
chmod 700 "$T" 2>/dev/null || true
trap 'rm -rf "$T"' EXIT INT TERM
pass=0; fail=0
res() { if [ "$2" = 0 ]; then pass=$((pass+1)); echo "  ok   $1"; else fail=$((fail+1)); echo "  FAIL $1"; fi; }
has() { local _rc=0; grep -aEq "$2" "$CLEAN" || _rc=$?; res "$1" "$_rc"; }
hasnt() { local _rc=0; if grep -aEq "$2" "$CLEAN"; then _rc=1; fi; res "$1" "$_rc"; }

# Stops QEMU for 95 s as soon as systemd waits for its devices (their limit is 90 s), then lets it go on.
freeze() {
  local pid=""
  until grep -aq "Expecting device" "$LOG" 2>/dev/null; do sleep 0.1; done
  pid=$(pgrep -f "^qemu-system-x86_64 .*-serial file:$LOG( |\$)" | head -1)
  [ -n "$pid" ] && kill -STOP "$pid" || return 1
  trap 'kill -CONT "$pid" 2>/dev/null' EXIT; trap 'exit 1' TERM
  sleep 95; kill -CONT "$pid" && touch "$T/froze"
}

# 99-zz: after 99-systemd.rules, so nothing sets the partition ready again
cat > "$T/rule" <<EOF
SUBSYSTEM=="block", ENV{ID_PART_ENTRY_UUID}=="$ESP", TEST!="/run/wcos-efi-now", ENV{SYSTEMD_READY}="0"
EOF
cat > "$T/unit" <<EOF
[Unit]
Description=Test only: show the EFI partition late
[Service]
ExecStart=/bin/sh -c 'while [ "\$\$(cut -d. -f1 /proc/uptime)" -lt 130 ]; do sleep 1; done; touch /run/wcos-efi-now; echo "WCOS-LATE-EFI: partition shown"; udevadm trigger --action=change --subsystem-match=block'
StandardOutput=journal+console
EOF
for mode in "${_modes[@]}"; do
  echo "== $mode"
  D="$T/disk.img"; rm -f "$D"; cp --sparse=always --reflink=auto "$IMG" "$D"; chmod u+w "$D" 2>/dev/null || true
  if [ "$mode" != freeze ]; then
    { echo "cd /etc/udev/rules.d"; echo "write $T/rule 99-zz-wcos-late-efi.rules"
      if [ "$mode" = late ]; then
        echo "cd /etc/systemd/system"; echo "write $T/unit wcos-late-efi.service"
        echo "symlink multi-user.target.wants/wcos-late-efi.service /etc/systemd/system/wcos-late-efi.service"
      fi; } > "$T/cmds"
    debugfs -w -f "$T/cmds" "$D?offset=$OFFSET" > "$T/debugfs.log" 2>&1
    debugfs -R "stat /etc/udev/rules.d/99-zz-wcos-late-efi.rules" "$D?offset=$OFFSET" 2>/dev/null | grep -q 'Type: regular' ||
      { echo "couldn't write into the image copy:"; head -c 65536 "$T/debugfs.log"; exit 1; }
  fi
  LOG="$WORK/late-efi-$mode.log"; CLEAN="$T/clean.log"; _reject_unsafe_path "late-efi log" "$LOG"; _reject_unsafe_path "late-efi host log" "$LOG.host"
  rm -f "$LOG" "$T/froze"; FREEZER=""
  if [ "$mode" = freeze ]; then freeze & FREEZER=$!; fi
  QEMU_LOG="$LOG" QEMU_TIMEOUT="${QEMU_TIMEOUT:-1200}" "$HERE/run-uefi-qemu.sh" "$D"
  [ -z "$FREEZER" ] || { kill "$FREEZER" 2>/dev/null; wait "$FREEZER" 2>/dev/null; }
  head -c 16777216 "$LOG" | tr -d '\r' > "$CLEAN"
  if [ "$mode" = freeze ]; then has "the first wait for the EFI partition timed out" "Timed out waiting for device dev-disk-by.*partuuid-c12a7328"; fi
  has "the health check passed" "WCOS-BOOTCHECK: OK "
  has "the wait before marking the boot good was used" "WCOS-EFI: WAIT "
  if [ "$mode" != never ]; then
    if [ "$mode" = late ]; then has "the partition was shown late" "WCOS-LATE-EFI: partition shown"
    else
      if test -e "$T/froze"; then res "QEMU was stopped for 95 s" 0; else res "QEMU was stopped for 95 s" 1; fi
      if test "$(grep -ac "BdsDxe: starting" "$CLEAN")" = 1; then res "the watchdog didn't reset the machine" 0; else res "the watchdog didn't reset the machine" 1; fi
      # Information only: does a stopped QEMU leave the same trace as the Dec 22 stall?
      grep -aE "rcu:.*(self-detected|starved)|soft lockup|hard LOCKUP" "$CLEAN" | sed 's/^/  | /'
      [ ! -s "$LOG.host" ] || sed 's/^/  | host: /' "$LOG.host" | cut -c1-300
    fi
    has "/efi was mounted in the end" "WCOS-EFI: OK /efi mounted"
    has "the boot was marked good" "WCOS-SELFTEST: boot-assessment .* boot-complete=active bless=good"
    has "the loader entry was renamed" "WCOS-SELFTEST: loader-entries=.*wcos-a\.conf"
    has "the whole self-test passed" "^(\[[ 0-9.]+\] [^ ]+: )?WCOS-SYSTEMD-OK"
  else
    has "a separate /efi error was logged" "WCOS-EFI: ERROR /efi can't be mounted .*health check passed"
    hasnt "no health-check failure was logged" "WCOS-BOOTCHECK: FAIL"
    hasnt "the boot was not marked good" "bless=good"
  fi
  has "the guest powered off" "reboot: Power down"
  grep -aE "WCOS-(EFI|LATE-EFI|BOOTCHECK|SELFTEST: boot-assessment|SYSTEMD-)" "$CLEAN" | sed 's/^/  | /'
done
echo "late-efi-test: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
