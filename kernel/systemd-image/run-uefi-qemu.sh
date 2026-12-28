#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Boot the systemd UEFI guest image in QEMU: q35, TCG, OVMF (pflash), systemd-boot, i6300esb.
# Test runs never modify the base image: each run gets a qcow2 overlay and its own OVMF_VARS copy
# in work/run-*/ (deleted afterwards unless KEEP_RUN=1). Serial console goes to QEMU_LOG.
# Usage: run-uefi-qemu.sh [--extra-units DIR] [image]   (default image work/wcos-systemd.img)
# --extra-units DIR (or WCOS_EXTRA_UNITS=DIR): test-only guest-unit injection for this boot only.
#   DIR is laid out like the guest root (e.g. usr/local/sbin/mytest, etc/systemd/system/mytest.service).
#   It is packed into a small ext4 disk in the run dir and attached as a read-only virtio disk with
#   serial "wcosextra"; the guest helper wcos-extra-units.service copies it in and starts the units.
#   Without the option no disk is attached and the helper is a no-op. The base image is never modified.
# Env: QEMU_LOG (default work/serial.log), QEMU_TIMEOUT (s, default 900), QEMU_SMP (default 4),
#      QEMU_MEM (default 2G; the ramoops address assumes 2G), QEMU_REBOOT=1 keeps a guest reboot
#      inside the same QEMU process (pstore test), QEMU_EXTRA (extra args), QEMU_ACCEL (default tcg)
#      QEMU_STALL_SECS=N (default 0 = off): if the serial log has not grown for N s, dump the CPU
#      state to "$QEMU_LOG.stall" via a private HMP socket and send system_reset (at most
#      QEMU_STALL_MAX times, default 3). Added after one rare post-watchdog-reset boot stall under TCG.
# Every run also writes "$QEMU_LOG.host" if the host paused, or the serial log was quiet for 15 s (host-watch.py).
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
HERE="$(cd "$(dirname "$0")" && pwd)"; WORK="$HERE/work"
EXTRA_UNITS="${WCOS_EXTRA_UNITS:-}"
if [ "${1:-}" = --extra-units ]; then
  [ $# -ge 2 ] || { echo "--extra-units needs a directory"; exit 2; }
  _reject_unsafe_path "--extra-units" "$2"
  EXTRA_UNITS="$2"; shift 2
fi
if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  echo "usage: run-uefi-qemu.sh [--extra-units DIR] [image]"
  exit 0
fi
if [ "$#" -eq 1 ] && [[ "$1" == -* ]]; then
  echo "error: unknown option: $(_scrub_path "$1")" >&2
  exit 2
fi
if [ "$#" -gt 1 ]; then
  echo "usage: run-uefi-qemu.sh [--extra-units DIR] [image]" >&2
  exit 2
fi
ACCEL_VAL="${QEMU_ACCEL:-tcg}"
case "$ACCEL_VAL" in
  kvm|tcg) ;;
  *) echo "error: QEMU_ACCEL must be kvm or tcg (got '$(_scrub_path "$ACCEL_VAL")')" >&2; exit 2 ;;
esac
SMP_VAL="${QEMU_SMP:-4}"
TIMEOUT_VAL="${QEMU_TIMEOUT:-900}"
MEM_VAL="${QEMU_MEM:-2G}"
STALL_VAL="${QEMU_STALL_SECS:-0}"
STALL_MAX_VAL="${QEMU_STALL_MAX:-3}"
REBOOT_VAL="${QEMU_REBOOT:-0}"
if ! [[ "$SMP_VAL" =~ ^[1-9][0-9]*$ ]] || [ "$SMP_VAL" -gt 128 ]; then
  echo "error: QEMU_SMP must be an integer 1..128 (got '$(_scrub_path "$SMP_VAL")')" >&2; exit 2
fi
if ! [[ "$TIMEOUT_VAL" =~ ^[1-9][0-9]*$ ]] || [ "$TIMEOUT_VAL" -gt 86400 ]; then
  echo "error: QEMU_TIMEOUT must be an integer 1..86400 (got '$(_scrub_path "$TIMEOUT_VAL")')" >&2; exit 2
fi
if ! [[ "$MEM_VAL" =~ ^[1-9][0-9]*[MmGg]?$ ]]; then
  echo "error: QEMU_MEM must be a positive size like 2G or 2048M (got '$(_scrub_path "$MEM_VAL")')" >&2; exit 2
fi
if ! [[ "$STALL_VAL" =~ ^[0-9]+$ ]]; then
  echo "error: QEMU_STALL_SECS must be a non-negative integer (got '$(_scrub_path "$STALL_VAL")')" >&2; exit 2
fi
if ! [[ "$STALL_MAX_VAL" =~ ^[1-9][0-9]*$ ]]; then
  echo "error: QEMU_STALL_MAX must be a positive integer (got '$(_scrub_path "$STALL_MAX_VAL")')" >&2; exit 2
fi
case "$REBOOT_VAL" in
  0|1) ;;
  *) echo "error: QEMU_REBOOT must be 0 or 1 (got '$(_scrub_path "$REBOOT_VAL")')" >&2; exit 2 ;;
esac
if [ -n "$EXTRA_UNITS" ]; then
  _reject_unsafe_path "--extra-units" "$EXTRA_UNITS"
  [ ! -L "$EXTRA_UNITS" ] && [ -d "$EXTRA_UNITS" ] || { echo "--extra-units: not a regular directory: $(_scrub_path "$EXTRA_UNITS")" >&2; exit 2; }
fi
if [ "$#" -eq 1 ]; then RAW_IMG="$1"; else RAW_IMG="$WORK/wcos-systemd.img"; fi
_reject_unsafe_path "image" "$RAW_IMG"
if [ -L "$RAW_IMG" ] || [ -p "$RAW_IMG" ] || [ -d "$RAW_IMG" ]; then
  echo "error: refusing non-regular image: $(_scrub_path "$RAW_IMG")" >&2; exit 2
fi
[ -f "$RAW_IMG" ] || { echo "no image at $(_scrub_path "$RAW_IMG") (run build-image.sh)" >&2; exit 1; }
_reject_unreadable_file "image" "$RAW_IMG"
IMG="$(realpath "$RAW_IMG")"
if [ "${QEMU_LOG+set}" = "set" ]; then LOG="$QEMU_LOG"; else LOG="$WORK/serial.log"; fi
_reject_unsafe_path "QEMU_LOG" "$LOG"
if [ -d "$LOG" ] || [ -p "$LOG" ]; then
  echo "error: refusing non-regular QEMU_LOG target: $(_scrub_path "$LOG")" >&2; exit 2
fi
_reject_unsafe_path "QEMU_LOG.lock" "$LOG.lock"
_reject_unsafe_path "QEMU_LOG.stall" "$LOG.stall"
_reject_unsafe_path "QEMU_LOG.host" "$LOG.host"
_reject_readonly_dir "QEMU_LOG" "$(dirname "$LOG")"
_reject_unsafe_path "WORK" "$WORK"
_reject_readonly_dir "WORK" "$WORK"
mkdir -p "$(dirname "$LOG")"
if [ "${WCOS_LOG_LOCKED:-0}" != 1 ] && command -v flock >/dev/null 2>&1; then
  exec 9>"$LOG.lock"
  flock -n 9 || { echo "waiting for lock on $LOG.lock..." >&2; flock 9; }
fi
CODE=/usr/share/OVMF/OVMF_CODE_4M.fd; VARS=/usr/share/OVMF/OVMF_VARS_4M.fd
mkdir -p "$WORK"
RUN="$(mktemp -d "$WORK/run-$(date +%Y%m%d-%H%M%S).XXXXXX")"
chmod 700 "$RUN" 2>/dev/null || true
WATCHER=""; HOSTWATCH=""
cleanup() { [ -z "$WATCHER" ] || kill "$WATCHER" 2>/dev/null || true; [ -z "$HOSTWATCH" ] || kill "$HOSTWATCH" 2>/dev/null || true; [ "${KEEP_RUN:-0}" = 1 ] || rm -rf "$RUN"; }
trap cleanup EXIT INT TERM
cp "$VARS" "$RUN/OVMF_VARS_4M.fd"
qemu-img create -q -f qcow2 -b "$IMG" -F raw "$RUN/overlay.qcow2"
EXTRADRIVE=""
if [ -n "$EXTRA_UNITS" ]; then
  [ -d "$EXTRA_UNITS" ] || { echo "--extra-units: not a directory: $EXTRA_UNITS"; exit 2; }
  # reject paths the guest helper would refuse, and links pointing outside DIR
  if (cd "$EXTRA_UNITS" && find . -mindepth 1 | grep -Eq '(^|/)\.\.(/|$)'); then echo "bad path"; exit 2; fi
  kb=$(du -sk "$EXTRA_UNITS" | cut -f1); mb=$(( kb / 1024 + 8 )); [ $mb -ge 8 ] || mb=8
  truncate -s "${mb}M" "$RUN/extra-units.img"
  /sbin/mkfs.ext4 -q -F -L WCOSEXTRA -d "$EXTRA_UNITS" "$RUN/extra-units.img"
  EXTRADRIVE="-drive file=$RUN/extra-units.img,if=none,id=wcosextra,format=raw,readonly=on -device virtio-blk-pci,drive=wcosextra,serial=wcosextra"
  echo "extra units from $EXTRA_UNITS (${mb}M disk, serial wcosextra)" >&2
fi
NOREBOOT="-no-reboot"; [ "${QEMU_REBOOT:-0}" = 1 ] && NOREBOOT=""
STALL="${QEMU_STALL_SECS:-0}"; MON="-monitor none"
[ "$STALL" -gt 0 ] && MON="-monitor unix:$RUN/mon.sock,server,nowait"
: > "$LOG"
echo "booting $IMG (UEFI, accel=${QEMU_ACCEL:-tcg}, smp=${QEMU_SMP:-4}), serial log: $LOG" >&2
if [ "$STALL" -gt 0 ]; then
  rm -f "$LOG.stall"
  python3 "$HERE/stall-watch.py" "$RUN/mon.sock" "$LOG" "$STALL" "${QEMU_STALL_MAX:-3}" "$LOG.stall" &
  WATCHER=$!
fi
# Host-side record of odd moments (machine paused, QEMU blocked or spinning), so a guest stall can be explained.
rm -f "$LOG.host"; SOCK=""; [ "$STALL" -gt 0 ] && SOCK="$RUN/mon.sock"
python3 "$HERE/host-watch.py" "$RUN/overlay.qcow2" "$LOG" "$LOG.host" ${SOCK:+"$SOCK"} &
HOSTWATCH=$!
# The script's IFS excludes spaces, so split these argument lists explicitly.
EXTRA_DRIVE_ARGS=(); MONITOR_ARGS=(); USER_QEMU_ARGS=()
IFS=$' \t\n' read -r -d '' -a EXTRA_DRIVE_ARGS <<< "$EXTRADRIVE" || true
IFS=$' \t\n' read -r -d '' -a MONITOR_ARGS <<< "$MON" || true
IFS=$' \t\n' read -r -d '' -a USER_QEMU_ARGS <<< "${QEMU_EXTRA:-}" || true
timeout "${QEMU_TIMEOUT:-900}" qemu-system-x86_64 \
  -machine q35,accel="${QEMU_ACCEL:-tcg}" -cpu max -smp "${QEMU_SMP:-4}" -m "${QEMU_MEM:-2G}" \
  -drive if=pflash,format=raw,unit=0,readonly=on,file="$CODE" \
  -drive if=pflash,format=raw,unit=1,file="$RUN/OVMF_VARS_4M.fd" \
  -drive file="$RUN/overlay.qcow2",if=virtio,format=qcow2 \
  -device i6300esb -nic none \
  "${EXTRA_DRIVE_ARGS[@]}" \
  -nographic "${MONITOR_ARGS[@]}" -serial file:"$LOG" $NOREBOOT "${USER_QEMU_ARGS[@]}" < /dev/null
