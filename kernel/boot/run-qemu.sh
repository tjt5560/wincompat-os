#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Boot a kernel + the WCOS initramfs in QEMU, serial console on stdio.
# Usage: run-qemu.sh [kernel-image]   (default: work/bzImage-wcos, else work/vmlinuz-distro)
# Env: INITRD (default work/initramfs.cpio.gz; work/initramfs-distro.cpio.gz for vmlinuz-distro),
#      QEMU_TIMEOUT (seconds, default 300), QEMU_MEM (default 512M), QEMU_ACCEL (default: kvm if /dev/kvm writable else tcg),
#      QEMU_SMP (vCPUs, default 4:
#      boots are always multi-CPU so SMP/locking bugs show up in smoke, not later)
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
      -e 's#[A-Za-z]:[/\\]+Users[/\\]+[^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#([/\\](home|Users|run[/\\]media|media|mnt)[/\\])[^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#(^|file://localhost|[^A-Za-z0-9_])[/\\]root([/\\][^/\\[:space:]:",;'\'')]*)?([^A-Za-z0-9_-]|$)#\1/<user-dir>\3#gI')"
          if [ "$dec_out" != "$dec" ]; then
            s="$dec_out"
            pct_matched=1
          fi
        fi
        ;;
    esac
    if [ "$pct_matched" -eq 0 ]; then
      s="$(printf '%s' "$s" | "$sed_bin" -E \
      -e 's#[A-Za-z]:[/\\]+Users[/\\]+[^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#([/\\](home|Users|run[/\\]media|media|mnt)[/\\])[^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#(^|file://localhost|[^A-Za-z0-9_])[/\\]root([/\\][^/\\[:space:]:",;'\'')]*)?([^A-Za-z0-9_-]|$)#\1/<user-dir>\3#gI')"
    fi
  fi
  if [ -n "$tr_bin" ]; then
    s="$(printf '%s' "$s" | "$tr_bin" '\000-\037\177' ' ')"
  fi
  printf '%s' "$s"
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
  local p_norm="${p//\\//}"
  case "$p_norm" in
    *".."*)
      local old_ifs="$IFS" comp
      IFS='/'
      for comp in $p_norm; do
        if [ "$comp" = ".." ]; then
          IFS="$old_ifs"
          echo "error: refusing '..' traversal in ${label}: $sp" >&2
          exit 2
        fi
      done
      IFS="$old_ifs"
      ;;
  esac
  local p_slash="$p_norm"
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
  if [ -p "$p" ] || [ -S "$p" ] || [ -b "$p" ] || [ -c "$p" ] || { [ -e "$p" ] && [ ! -f "$p" ] && [ ! -d "$p" ]; }; then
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

_reject_unreadable_file() {
  local label="$1" p="$2"
  if [ -e "$p" ]; then
    local mode_oct=""
    mode_oct="$(stat -c '%a' -- "$p" 2>/dev/null || true)"
    if [ -n "$mode_oct" ] && (( (8#${mode_oct} & 8#444) == 0 )); then
      echo "error: refusing unreadable ${label}: $(_scrub_path "$p")" >&2
      exit 2
    fi
    if [ ! -r "$p" ]; then
      echo "error: refusing unreadable ${label}: $(_scrub_path "$p")" >&2
      exit 2
    fi
  fi
}

if [ "$#" -gt 1 ]; then
  echo "usage: run-qemu.sh [kernel-image]" >&2
  exit 2
fi
HERE="$(cd "$(dirname "$0")" && pwd)"; WORK="$HERE/work"
K="${1:-}"
K_EXPLICIT=0
if [ "$#" -eq 1 ]; then
  K_EXPLICIT=1
  _reject_unsafe_path "kernel-image" "$K"
  if [ -L "$K" ] || [ -p "$K" ] || [ -d "$K" ]; then
    echo "run-qemu: refusing non-regular kernel image: $(_scrub_path "$K")" >&2
    exit 2
  fi
else
  if [ -e "$WORK/bzImage-wcos" ]; then K="$WORK/bzImage-wcos"; else K="$WORK/vmlinuz-distro"; fi
fi
if [ -n "${QEMU_ACCEL:-}" ]; then
  case "$QEMU_ACCEL" in
    kvm|tcg) ACCEL="$QEMU_ACCEL" ;;
    *) echo "run-qemu: QEMU_ACCEL must be kvm or tcg (got '$(_scrub_path "$QEMU_ACCEL")')" >&2; exit 2 ;;
  esac
else
  ACCEL="tcg"; [ -w /dev/kvm ] && ACCEL="kvm"
fi
SMP_VAL="${QEMU_SMP:-4}"
TIMEOUT_VAL="${QEMU_TIMEOUT:-300}"
MEM_VAL="${QEMU_MEM:-512M}"
if ! [[ "$SMP_VAL" =~ ^[1-9][0-9]*$ ]] || [ "$SMP_VAL" -gt 128 ]; then
  echo "run-qemu: QEMU_SMP must be an integer 1..128 (got '$(_scrub_path "$SMP_VAL")')" >&2
  exit 2
fi
if ! [[ "$TIMEOUT_VAL" =~ ^[1-9][0-9]*$ ]] || [ "$TIMEOUT_VAL" -gt 86400 ]; then
  echo "run-qemu: QEMU_TIMEOUT must be an integer 1..86400 (got '$(_scrub_path "$TIMEOUT_VAL")')" >&2
  exit 2
fi
if ! [[ "$MEM_VAL" =~ ^[1-9][0-9]*[MmGg]?$ ]]; then
  echo "run-qemu: QEMU_MEM must be a positive size like 512M or 2G (got '$(_scrub_path "$MEM_VAL")')" >&2
  exit 2
fi
[ -f "$K" ] && [ ! -p "$K" ] || { echo "no kernel image (run build-kernel.sh or fetch-distro-kernel.sh)" >&2; exit 1; }
if [ "$K_EXPLICIT" -eq 0 ]; then
  KREAL="$(readlink -f "$K")"
  _reject_unsafe_path "kernel-image" "$KREAL"
  _reject_unreadable_file "kernel-image" "$KREAL"
else
  _reject_unreadable_file "kernel-image" "$K"
fi
# initrd: INITRD overrides; the Debian test kernel gets its own image (with its matched binfmt_misc.ko)
if [ "${INITRD+set}" = "set" ]; then
  _reject_unsafe_path "INITRD" "$INITRD"
  if [ -L "$INITRD" ] || [ -p "$INITRD" ] || [ -d "$INITRD" ]; then
    echo "run-qemu: refusing non-regular INITRD: $(_scrub_path "$INITRD")" >&2
    exit 2
  fi
else
  INITRD="$WORK/initramfs.cpio.gz"
  [ "$(basename "$K")" = vmlinuz-distro ] && INITRD="$WORK/initramfs-distro.cpio.gz"
  _reject_unsafe_path "INITRD" "$INITRD"
fi
[ ! -L "$INITRD" ] && [ ! -p "$INITRD" ] && [ -f "$INITRD" ] || { echo "no initramfs $(_scrub_path "$INITRD") (run build-initramfs.sh)" >&2; exit 1; }
_reject_unreadable_file "INITRD" "$INITRD"
echo "initrd $(_scrub_path "$INITRD") sha256 $(sha256sum "$INITRD" | cut -d' ' -f1)" >&2
echo "booting $(_scrub_path "$K") with accel=$ACCEL" >&2
exec timeout "${QEMU_TIMEOUT:-300}" qemu-system-x86_64 -machine q35,accel="$ACCEL" -cpu max -smp "${QEMU_SMP:-4}" -m "${QEMU_MEM:-512M}" \
  -nographic -no-reboot -kernel "$K" -initrd "$INITRD" \
  -nic none \
  -append "console=ttyS0 panic=-1 loglevel=4"
