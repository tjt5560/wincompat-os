#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Boot the WCOS kernel with the Debian+Wine root filesystem in QEMU and run the Wine bring-up
# tests (kernel/boot/guest/wcos-wine-tests.sh). The rootfs is used with -snapshot, so every run
# starts from the same clean image. When rootfs-wine.ext4 (or WINE_IMG) is already present, this
# script needs no sudo or mmdebstrap (normal-user safe). Results (logs, screenshots) come back on
# a second virtio disk as a tar stream and are unpacked to kernel/boot/work/wine-results/.
# Usage: wine-boot-test.sh [kernel]
# Env:   WINE_IMG (default work/rootfs-wine.ext4), QEMU_TIMEOUT (default 3000 s), QEMU_MEM (3G),
#        QEMU_SMP (4), QEMU_ACCEL (default: kvm if /dev/kvm writable else tcg)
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

_reject_readonly_dir() {
  local label="$1" p="$2"
  local cur="$p"
  while [ ! -e "$cur" ] && [ ! -L "$cur" ]; do
    local parent
    parent="$(dirname -- "$cur")"
    if [ "$parent" = "$cur" ]; then
      break
    fi
    cur="$parent"
  done
  if [ ! -L "$cur" ] && [ -e "$cur" ]; then
    local mode_oct=""
    mode_oct="$(stat -c '%a' -- "$cur" 2>/dev/null || true)"
    if [ -n "$mode_oct" ] && (( (8#${mode_oct} & 8#222) == 0 )); then
      echo "error: refusing read-only ${label} directory: $(_scrub_path "$cur")" >&2
      exit 2
    fi
    if command -v python3 >/dev/null 2>&1; then
      if ! python3 -c 'import os, sys; st = os.statvfs(sys.argv[1]); fl = getattr(st, "f_flag", None); sys.exit(1 if (isinstance(fl, int) and (fl & getattr(os, "ST_RDONLY", 1))) else 0)' "$cur" 2>/dev/null; then
        echo "error: refusing read-only filesystem for ${label}: $(_scrub_path "$cur")" >&2
        exit 2
      fi
    fi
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
if [ "$#" -gt 1 ]; then
  echo "usage: wine-boot-test.sh [kernel]" >&2
  exit 2
fi
HERE="$(cd "$(dirname "$0")" && pwd)"
if [ "${WORK+set}" != "set" ]; then
  WORK="$HERE/work"
fi
_reject_unsafe_path "WORK" "$WORK"
if [ -e "$WORK" ] && [ ! -d "$WORK" ]; then
  echo "error: refusing non-directory WORK: $(_scrub_path "$WORK")" >&2
  exit 2
fi
if [ "$#" -eq 1 ]; then
  K="$1"
  _reject_unsafe_path "kernel" "$K"
  if [ -L "$K" ] || [ -p "$K" ] || [ -d "$K" ]; then
    echo "error: refusing non-regular kernel path: $(_scrub_path "$K")" >&2
    exit 2
  fi
  _reject_unreadable_file "kernel" "$K"
else
  K="$WORK/bzImage-wcos"
  _reject_unsafe_path "kernel" "$K"
  if [ -L "$K" ] || [ -p "$K" ] || [ -d "$K" ]; then
    echo "error: refusing non-regular kernel path: $(_scrub_path "$K")" >&2
    exit 2
  fi
  _reject_unreadable_file "kernel" "$K"
fi
if [ "${WINE_IMG+set}" = "set" ]; then
  IMG="$WINE_IMG"
else
  IMG="$WORK/rootfs-wine.ext4"
fi
_reject_unsafe_path "WINE_IMG" "$IMG"
if [ -L "$IMG" ] || [ -p "$IMG" ] || [ -d "$IMG" ]; then
  echo "error: refusing non-regular WINE_IMG: $(_scrub_path "$IMG")" >&2
  exit 2
fi
_reject_unreadable_file "WINE_IMG" "$IMG"
TIMEOUT_VAL="${QEMU_TIMEOUT:-3000}"
if ! [[ "$TIMEOUT_VAL" =~ ^[1-9][0-9]*$ ]] || [ "$TIMEOUT_VAL" -gt 86400 ]; then
  echo "error: QEMU_TIMEOUT must be 1..86400 (got '$(_scrub_path "$TIMEOUT_VAL")')" >&2
  exit 2
fi
SMP_VAL="${QEMU_SMP:-4}"
if ! [[ "$SMP_VAL" =~ ^[1-9][0-9]*$ ]] || [ "$SMP_VAL" -gt 128 ]; then
  echo "error: QEMU_SMP must be 1..128 (got '$(_scrub_path "$SMP_VAL")')" >&2
  exit 2
fi
MEM_VAL="${QEMU_MEM:-3G}"
if ! [[ "$MEM_VAL" =~ ^[1-9][0-9]*[MG]?$ ]]; then
  echo "error: invalid QEMU_MEM: $(_scrub_path "$MEM_VAL")" >&2
  exit 2
fi
case "${QEMU_ACCEL:-}" in
  ""|kvm|tcg) ;;
  *) echo "error: QEMU_ACCEL must be kvm or tcg (got '$(_scrub_path "${QEMU_ACCEL}")')" >&2; exit 2 ;;
esac
skip() { echo "SKIP: $1"; exit 77; }
_reject_readonly_dir "WORK" "$WORK"
[ -e "$K" ] || { echo "no kernel at $(_scrub_path "$K") (make kernel)" >&2; exit 1; }
command -v qemu-system-x86_64 >/dev/null 2>&1 || skip "missing host tool: qemu-system-x86_64"
if [ ! -f "$IMG" ]; then
  for tool in mmdebstrap sudo; do
    command -v "$tool" >/dev/null 2>&1 || skip "missing $(_scrub_path "$IMG") and host tool $tool (cannot build rootfs non-root)"
  done
  sudo -n true 2>/dev/null || skip "missing $(_scrub_path "$IMG") and passwordless sudo unavailable (supply prebuilt rootfs-wine.ext4)"
  "$HERE/build-rootfs.sh" || exit 1
fi
OUT="$WORK/wine-results"; LOG="$WORK/boot-wine.log"
_reject_unsafe_path "OUT" "$OUT"
_reject_unsafe_path "LOG" "$LOG"
rm -rf "$OUT"; mkdir -p "$OUT"
CLEAN="$(mktemp "$WORK/boot-wine.clean.XXXXXX")"
chmod 600 "$CLEAN"
trap 'rm -f "$CLEAN"' EXIT INT TERM
truncate -s 0 "$WORK/results.tar"; truncate -s 64M "$WORK/results.tar"
if [ -n "${QEMU_ACCEL:-}" ]; then ACCEL="$QEMU_ACCEL"; else ACCEL="tcg"; [ -w /dev/kvm ] && ACCEL="kvm"; fi
echo "booting $(_scrub_path "$K") + $(_scrub_path "$IMG") (accel=$ACCEL)"
start=$(date +%s)
rc=0
timeout "${QEMU_TIMEOUT:-3000}" qemu-system-x86_64 -machine q35,accel="$ACCEL" -cpu "${QEMU_CPU:-max}" \
  -smp "${QEMU_SMP:-4}" -m "${QEMU_MEM:-3G}" -nic none -nographic -no-reboot -snapshot \
  -kernel "$K" \
  -drive file="$IMG",format=raw,if=virtio \
  -drive file="$WORK/results.tar",format=raw,if=virtio,snapshot=off \
  -append "console=ttyS0 root=/dev/vda rw rootfstype=ext4 init=/sbin/wcos-guest-init panic=-1 loglevel=4 ${WCOS_APPEND:-}" \
  > "$LOG" 2>&1 < /dev/null || rc=$?
secs=$(( $(date +%s) - start ))
tar -xf "$WORK/results.tar" -C "$OUT" 2>/dev/null || true
echo "qemu exit=$rc after ${secs}s; log: $(_scrub_path "$LOG"); results: $(_scrub_path "$OUT")"
head -c 16777216 "$LOG" | tr -d '\r' > "$CLEAN"
grep -aE "WCOS-(GUEST|WINE)|PHASE1-|^  \|" "$CLEAN" || true
pass=0; fail=0
expect() { if grep -aq "$1" "$CLEAN"; then pass=$((pass+1)); echo "  ok   $1"; else fail=$((fail+1)); echo "  FAIL $1"; fi; }
expect "WCOS-GUEST: kernel 7.3.9-wcos"
expect "WCOS-WINE: wine-10"
expect "WCOS-WINE: 7zr add rc=0"
expect "WCOS-WINE: 7zr extract rc=0"
expect "WCOS-WINE: 7zr checksum verify PASS"
expect "WCOS-WINE: done"
echo "wine-boot-test: $pass passed, $fail failed (${secs}s)"
[ "$fail" -eq 0 ]
