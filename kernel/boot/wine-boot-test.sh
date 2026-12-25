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
if [ "$#" -gt 1 ]; then
  echo "usage: wine-boot-test.sh [kernel]" >&2
  exit 2
fi
HERE="$(cd "$(dirname "$0")" && pwd)"; WORK="$HERE/work"
_reject_unsafe_path "WORK" "$WORK"
if [ "$#" -eq 1 ]; then
  K="$1"
  _reject_unsafe_path "kernel" "$K"
  if [ -L "$K" ] || [ -p "$K" ] || [ -d "$K" ]; then
    echo "error: refusing non-regular kernel path: $K" >&2
    exit 2
  fi
else
  K="$WORK/bzImage-wcos"
fi
if [ "${WINE_IMG+set}" = "set" ]; then
  IMG="$WINE_IMG"
else
  IMG="$WORK/rootfs-wine.ext4"
fi
_reject_unsafe_path "WINE_IMG" "$IMG"
if [ -L "$IMG" ] || [ -p "$IMG" ] || [ -d "$IMG" ]; then
  echo "error: refusing non-regular WINE_IMG: $IMG" >&2
  exit 2
fi
TIMEOUT_VAL="${QEMU_TIMEOUT:-3000}"
if ! [[ "$TIMEOUT_VAL" =~ ^[1-9][0-9]*$ ]] || [ "$TIMEOUT_VAL" -gt 86400 ]; then
  echo "error: QEMU_TIMEOUT must be 1..86400 (got '$TIMEOUT_VAL')" >&2
  exit 2
fi
SMP_VAL="${QEMU_SMP:-4}"
if ! [[ "$SMP_VAL" =~ ^[1-9][0-9]*$ ]] || [ "$SMP_VAL" -gt 128 ]; then
  echo "error: QEMU_SMP must be 1..128 (got '$SMP_VAL')" >&2
  exit 2
fi
MEM_VAL="${QEMU_MEM:-3G}"
if ! [[ "$MEM_VAL" =~ ^[1-9][0-9]*[MG]?$ ]]; then
  echo "error: invalid QEMU_MEM: $MEM_VAL" >&2
  exit 2
fi
case "${QEMU_ACCEL:-}" in
  ""|kvm|tcg) ;;
  *) echo "error: QEMU_ACCEL must be kvm or tcg (got '${QEMU_ACCEL}')" >&2; exit 2 ;;
esac
skip() { echo "SKIP: $1"; exit 77; }
[ -e "$K" ] || { echo "no kernel at $K (make kernel)"; exit 1; }
command -v qemu-system-x86_64 >/dev/null 2>&1 || skip "missing host tool: qemu-system-x86_64"
if [ ! -f "$IMG" ]; then
  for tool in mmdebstrap sudo; do
    command -v "$tool" >/dev/null 2>&1 || skip "missing $IMG and host tool $tool (cannot build rootfs non-root)"
  done
  sudo -n true 2>/dev/null || skip "missing $IMG and passwordless sudo unavailable (supply prebuilt rootfs-wine.ext4)"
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
echo "booting $K + $IMG (accel=$ACCEL)"
start=$(date +%s)
rc=0
timeout "${QEMU_TIMEOUT:-3000}" qemu-system-x86_64 -machine q35,accel="$ACCEL" -cpu "${QEMU_CPU:-max}" \
  -smp "${QEMU_SMP:-4}" -m "${QEMU_MEM:-3G}" -nographic -no-reboot -snapshot \
  -kernel "$K" \
  -drive file="$IMG",format=raw,if=virtio \
  -drive file="$WORK/results.tar",format=raw,if=virtio,snapshot=off \
  -append "console=ttyS0 root=/dev/vda rw rootfstype=ext4 init=/sbin/wcos-guest-init panic=-1 loglevel=4 ${WCOS_APPEND:-}" \
  > "$LOG" 2>&1 < /dev/null || rc=$?
secs=$(( $(date +%s) - start ))
tar -xf "$WORK/results.tar" -C "$OUT" 2>/dev/null || true
echo "qemu exit=$rc after ${secs}s; log: $LOG; results: $OUT"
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
