#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Boot smoke test: build initramfs, boot in QEMU, assert markers. Log in work/boot-<kernel>.log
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
  echo "usage: boot-test.sh [KERNEL]" >&2
  exit 2
fi
SMP_VAL="${QEMU_SMP:-4}"
if ! [[ "$SMP_VAL" =~ ^[1-9][0-9]*$ ]] || [ "$SMP_VAL" -gt 128 ]; then
  echo "error: QEMU_SMP must be an integer 1..128 (got '$SMP_VAL')" >&2
  exit 2
fi
HERE="$(cd "$(dirname "$0")" && pwd)"; WORK="$HERE/work"
K=""
if [ "$#" -eq 1 ]; then
  K="$1"
  _reject_unsafe_path "kernel" "$K"
  if [ -L "$K" ] || [ -p "$K" ] || [ -d "$K" ] || [ ! -f "$K" ]; then
    echo "error: kernel must be an existing regular file: $K" >&2
    exit 2
  fi
fi
"$HERE/build-initramfs.sh" || exit 1
if [ -z "$K" ]; then
  if [ -e "$WORK/bzImage-wcos" ]; then K="$WORK/bzImage-wcos"; else
    [ -e "$WORK/vmlinuz-distro" ] || "$HERE/fetch-distro-kernel.sh" || exit 1
    K="$WORK/vmlinuz-distro"; fi
fi
mkdir -p "$WORK"
LOG="$WORK/boot-$(basename "$K").log"
_reject_unsafe_path "LOG" "$LOG"
CLEAN="$(mktemp "$WORK/boot-test.clean.XXXXXX")"
chmod 600 "$CLEAN"
trap 'rm -f "$CLEAN"' EXIT INT TERM
start=$(date +%s)
"$HERE/run-qemu.sh" "$K" > "$LOG" 2>&1 < /dev/null || true
echo "boot finished in $(( $(date +%s) - start ))s, log: $LOG"
head -c 16777216 "$LOG" | tr -d '\r' > "$CLEAN"
grep -a "^initrd .* sha256 " "$CLEAN" || echo "initrd: (no initrd line in log)"   # from run-qemu.sh stderr; smoke.py records it
pass=0; fail=0
expect() { if grep -q "$1" "$CLEAN"; then pass=$((pass+1)); echo "  ok   $1"; else fail=$((fail+1)); echo "  FAIL $1"; fi; }
expect "WCOS-INIT: started on kernel"
expect "cpus ${QEMU_SMP:-4}[[:space:]]*\$"   # SMP: every vCPU came online
expect "Hello from a Windows PE executable"
expect "hello_min.exe exit=42"
expect "WCOS-BOOT-OK"
# Console regression: a kernel module message (e.g. the old stale binfmt_misc.ko) must never appear;
# it interleaves with guest lines under KVM. Counts only as a failure so the "5 passed" total is unchanged.
if grep -aqE 'module binfmt_misc:|section size must match' "$CLEAN"; then
  fail=$((fail+1)); echo "  FAIL console has stale-module kernel messages:"; grep -aE 'module binfmt_misc:|section size must match' "$CLEAN" | head -3 | sed 's/^/  | /'
else echo "  ok   console free of stale-module messages"; fi
(grep "WCOS-INIT" "$CLEAN" || true) | sed 's/^/  | /'
echo "boot-test: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
