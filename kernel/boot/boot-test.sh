#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Boot smoke test: build initramfs, boot in QEMU, assert markers. Log in work/boot-<kernel>.log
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

if [ "$#" -gt 1 ]; then
  echo "usage: boot-test.sh [KERNEL]" >&2
  exit 2
fi
SMP_VAL="${QEMU_SMP:-4}"
if ! [[ "$SMP_VAL" =~ ^[1-9][0-9]*$ ]] || [ "$SMP_VAL" -gt 128 ]; then
  echo "error: QEMU_SMP must be an integer 1..128 (got '$(_scrub_path "$SMP_VAL")')" >&2
  exit 2
fi
HERE="$(cd "$(dirname "$0")" && pwd)"; WORK="$HERE/work"
_reject_unsafe_path "WORK" "$WORK"
if [ -e "$WORK" ] && [ ! -d "$WORK" ]; then
  echo "error: refusing non-directory WORK: $(_scrub_path "$WORK")" >&2
  exit 2
fi
_reject_readonly_dir "WORK" "$WORK"

K=""
if [ "$#" -eq 1 ]; then
  K="$1"
  _reject_unsafe_path "kernel" "$K"
  if [ -L "$K" ] || [ -p "$K" ] || [ -d "$K" ] || [ ! -f "$K" ]; then
    echo "error: kernel must be an existing regular file: $(_scrub_path "$K")" >&2
    exit 2
  fi
  _reject_unreadable_file "kernel" "$K"
fi
"$HERE/build-initramfs.sh" || exit 1
if [ -z "$K" ]; then
  if [ -e "$WORK/bzImage-wcos" ]; then K="$WORK/bzImage-wcos"; else
    [ -e "$WORK/vmlinuz-distro" ] || "$HERE/fetch-distro-kernel.sh" || exit 1
    K="$WORK/vmlinuz-distro"; fi
fi
_reject_unsafe_path "kernel" "$K"
_reject_unreadable_file "kernel" "$K"
mkdir -p "$WORK"
LOG="$WORK/boot-$(basename "$K").log"
_reject_unsafe_path "LOG" "$LOG"
if [ -d "$LOG" ]; then
  echo "error: refusing directory as LOG: $(_scrub_path "$LOG")" >&2
  exit 2
fi
CLEAN="$(mktemp "$WORK/boot-test.clean.XXXXXX")"
chmod 600 "$CLEAN" 2>/dev/null || true
trap 'rm -f "$CLEAN"' EXIT INT TERM
start=$(date +%s)
"$HERE/run-qemu.sh" "$K" > "$LOG" 2>&1 < /dev/null || true
echo "boot finished in $(( $(date +%s) - start ))s, log: $(_scrub_path "$LOG")"
head -c 16777216 "$LOG" | tr -d '\r' > "$CLEAN"
grep -a "^initrd .* sha256 " "$CLEAN" || echo "initrd: (no initrd line in log)"   # from run-qemu.sh stderr; smoke.py records it
pass=0; fail=0
expect() { if grep -q -- "$1" "$CLEAN"; then pass=$((pass+1)); echo "  ok   $1"; else fail=$((fail+1)); echo "  FAIL $1"; fi; }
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
