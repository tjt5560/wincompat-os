#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Diagnostics for Wine bring-up (selected with kernel parameter wcos.diag=1).
set -eu
IFS='
	'
umask 077

_reject_unsafe_path() {
  _rp_label="$1"; _rp_p="$2"
  if [ -z "$(printf '%s' "$_rp_p" | tr -d '[:space:]')" ]; then
    echo "error: ${_rp_label} path must not be empty" >&2
    exit 2
  fi
  case "$_rp_p" in
    *[[:cntrl:]]*)
      echo "error: refusing control character in ${_rp_label}: $_rp_p" >&2
      exit 2
      ;;
  esac
  case "$_rp_p" in
    *".."*)
      _rp_old_ifs="$IFS"
      IFS='/'
      for _rp_comp in $_rp_p; do
        if [ "$_rp_comp" = ".." ]; then
          IFS="$_rp_old_ifs"
          echo "error: refusing '..' traversal in ${_rp_label}: $_rp_p" >&2
          exit 2
        fi
      done
      IFS="$_rp_old_ifs"
      ;;
  esac
  case "$_rp_p" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "error: refusing virtual system path in ${_rp_label}: $_rp_p" >&2
      exit 2
      ;;
  esac
  if [ -L "$_rp_p" ]; then
    echo "error: refusing symlink in ${_rp_label}: $_rp_p" >&2
    exit 2
  fi
  if [ -e "$_rp_p" ] && [ ! -f "$_rp_p" ] && [ ! -d "$_rp_p" ]; then
    echo "error: refusing special file in ${_rp_label}: $_rp_p" >&2
    exit 2
  fi
  _rp_cur="$_rp_p"
  while :; do
    _rp_parent="$(dirname -- "$_rp_cur")"
    if [ "$_rp_parent" = "$_rp_cur" ] || [ "$_rp_parent" = "." ] || [ "$_rp_parent" = "/" ]; then
      break
    fi
    if [ -L "$_rp_parent" ]; then
      echo "error: refusing symlinked ancestor in ${_rp_label}: $_rp_parent" >&2
      exit 2
    fi
    _rp_cur="$_rp_parent"
  done
  _rp_check_dir="$(dirname -- "$_rp_p")"
  if [ -d "$_rp_check_dir" ] && command -v realpath >/dev/null 2>&1; then
    _rp_res="$(realpath -m -- "$_rp_p" 2>/dev/null || true)"
    case "$_rp_res" in
      /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
        echo "error: refusing resolved virtual system path in ${_rp_label}: $_rp_res" >&2
        exit 2
        ;;
    esac
  fi
}

if [ "$#" -gt 0 ]; then
  echo "usage: wcos-diag.sh" >&2
  exit 2
fi
DIAG_TMP=""
trap '[ -z "$DIAG_TMP" ] || rm -rf "$DIAG_TMP"' EXIT INT TERM
export HOME=/root WINEPREFIX=/root/.wine
_reject_unsafe_path "HOME" "$HOME"
_reject_unsafe_path "WINEPREFIX" "$WINEPREFIX"
echo "WCOS-DIAG: start"
echo "cpu flags: $(head -c 65536 /proc/cpuinfo | grep -o -w -E 'la57|lm|pku|umip' | sort | uniq -c | tr '\n' ' ')"
echo "mmap_min_addr=$(head -c 256 /proc/sys/vm/mmap_min_addr) vsyscall32=$(head -c 256 /proc/sys/abi/vsyscall32 2>&1)"
echo "--- wine64 --version"; /usr/lib/wine/wine64 --version 2>&1 || true
echo "--- wine (32-bit loader) --version"; /usr/lib/wine/wine --version 2>&1 || true
echo "--- 32-bit loader debug"; WINEDEBUG=+loaddll,+module,+virtual /usr/lib/wine/wine --version 2>&1 | head -40 || true
echo "--- 32-bit maps of a sleeping process"; /usr/lib/wine/wine /nonexistent >/dev/null 2>&1 &
echo "WCOS-DIAG: end"
