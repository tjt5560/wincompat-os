#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Diagnostics for Wine bring-up (selected with kernel parameter wcos.diag=1).
set -eu
IFS='
	'
umask 077

_scrub_path() {
  _sp_s="${1:-}"
  _sp_sed="$(command -v sed 2>/dev/null || true)"
  if [ -z "$_sp_sed" ] && [ -x /usr/bin/sed ]; then _sp_sed=/usr/bin/sed; fi
  if [ -z "$_sp_sed" ] && [ -x /bin/sed ]; then _sp_sed=/bin/sed; fi
  _sp_tr="$(command -v tr 2>/dev/null || true)"
  if [ -z "$_sp_tr" ] && [ -x /usr/bin/tr ]; then _sp_tr=/usr/bin/tr; fi
  if [ -z "$_sp_tr" ] && [ -x /bin/tr ]; then _sp_tr=/bin/tr; fi
  if [ -n "$_sp_sed" ]; then
    _sp_matched=0
    case "$_sp_s" in
      *%*|*\&*)
        _sp_dec="$(printf '%s' "$_sp_s" | "$_sp_sed" -E \
          -e 's#%25#%#gI' -e 's#%25#%#gI' -e 's#%25#%#gI' \
          -e 's#%u002[fF]#/#gI' -e 's#%u005[cC]#\\#gI' \
          -e 's@&#92;|&#x0*5[cC];|&bsol;@\\@gI' -e 's@&#47;|&#x0*2[fF];|&sol;@/@gI' \
          -e 's#%2[fF]#/#g' -e 's#%5[cC]#\\#g' -e 's#%72#r#g' -e 's#%52#R#g' -e 's#%3[aA]#:#g')"
        if [ "$_sp_dec" != "$_sp_s" ]; then
          _sp_dec_out="$(printf '%s' "$_sp_dec" | "$_sp_sed" -E \
      -e 's#[A-Za-z]:[/\\]+Users[/\\]+[^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#([/\\](home|Users|run[/\\]media|media|mnt)[/\\])[^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#(^|file://localhost|[^A-Za-z0-9_])[/\\]root([/\\][^/\\[:space:]:",;'\'')]*)?([^A-Za-z0-9_-]|$)#\1/<user-dir>\3#gI')"
          if [ "$_sp_dec_out" != "$_sp_dec" ]; then
            _sp_s="$_sp_dec_out"
            _sp_matched=1
          fi
        fi
        ;;
    esac
    if [ "$_sp_matched" -eq 0 ]; then
      _sp_s="$(printf '%s' "$_sp_s" | "$_sp_sed" -E \
      -e 's#[A-Za-z]:[/\\]+Users[/\\]+[^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#([/\\](home|Users|run[/\\]media|media|mnt)[/\\])[^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#(^|file://localhost|[^A-Za-z0-9_])[/\\]root([/\\][^/\\[:space:]:",;'\'')]*)?([^A-Za-z0-9_-]|$)#\1/<user-dir>\3#gI')"
    fi
  fi
  if [ -n "$_sp_tr" ]; then
    _sp_s="$(printf '%s' "$_sp_s" | "$_sp_tr" '\000-\037\177' ' ')"
  fi
  printf '%s' "$_sp_s"
}

_reject_readonly_dir() {
  _ro_label="$1"; _ro_dir="$2"
  _ro_cur="$_ro_dir"
  while [ ! -e "$_ro_cur" ] && [ ! -L "$_ro_cur" ]; do
    _ro_parent="$(dirname -- "$_ro_cur")"
    if [ "$_ro_parent" = "$_ro_cur" ] || [ "$_ro_parent" = "/" ] || [ "$_ro_parent" = "." ]; then
      break
    fi
    _ro_cur="$_ro_parent"
  done
  if [ ! -L "$_ro_cur" ] && [ -d "$_ro_cur" ]; then
    _ro_mode="$(stat -c '%a' -- "$_ro_cur" 2>/dev/null || true)"
    case "$_ro_mode" in
      [0-7][0-7][0-7]|[0-7][0-7][0-7][0-7])
        if [ $(( (0${_ro_mode} & 0222) )) -eq 0 ]; then
          echo "error: refusing read-only ${_ro_label} directory: $(_scrub_path "$_ro_cur")" >&2
          exit 2
        fi
        ;;
    esac
    if command -v python3 >/dev/null 2>&1; then
      if ! python3 -c 'import os, sys; st = os.statvfs(sys.argv[1]); fl = getattr(st, "f_flag", None); sys.exit(1 if (isinstance(fl, int) and (fl & getattr(os, "ST_RDONLY", 1))) else 0)' "$_ro_cur" 2>/dev/null; then
        echo "error: refusing read-only filesystem for ${_ro_label}: $(_scrub_path "$_ro_cur")" >&2
        exit 2
      fi
    elif [ ! -w "$_ro_cur" ]; then
      echo "error: refusing read-only ${_ro_label} directory: $(_scrub_path "$_ro_cur")" >&2
      exit 2
    fi
  fi
}

_reject_unreadable_file() {
  _ur_label="$1"; _ur_p="$2"
  if [ -e "$_ur_p" ]; then
    _ur_mode="$(stat -c '%a' -- "$_ur_p" 2>/dev/null || true)"
    case "$_ur_mode" in
      [0-7][0-7][0-7]|[0-7][0-7][0-7][0-7])
        if [ $(( (0${_ur_mode} & 0444) )) -eq 0 ]; then
          echo "error: refusing unreadable ${_ur_label}: $(_scrub_path "$_ur_p")" >&2
          exit 2
        fi
        ;;
    esac
    if [ ! -r "$_ur_p" ]; then
      echo "error: refusing unreadable ${_ur_label}: $(_scrub_path "$_ur_p")" >&2
      exit 2
    fi
  fi
}

_reject_unsafe_path() {
  _rp_label="$1"; _rp_p="$2"
  if [ -z "$(printf '%s' "$_rp_p" | tr -d '[:space:]')" ]; then
    echo "error: ${_rp_label} path must not be empty" >&2
    exit 2
  fi
  case "$_rp_p" in
    *[[:cntrl:]]*)
      echo "error: refusing control character in ${_rp_label}: $(_scrub_path "$_rp_p")" >&2
      exit 2
      ;;
  esac
  _rp_norm="$(printf '%s' "$_rp_p" | tr '\\' '/')"
  case "$_rp_norm" in
    *".."*)
      _rp_old_ifs="$IFS"
      IFS='/'
      for _rp_comp in $_rp_norm; do
        if [ "$_rp_comp" = ".." ]; then
          IFS="$_rp_old_ifs"
          echo "error: refusing '..' traversal in ${_rp_label}: $(_scrub_path "$_rp_p")" >&2
          exit 2
        fi
      done
      IFS="$_rp_old_ifs"
      ;;
  esac
  _rp_slash="$_rp_norm"
  while :; do
    case "$_rp_slash" in
      //*) _rp_slash="${_rp_slash#/}" ;;
      *) break ;;
    esac
  done
  case "$_rp_slash" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "error: refusing virtual system path in ${_rp_label}: $(_scrub_path "$_rp_p")" >&2
      exit 2
      ;;
  esac
  if [ -L "$_rp_p" ]; then
    echo "error: refusing symlink in ${_rp_label}: $(_scrub_path "$_rp_p")" >&2
    exit 2
  fi
  if [ -p "$_rp_p" ] || [ -S "$_rp_p" ] || [ -b "$_rp_p" ] || [ -c "$_rp_p" ] || { [ -e "$_rp_p" ] && [ ! -f "$_rp_p" ] && [ ! -d "$_rp_p" ]; }; then
    echo "error: refusing special file in ${_rp_label}: $(_scrub_path "$_rp_p")" >&2
    exit 2
  fi
  _rp_cur="$_rp_p"
  while :; do
    _rp_parent="$(dirname -- "$_rp_cur")"
    if [ "$_rp_parent" = "$_rp_cur" ] || [ "$_rp_parent" = "." ] || [ "$_rp_parent" = "/" ]; then
      break
    fi
    if [ -L "$_rp_parent" ]; then
      echo "error: refusing symlinked ancestor in ${_rp_label}: $(_scrub_path "$_rp_parent")" >&2
      exit 2
    fi
    if [ -e "$_rp_parent" ] && [ ! -d "$_rp_parent" ]; then
      echo "error: refusing non-directory ancestor in ${_rp_label}: $(_scrub_path "$_rp_parent")" >&2
      exit 2
    fi
    _rp_cur="$_rp_parent"
  done
  _rp_check_dir="$(dirname -- "$_rp_p")"
  if [ -d "$_rp_check_dir" ] && command -v realpath >/dev/null 2>&1; then
    _rp_res="$(realpath -m -- "$_rp_p" 2>/dev/null || true)"
    case "$_rp_res" in
      /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
        echo "error: refusing resolved virtual system path in ${_rp_label}: $(_scrub_path "$_rp_res")" >&2
        exit 2
        ;;
    esac
  fi
}

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  echo "usage: wcos-diag.sh"
  exit 0
fi
if [ "$#" -gt 0 ]; then
  echo "usage: wcos-diag.sh" >&2
  exit 2
fi
DIAG_TMP=""
trap '[ -z "$DIAG_TMP" ] || rm -rf "$DIAG_TMP"' EXIT INT TERM
if [ "${HOME+set}" != "set" ]; then HOME=/root; fi
if [ "${WINEPREFIX+set}" != "set" ]; then WINEPREFIX="$HOME/.wine"; fi
export HOME WINEPREFIX
_reject_unsafe_path "HOME" "$HOME"
if [ -e "$HOME" ] && [ ! -d "$HOME" ]; then echo "error: HOME must be a directory: $(_scrub_path "$HOME")" >&2; exit 2; fi
_reject_unsafe_path "WINEPREFIX" "$WINEPREFIX"
if [ -e "$WINEPREFIX" ] && [ ! -d "$WINEPREFIX" ]; then echo "error: WINEPREFIX must be a directory: $(_scrub_path "$WINEPREFIX")" >&2; exit 2; fi
echo "WCOS-DIAG: start"
echo "cpu flags: $(head -c 65536 /proc/cpuinfo | grep -o -w -E 'la57|lm|pku|umip' | sort | uniq -c | tr '\n' ' ')"
echo "mmap_min_addr=$(head -c 256 /proc/sys/vm/mmap_min_addr) vsyscall32=$(head -c 256 /proc/sys/abi/vsyscall32 2>&1)"
echo "--- wine64 --version"; /usr/lib/wine/wine64 --version 2>&1 || true
echo "--- wine (32-bit loader) --version"; /usr/lib/wine/wine --version 2>&1 || true
echo "--- 32-bit loader debug"; WINEDEBUG=+loaddll,+module,+virtual /usr/lib/wine/wine --version 2>&1 | head -40 || true
echo "--- 32-bit maps of a sleeping process"; /usr/lib/wine/wine /nonexistent >/dev/null 2>&1 &
echo "WCOS-DIAG: end"
