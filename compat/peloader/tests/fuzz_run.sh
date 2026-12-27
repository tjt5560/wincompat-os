#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Run the standalone PE fuzz driver; hide the loader's expected "unresolved import" chatter and
# show it (plus the sanitizer report) only on failure.
# usage: fuzz_run.sh <fuzz binary> <seed dir> [iterations] [seed]
set -euo pipefail
IFS=$'\n\t'
umask 077

_reject_unsafe_path() {
  local label="$1" p="$2" cur="" norm=""
  if [ -z "$p" ] || [[ "$p" =~ ^[[:space:]]+$ ]] || [[ "$p" =~ [[:cntrl:]] ]]; then
    echo "error: unsafe $label path" >&2; exit 2
  fi
  norm="${p//\\//}"
  while [[ "$norm" == *//* ]]; do norm="${norm//\/\///}"; done
  case "$norm" in
    ..|../*|*/..|*/../*|/dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "error: unsafe $label path" >&2; exit 2 ;;
  esac
  if [ -L "$p" ] || [ -p "$p" ] || [ -S "$p" ] || [ -b "$p" ] || [ -c "$p" ]; then
    echo "error: unsafe $label path" >&2; exit 2
  fi
  cur="${p%/}"
  while [[ "$cur" == */* ]]; do
    cur="${cur%/*}"
    [ -z "$cur" ] && cur="/"
    if [ -L "$cur" ] || [ -p "$cur" ] || [ -S "$cur" ] || [ -b "$cur" ] || [ -c "$cur" ]; then
      echo "error: unsafe $label path" >&2; exit 2
    fi
    if [ "$cur" = "/" ]; then break; fi
  done
  return 0
}

_scrub_path() {
  local s="${1:-}" _sed _expr
  _sed="$(command -v sed 2>/dev/null || { [ -x /usr/bin/sed ] && echo /usr/bin/sed || echo /bin/sed; })"
  _expr='s#[A-Za-z]:[/\\]+Users[/\\]+[^]/\\[:space:]"'\''):]+#/<user-dir>#gI; s#[/\\](home|Users|run[/\\]media|media|mnt)[/\\][^]/\\[:space:]"'\''):]+#/<user-dir>#gI; s#[/\\]root[/\\][^]/\\[:space:]"'\''):]+#/<user-dir>#gI; s#[/\\]root($|[^A-Za-z0-9_-])#/<user-dir>\1#gI'
  if [[ "$s" == *%* || "$s" == *"&"* ]]; then
    local out="" rest="$s" tok dec prev pass hex val ch scrubbed tmp i len tail
    local _re_u='^[uU]00([0-9A-Fa-f]{2})$'
    local _re_named='^&([Bb][Ss][Oo][Ll]|[Ss][Oo][Ll]);'
    local _re_dec='^&#([0-9]{1,7});'
    local _re_hex='^&#[xX]([0-9A-Fa-f]{1,6});'
    while [ -n "$rest" ]; do
      if [[ "$rest" =~ ^([[:space:]]+) ]]; then
        out+="${BASH_REMATCH[1]}"
        rest="${rest#"${BASH_REMATCH[1]}"}"
        continue
      fi
      if [[ "$rest" =~ ^([^[:space:]]+) ]]; then
        tok="${BASH_REMATCH[1]}"
        rest="${rest#"$tok"}"
      else
        break
      fi
      if [[ "$tok" == *%* || "$tok" == *"&"* ]]; then
        dec="$tok"
        for pass in 1 2 3; do
          prev="$dec"
          tmp=""
          i=0
          len=${#dec}
          while [ "$i" -lt "$len" ]; do
            if [ "${dec:i:1}" = "%" ]; then
              if [ $((i + 5)) -lt "$len" ] && [[ "${dec:i+1:5}" =~ $_re_u ]]; then
                hex="${BASH_REMATCH[1]}"
                val=$((16#$hex))
                if [ "$val" -ge 32 ] && [ "$val" -le 126 ]; then
                  printf -v ch "\x$hex"
                  tmp+="$ch"
                  i=$((i + 6))
                  continue
                fi
              elif [ $((i + 2)) -lt "$len" ] && [[ "${dec:i+1:2}" =~ ^[0-9A-Fa-f]{2}$ ]]; then
                hex="${dec:i+1:2}"
                val=$((16#$hex))
                if [ "$val" -ge 32 ] && [ "$val" -le 126 ]; then
                  printf -v ch "\x$hex"
                  tmp+="$ch"
                  i=$((i + 3))
                  continue
                fi
              fi
            elif [ "${dec:i:1}" = "&" ]; then
              tail="${dec:i}"
              if [[ "$tail" =~ $_re_named ]]; then
                if [[ "${BASH_REMATCH[1]}" == [Bb]* ]]; then
                  tmp+='\'
                else
                  tmp+='/'
                fi
                i=$((i + ${#BASH_REMATCH[0]}))
                continue
              elif [[ "$tail" =~ $_re_dec ]]; then
                val=$((10#${BASH_REMATCH[1]}))
                if [ "$val" -ge 32 ] && [ "$val" -le 126 ]; then
                  printf -v hex '%02x' "$val"
                  printf -v ch "\x$hex"
                  tmp+="$ch"
                  i=$((i + ${#BASH_REMATCH[0]}))
                  continue
                fi
              elif [[ "$tail" =~ $_re_hex ]]; then
                val=$((16#${BASH_REMATCH[1]}))
                if [ "$val" -ge 32 ] && [ "$val" -le 126 ]; then
                  printf -v hex '%02x' "$val"
                  printf -v ch "\x$hex"
                  tmp+="$ch"
                  i=$((i + ${#BASH_REMATCH[0]}))
                  continue
                fi
              fi
            fi
            tmp+="${dec:i:1}"
            i=$((i + 1))
          done
          dec="$tmp"
          if [ "$dec" = "$prev" ]; then
            break
          fi
        done
        if [ "$dec" != "$tok" ]; then
          scrubbed="$(printf '%s' "$dec" | "$_sed" -E "$_expr")"
          if [ "$scrubbed" != "$dec" ]; then
            out+="$scrubbed"
            continue
          fi
        fi
      fi
      out+="$tok"
    done
    s="$out"
  fi
  printf '%s' "$s" | "$_sed" -E "$_expr"
}

_reject_readonly_dir() {
  local label="$1" p="$2" cur=""
  cur="${p%/}"
  [ -z "$cur" ] && cur="/"
  while [ ! -e "$cur" ] && [ "$cur" != "/" ]; do
    if [[ "$cur" == */* ]]; then
      cur="${cur%/*}"
      [ -z "$cur" ] && cur="/"
    else
      cur="."
      break
    fi
  done
  if [ -L "$cur" ] || [ ! -d "$cur" ]; then
    echo "error: unsafe $label directory: $(_scrub_path "$p")" >&2; exit 2
  fi
  if ! python3 - "$cur" <<'PYEOF'
import os, stat, sys
p = sys.argv[1]
try:
    st = os.lstat(p)
except OSError:
    sys.exit(1)
if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
    sys.exit(1)
fl = None
try:
    fl = getattr(os.statvfs(p), "f_flag", None)
except OSError:
    fl = None
if isinstance(fl, int) and (fl & getattr(os, "ST_RDONLY", 1)):
    sys.exit(1)
if (st.st_mode & 0o222) == 0 or not os.access(p, os.W_OK | os.X_OK):
    sys.exit(1)
sys.exit(0)
PYEOF
  then
    echo "error: read-only $label directory: $(_scrub_path "$p")" >&2; exit 2
  fi
}

_reject_unreadable_file() {
  local label="$1" p="$2"
  if [ -L "$p" ] || [ -d "$p" ] || [ ! -f "$p" ]; then
    echo "error: unreadable $label file: $(_scrub_path "$p")" >&2; exit 2
  fi
  if ! python3 - "$p" <<'PYEOF'
import os, stat, sys
p = sys.argv[1]
try:
    st = os.lstat(p)
except OSError:
    sys.exit(1)
if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o444) == 0:
    sys.exit(1)
sys.exit(0)
PYEOF
  then
    echo "error: unreadable $label file: $(_scrub_path "$p")" >&2; exit 2
  fi
}

[ $# -ge 2 ] && [ $# -le 4 ] || { echo "usage: $0 <fuzz binary> <seed dir> [iterations] [seed]" >&2; exit 2; }
_reject_unsafe_path "fuzz binary" "$1"
_reject_unsafe_path "seed dir" "$2"
if [ -n "${TMPDIR+x}" ]; then _reject_unsafe_path "TMPDIR" "$TMPDIR"; fi
if [ $# -ge 3 ] && [ -z "$3" ]; then echo "error: invalid iterations" >&2; exit 2; fi
if [ $# -ge 4 ] && [ -z "$4" ]; then echo "error: invalid seed" >&2; exit 2; fi
bin="$1"; dir="$2"; iters=${3:-30000}; seed=${4:-1214}
if ! [[ "$iters" =~ ^[0-9]+$ ]] || [ "$iters" -lt 1 ] || [ "$iters" -gt 100000000 ]; then
  echo "error: invalid iterations" >&2; exit 2
fi
if ! [[ "$seed" =~ ^[0-9]+$ ]] || [ "$seed" -gt 4294967295 ]; then
  echo "error: invalid seed" >&2; exit 2
fi
_reject_unreadable_file "fuzz binary" "$bin"
[ -x "$bin" ] || { echo "error: fuzz binary is not executable: $(_scrub_path "$bin")" >&2; exit 2; }
if [ -L "$dir" ] || [ ! -d "$dir" ] || ! python3 -c 'import os,stat,sys; st=os.lstat(sys.argv[1]); sys.exit(0 if (stat.S_ISDIR(st.st_mode) and (st.st_mode & 0o444)) else 1)' "$dir"; then
  echo "error: unreadable seed dir: $(_scrub_path "$dir")" >&2; exit 2
fi
_reject_readonly_dir "TMPDIR" "${TMPDIR:-/tmp}"
log="$(mktemp "${TMPDIR:-/tmp}/wcos-fuzz.XXXXXX")"
trap 'rm -f "$log"' EXIT
rc=0
ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=print_stacktrace=1 "$bin" "$dir" "$iters" "$seed" >"$log" 2>&1 || rc=$?
if [ "$rc" -eq 0 ]; then
    head -c 16777216 -- "$log" | grep -- '^fuzz_pe:' || true
else
    echo "fuzz_pe FAILED (exit $rc, reproduce: $(_scrub_path "$bin") $(_scrub_path "$dir") $iters $seed)"
    head -c 16777216 -- "$log" | grep -v -- 'unresolved import' | tail -n 40 || true
    exit 1
fi
