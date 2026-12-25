#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Run the standalone PE fuzz driver; hide the loader's expected "unresolved import" chatter and
# show it (plus the sanitizer report) only on failure.
# usage: fuzz_run.sh <fuzz binary> <seed dir> [iterations] [seed]
set -euo pipefail
IFS=$'\n\t'
umask 077

_reject_unsafe_path() {
  local label="$1" p="$2" cur=""
  if [ -z "$p" ] || [[ "$p" =~ ^[[:space:]]+$ ]] || [[ "$p" =~ [[:cntrl:]] ]]; then
    echo "error: unsafe $label path" >&2; exit 2
  fi
  case "$p" in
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
    [ "$cur" = "/" ] && break
  done
}

[ $# -ge 2 ] && [ $# -le 4 ] || { echo "usage: $0 <fuzz binary> <seed dir> [iterations] [seed]" >&2; exit 2; }
_reject_unsafe_path "fuzz binary" "$1"
_reject_unsafe_path "seed dir" "$2"
if [ -n "${TMPDIR+x}" ]; then _reject_unsafe_path "TMPDIR" "$TMPDIR"; fi
if [ $# -ge 3 ] && [ -z "$3" ]; then echo "error: invalid iterations" >&2; exit 2; fi
if [ $# -ge 4 ] && [ -z "$4" ]; then echo "error: invalid seed" >&2; exit 2; fi
bin="$1"; dir="$2"; iters=${3:-30000}; seed=${4:-1214}
if ! [[ "$iters" =~ ^[0-9]+$ ]] || [ "$iters" -eq 0 ]; then
  echo "error: invalid iterations" >&2; exit 2
fi
if ! [[ "$seed" =~ ^[0-9]+$ ]]; then
  echo "error: invalid seed" >&2; exit 2
fi
log="$(mktemp "${TMPDIR:-/tmp}/wcos-fuzz.XXXXXX")"
trap 'rm -f "$log"' EXIT
rc=0
ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=print_stacktrace=1 "$bin" "$dir" "$iters" "$seed" >"$log" 2>&1 || rc=$?
if [ "$rc" -eq 0 ]; then
    grep '^fuzz_pe:' "$log" || true
else
    echo "fuzz_pe FAILED (exit $rc, reproduce: $bin $dir $iters $seed)"
    grep -v 'unresolved import' "$log" | tail -40 || true
    exit 1
fi
