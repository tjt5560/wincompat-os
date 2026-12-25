#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# parse-result.sh <qemu log>: exit 0 iff FWCHECK-DONE was printed and the summary is "N passed, 0 failed".
# Exit 1 if FWCHECK-DONE or the summary is missing, unsafe input, or the summary reports failures. Prints the verdict.
set -euo pipefail
IFS=$'\n\t'
umask 077
if [ "$#" -ne 1 ]; then
  echo "usage: parse-result.sh <log>" >&2
  exit 1
fi
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
log=$1
MAX_LOG_BYTES=8388608

_reject_unsafe_path() {
  local p="$1" cur="" part="" realp=""
  if [ -z "$p" ] || [ -z "${p//[[:space:]]/}" ]; then
    echo "parse-result: empty log path" >&2
    return 1
  fi
  case "$p" in
    *[[:cntrl:]]*) echo "parse-result: control character in log path" >&2; return 1 ;;
  esac
  case "/$p/" in
    */../*) echo "parse-result: refusing '..' traversal: $p" >&2; return 1 ;;
  esac
  case "$p" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "parse-result: refusing system path: $p" >&2; return 1 ;;
  esac
  if [ -L "$p" ]; then
    echo "parse-result: refusing symlink log: $p" >&2; return 1
  fi
  if [ -p "$p" ] || [ -S "$p" ] || [ -b "$p" ] || [ -c "$p" ]; then
    echo "parse-result: refusing special file log: $p" >&2; return 1
  fi
  if [[ "$p" == /* ]]; then
    cur=""
    local IFS='/'
    for part in $p; do
      [ -z "$part" ] && continue
      cur="$cur/$part"
      if [ -L "$cur" ]; then
        echo "parse-result: refusing symlink component: $cur" >&2
        return 1
      fi
    done
  fi
  realp=$(readlink -m -- "$p" 2>/dev/null || true)
  case "$realp" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "parse-result: refusing resolved system path: $realp" >&2; return 1 ;;
  esac
  return 0
}

_reject_unsafe_path "$log" || exit 1
[ -f "$log" ] || { echo "parse-result: no log $log" >&2; exit 1; }
sz=$(wc -c < "$log" 2>/dev/null || echo 0)
if ! [[ "$sz" =~ ^[0-9]+$ ]] || [ "$sz" -gt "$MAX_LOG_BYTES" ]; then
  echo "parse-result: log exceeds ${MAX_LOG_BYTES}-byte cap: $log" >&2
  exit 1
fi
txt=$(tr -d '\r' < "$log")
if ! printf '%s\n' "$txt" | grep -aqx 'FWCHECK-DONE'; then echo "FWCHECK-DONE missing: the guest did not finish (kernel panic, timeout or crash)"; exit 1; fi
sum=$(printf '%s\n' "$txt" | { grep -a '^FWCHECK summary: ' || true; } | tail -n 1)
[ -n "$sum" ] || { echo "FWCHECK summary line missing"; exit 1; }
if [[ "$sum" =~ ^FWCHECK\ summary:\ ([0-9]+)\ passed,\ ([0-9]+)\ failed ]]; then
  p=${BASH_REMATCH[1]}; f=${BASH_REMATCH[2]}
else echo "unparsable summary: $sum"; exit 1; fi
echo "$sum"
if [ "$f" -ne 0 ]; then echo "RESULT: FAIL ($f failed)"; exit 1; fi
[ "$p" -eq "$EXPECTED_PASSED" ] || echo "WARNING: expected $EXPECTED_PASSED passed, got $p (checks added or dropped; update EXPECTED_PASSED in common.sh and README.md)"
echo "RESULT: PASS"
exit 0
