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
  local p="$1" cur="" part="" realp="" sp=""
  if [ -z "$p" ] || [ -z "${p//[[:space:]]/}" ]; then
    echo "parse-result: empty log path" >&2
    return 1
  fi
  sp=$(_fw_scrub_path "$p")
  case "$p" in
    *[[:cntrl:]]*) echo "parse-result: control character in log path" >&2; return 1 ;;
  esac
  local norm="${p//\\//}"
  case "/$norm/" in
    */../*) echo "parse-result: refusing '..' traversal: $sp" >&2; return 1 ;;
  esac
  local norm_lead="$norm"
  while [[ "$norm_lead" == //* ]]; do
    norm_lead="${norm_lead#/}"
  done
  case "$norm_lead" in
    /|/dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "parse-result: refusing system path: $sp" >&2; return 1 ;;
  esac
  if [ -L "$p" ]; then
    echo "parse-result: refusing symlink log: $sp" >&2; return 1
  fi
  if [ -p "$p" ] || [ -S "$p" ] || [ -b "$p" ] || [ -c "$p" ]; then
    echo "parse-result: refusing special file log: $sp" >&2; return 1
  fi
  cur="$p"
  while :; do
    local parent
    parent=$(dirname -- "$cur")
    if [ "$parent" = "$cur" ]; then
      break
    fi
    if [ -L "$parent" ]; then
      echo "parse-result: refusing symlink component: $(_fw_scrub_path "$parent")" >&2
      return 1
    fi
    if [ -e "$parent" ] && [ ! -d "$parent" ]; then
      echo "parse-result: refusing non-directory ancestor: $(_fw_scrub_path "$parent")" >&2
      return 1
    fi
    cur="$parent"
  done
  realp=$(readlink -m -- "$p" 2>/dev/null || true)
  case "$realp" in
    /|/dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "parse-result: refusing resolved system path: $(_fw_scrub_path "$realp")" >&2; return 1 ;;
  esac
  return 0
}

_reject_unsafe_path "$log" || exit 1
[ -f "$log" ] || { echo "parse-result: no log $(_fw_scrub_path "$log")" >&2; exit 1; }
if command -v python3 >/dev/null 2>&1; then
  if ! python3 - "$log" <<'PY'
import os, stat, sys
try:
    st = os.stat(sys.argv[1])
except OSError:
    sys.exit(1)
if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o444) == 0 or not os.access(sys.argv[1], os.R_OK):
    sys.exit(1)
sys.exit(0)
PY
  then
    echo "parse-result: log is unreadable: $(_fw_scrub_path "$log")" >&2
    exit 1
  fi
else
  mode=""
  if command -v stat >/dev/null 2>&1; then
    mode=$(stat -c '%a' -- "$log" 2>/dev/null || true)
  fi
  if [ ! -r "$log" ] || { [ -n "$mode" ] && [ "$((8#$mode & 8#444))" -eq 0 ]; }; then
    echo "parse-result: log is unreadable: $(_fw_scrub_path "$log")" >&2
    exit 1
  fi
fi
sz=$(wc -c < "$log" 2>/dev/null || echo 0)
if ! [[ "$sz" =~ ^[0-9]+$ ]] || [ "$sz" -gt "$MAX_LOG_BYTES" ]; then
  echo "parse-result: log exceeds ${MAX_LOG_BYTES}-byte cap: $(_fw_scrub_path "$log")" >&2
  exit 1
fi
txt=$(head -c "$((MAX_LOG_BYTES + 1))" -- "$log" | tr -d '\r\0')
if [ "${#txt}" -gt "$MAX_LOG_BYTES" ]; then
  echo "parse-result: log exceeds ${MAX_LOG_BYTES}-byte cap: $(_fw_scrub_path "$log")" >&2
  exit 1
fi
if ! printf '%s\n' "$txt" | grep -aqx 'FWCHECK-DONE'; then echo "FWCHECK-DONE missing: the guest did not finish (kernel panic, timeout or crash)"; exit 1; fi
sum=$(printf '%s\n' "$txt" | { grep -a '^FWCHECK summary: ' || true; } | tail -n 1)
[ -n "$sum" ] || { echo "FWCHECK summary line missing"; exit 1; }
if [[ "$sum" =~ ^FWCHECK\ summary:\ ([0-9]+)\ passed,\ ([0-9]+)\ failed(,\ [0-9]+\ skipped)?$ ]]; then
  p=${BASH_REMATCH[1]}; f=${BASH_REMATCH[2]}
else echo "unparsable summary: $(_fw_scrub_path "$sum")"; exit 1; fi
echo "$sum"
if [ "$f" -ne 0 ]; then echo "RESULT: FAIL ($f failed)"; exit 1; fi
[ "$p" -eq "$EXPECTED_PASSED" ] || echo "WARNING: expected $EXPECTED_PASSED passed, got $p (checks added or dropped; update EXPECTED_PASSED in common.sh and README.md)"
echo "RESULT: PASS"
exit 0
