#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# parse-result.sh <qemu log>: exit 0 iff FWCHECK-DONE was printed and the summary is "N passed, 0 failed".
# Exit 1 if FWCHECK-DONE or the summary is missing, or the summary reports failures. Prints the verdict.
set -u
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
log=${1:?usage: parse-result.sh <log>}
[ -f "$log" ] || { echo "parse-result: no log $log" >&2; exit 1; }
txt=$(tr -d '\r' < "$log")
if ! printf '%s\n' "$txt" | grep -aqx 'FWCHECK-DONE'; then echo "FWCHECK-DONE missing: the guest did not finish (kernel panic, timeout or crash)"; exit 1; fi
sum=$(printf '%s\n' "$txt" | grep -a '^FWCHECK summary: ' | tail -n 1)
[ -n "$sum" ] || { echo "FWCHECK summary line missing"; exit 1; }
if [[ "$sum" =~ ^FWCHECK\ summary:\ ([0-9]+)\ passed,\ ([0-9]+)\ failed ]]; then
  p=${BASH_REMATCH[1]}; f=${BASH_REMATCH[2]}
else echo "unparsable summary: $sum"; exit 1; fi
echo "$sum"
if [ "$f" -ne 0 ]; then echo "RESULT: FAIL ($f failed)"; exit 1; fi
[ "$p" -eq "$EXPECTED_PASSED" ] || echo "WARNING: expected $EXPECTED_PASSED passed, got $p (checks added or dropped; update EXPECTED_PASSED in common.sh and README.md)"
echo "RESULT: PASS"
exit 0
