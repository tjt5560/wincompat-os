#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Run the standalone PE fuzz driver; hide the loader's expected "unresolved import" chatter and
# show it (plus the sanitizer report) only on failure.
# usage: fuzz_run.sh <fuzz binary> <seed dir> [iterations] [seed]
set -euo pipefail
bin=$1; dir=$2; iters=${3:-30000}; seed=${4:-1214}
log=$(mktemp "${TMPDIR:-/tmp}/wcos-fuzz.XXXXXX")
trap 'rm -f "$log"' EXIT
rc=0
ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=print_stacktrace=1 "$bin" "$dir" "$iters" "$seed" >"$log" 2>&1 || rc=$?
if [ "$rc" -eq 0 ]; then
    grep '^fuzz_pe:' "$log"
else
    echo "fuzz_pe FAILED (exit $rc, reproduce: $bin $dir $iters $seed)"
    grep -v 'unresolved import' "$log" | tail -40
    exit 1
fi
