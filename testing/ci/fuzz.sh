#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Coverage-guided libFuzzer run of the PE parser/loader that FAILS on any crash, leak or timeout.
#
#   testing/ci/fuzz.sh [seconds]        (default 60; FUZZ_SECONDS also works; $1 wins)
#   FUZZ_ARTIFACT_DIR=DIR               where crash files are copied (default testing/results/fuzz)
#
# Wraps 'make fuzz-libfuzzer'. That target exits 0 and prints SKIP when clang is missing, so this
# wrapper turns that into exit 77 (SKIP for smoke and CI mirrors). libFuzzer writes crash-*, leak-*,
# timeout-* and oom-* files into its working directory; the run happens in a scratch directory under
# the artifact dir (git-ignored), so nothing is dropped into the source tree. Fails if make/libFuzzer
# exits non-zero, if any such artifact appears, if the log has a sanitizer/libFuzzer error, or if the
# run did not finish ("Done N runs"). Artifacts are kept in the artifact dir for upload.
# Exit: 0 pass | 1 failure | 2 usage | 77 clang not installed
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../.." && pwd)"
SECS="${1:-${FUZZ_SECONDS:-60}}"
case "$SECS" in ''|*[!0-9]*) echo "fuzz.sh: seconds must be a non-negative integer, got '$SECS'" >&2; exit 2 ;; esac
command -v clang >/dev/null 2>&1 || { echo "SKIP: fuzz-libfuzzer needs clang (apt install clang libclang-rt-19-dev)"; exit 77; }
ART="${FUZZ_ARTIFACT_DIR:-$ROOT/testing/results/fuzz}"
RUN="$ART/run-$(date +%Y%m%d-%H%M%S)-$$"
mkdir -p "$RUN" || exit 2
shopt -s nullglob
stale=("$ROOT"/compat/peloader/{crash,leak,timeout,oom}-*)
[ ${#stale[@]} -eq 0 ] || echo "fuzz.sh: note: ${#stale[@]} old artifact file(s) already in compat/peloader (ignored)"
echo "fuzz.sh: make fuzz-libfuzzer FUZZ_SECONDS=$SECS (clang: $(clang --version | head -1))"
( cd "$RUN" && make -C "$ROOT/compat/peloader" fuzz-libfuzzer FUZZ_SECONDS="$SECS" ) > "$RUN/fuzz.log" 2>&1
rc=$?
# only artifacts written by THIS run: in the scratch dir, or in compat/peloader and newer than $RUN
found=("$RUN"/{crash,leak,timeout,oom}-*)
for f in "$ROOT"/compat/peloader/{crash,leak,timeout,oom}-*; do [ "$f" -nt "$RUN" ] && found+=("$f"); done
fail=0; why=()
[ "$rc" -eq 0 ] || { fail=1; why+=("make/libFuzzer exit $rc"); }
if [ ${#found[@]} -gt 0 ]; then
  fail=1; why+=("${#found[@]} crash/leak/timeout artifact(s)")
  for f in "${found[@]}"; do cp -p "$f" "$ART/" 2>/dev/null; echo "fuzz.sh: artifact $f"; done
fi
grep -qE "ERROR: (AddressSanitizer|UndefinedBehaviorSanitizer|libFuzzer)|SUMMARY: .*Sanitizer|runtime error:" "$RUN/fuzz.log" \
  && { fail=1; why+=("sanitizer/libFuzzer error in log"); }
grep -qE "^Done [0-9]+ runs" "$RUN/fuzz.log" || { fail=1; why+=("libFuzzer did not finish (no 'Done N runs' line)"); }
grep -q "^SKIP fuzz-libfuzzer" "$RUN/fuzz.log" && { echo "SKIP: $(grep '^SKIP fuzz-libfuzzer' "$RUN/fuzz.log")"; exit 77; }
tail -n 3 "$RUN/fuzz.log" | cut -c1-160
echo "fuzz.sh: log $RUN/fuzz.log"
if [ "$fail" -eq 0 ]; then echo "fuzz.sh: libFuzzer OK (${SECS}s, no crash/leak/timeout artifacts)"; exit 0; fi
echo "fuzz.sh: FAILED: ${why[*]}"; tail -n 30 "$RUN/fuzz.log"; exit 1
