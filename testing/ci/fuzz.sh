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
set -euo pipefail
IFS=$'\n\t'
umask 077
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../.." && pwd)"

_reject_unsafe_path() {
  local label="$1" raw="$2" resolved="" cur=""
  if [ -z "$raw" ] || [ -z "${raw//[[:space:]]/}" ]; then
    echo "fuzz.sh: $label must not be empty" >&2; exit 2
  fi
  case "$raw" in
    *[[:cntrl:]]*) echo "fuzz.sh: $label contains control characters" >&2; exit 2 ;;
    ".."|"../"*|*"/.."|*"/../"*) echo "fuzz.sh: $label must not contain '..' traversal: $raw" >&2; exit 2 ;;
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*) echo "fuzz.sh: $label must not point into /dev, /proc, or /sys: $raw" >&2; exit 2 ;;
  esac
  if command -v realpath >/dev/null 2>&1; then
    resolved="$(realpath -m -- "$raw" 2>/dev/null || true)"
    case "$resolved" in
      /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
        echo "fuzz.sh: $label resolves into /dev, /proc, or /sys: $resolved" >&2; exit 2 ;;
    esac
  fi
  cur="$raw"
  while [ -n "$cur" ] && [ "$cur" != "/" ] && [ "$cur" != "." ]; do
    if [ -L "$cur" ] || [ -p "$cur" ] || [ -S "$cur" ] || [ -b "$cur" ] || [ -c "$cur" ]; then
      echo "fuzz.sh: $label must not be or traverse a symlink: $cur" >&2; exit 2
    fi
    if [ -e "$cur" ] && { [ -p "$cur" ] || [ -S "$cur" ] || [ -c "$cur" ] || [ -b "$cur" ]; }; then
      echo "fuzz.sh: $label must not be or traverse a special file: $cur" >&2; exit 2
    fi
    local next="${cur%/*}"
    [ "$next" = "$cur" ] && break
    cur="${next:-/}"
  done
}

if [ "$#" -gt 1 ]; then
  echo "fuzz.sh: usage: $0 [seconds]" >&2; exit 2
fi
SECS="${1:-${FUZZ_SECONDS:-60}}"
case "$SECS" in ''|*[!0-9]*) echo "fuzz.sh: seconds must be a non-negative integer, got '$SECS'" >&2; exit 2 ;; esac
if [ "$SECS" -gt 86400 ]; then
  echo "fuzz.sh: seconds exceeds 86400: '$SECS'" >&2; exit 2
fi
ART="${FUZZ_ARTIFACT_DIR-$ROOT/testing/results/fuzz}"
_reject_unsafe_path "FUZZ_ARTIFACT_DIR" "$ART"
if [ -e "$ART" ] && [ ! -d "$ART" ]; then
  echo "fuzz.sh: FUZZ_ARTIFACT_DIR exists and is not a directory: $ART" >&2; exit 2
fi

command -v clang >/dev/null 2>&1 || { echo "SKIP: fuzz-libfuzzer needs clang (apt install clang libclang-rt-19-dev)"; exit 77; }
RUN="$ART/run-$(date +%Y%m%d-%H%M%S)-$$"
mkdir -p "$RUN" || exit 2
chmod 0700 "$ART" "$RUN" 2>/dev/null || true
TMP_LOG=""
cleanup() { [ -z "$TMP_LOG" ] || rm -f -- "$TMP_LOG"; }
trap cleanup EXIT INT TERM

shopt -s nullglob
stale=("$ROOT"/compat/peloader/{crash,leak,timeout,oom}-*)
[ ${#stale[@]} -eq 0 ] || echo "fuzz.sh: note: ${#stale[@]} old artifact file(s) already in compat/peloader (ignored)"
echo "fuzz.sh: make fuzz-libfuzzer FUZZ_SECONDS=$SECS (clang: $(clang --version | head -1))"
rc=0
( cd "$RUN" && make -C "$ROOT/compat/peloader" fuzz-libfuzzer FUZZ_SECONDS="$SECS" ) > "$RUN/fuzz.log" 2>&1 || rc=$?
chmod 0600 "$RUN/fuzz.log" 2>/dev/null || true
TMP_LOG="$(mktemp "${RUN}/.fuzz-log-cap.XXXXXX")"
chmod 0600 "$TMP_LOG" 2>/dev/null || true
head -c 16777216 "$RUN/fuzz.log" > "$TMP_LOG"

# only artifacts written by THIS run: in the scratch dir, or in compat/peloader and newer than $RUN
found=("$RUN"/{crash,leak,timeout,oom}-*)
for f in "$ROOT"/compat/peloader/{crash,leak,timeout,oom}-*; do [ -f "$f" ] && [ ! -L "$f" ] && [ "$f" -nt "$RUN" ] && found+=("$f"); done
fail=0; why=()
[ "$rc" -eq 0 ] || { fail=1; why+=("make/libFuzzer exit $rc"); }
if [ ${#found[@]} -gt 0 ]; then
  fail=1; why+=("${#found[@]} crash/leak/timeout artifact(s)")
  for f in "${found[@]}"; do
    [ -f "$f" ] && [ ! -L "$f" ] && cp -p -- "$f" "$ART/" 2>/dev/null
    echo "fuzz.sh: artifact $f"
  done
fi
grep -qE "ERROR: (AddressSanitizer|UndefinedBehaviorSanitizer|libFuzzer)|SUMMARY: .*Sanitizer|runtime error:" "$TMP_LOG" \
  && { fail=1; why+=("sanitizer/libFuzzer error in log"); }
grep -qE "^Done [0-9]+ runs" "$TMP_LOG" || { fail=1; why+=("libFuzzer did not finish (no 'Done N runs' line)"); }
grep -q "^SKIP fuzz-libfuzzer" "$TMP_LOG" && { echo "SKIP: $(grep '^SKIP fuzz-libfuzzer' "$TMP_LOG" | head -1)"; exit 77; }
tail -n 3 "$TMP_LOG" | cut -c1-160
echo "fuzz.sh: log $RUN/fuzz.log"
if [ "$fail" -eq 0 ]; then echo "fuzz.sh: libFuzzer OK (${SECS}s, no crash/leak/timeout artifacts)"; exit 0; fi
echo "fuzz.sh: FAILED: ${why[*]}"; tail -n 30 "$TMP_LOG"; exit 1
