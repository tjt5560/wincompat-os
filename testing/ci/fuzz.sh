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

_scrub_pii() {
  local _sed="" _s="" _r=""
  if command -v sed >/dev/null 2>&1; then _sed="$(command -v sed)"
  elif [ -x /usr/bin/sed ]; then _sed=/usr/bin/sed
  elif [ -x /bin/sed ]; then _sed=/bin/sed
  fi
  if [ -n "$_sed" ]; then
    _s='(/|\\|%2[Ff]|%5[Cc]|%252[Ff]|%255[Cc]|%25252[Ff]|%25255[Cc]|%[Uu]002[Ff]|%[Uu]005[Cc]|&#0*47;|&#0*92;|&#[Xx]0*2[Ff];|&#[Xx]0*5[Cc];|&sol;|&bsol;)'
    _r='([Rr]|%72|%52|%2572|%2552|%252572|%252552)[Oo][Oo][Tt]'
    printf '%s' "$*" | "$_sed" -E \
      -e "s~[A-Za-z]:${_s}+Users${_s}+[^/\\[:space:]\"'):%&]+~/<user-dir>~gI" \
      -e "s~${_s}(home|Users|run${_s}media|media|mnt)${_s}[^/\\[:space:]\"'):%&]+~/<user-dir>~gI" \
      -e "s~${_s}${_r}${_s}[^[:space:]\"'):]+~/<user-dir>~g" \
      -e "s~${_s}${_r}([^A-Za-z0-9_-]|\$)~/<user-dir>\\3~g"
  else
    printf '%s' "$*"
  fi
}
_reject_readonly_dir() {
  local label="$1" cur="$2" mode="" ro_rc=0
  while [ ! -e "$cur" ] && [ ! -L "$cur" ]; do
    local parent="${cur%/*}"
    [ "$parent" = "$cur" ] && break
    cur="${parent:-/}"
  done
  [ ! -L "$cur" ] && [ -d "$cur" ] || _die_usage "$label: parent is not a directory or is a symlink ($cur)"
  mode="$(stat -c '%a' -- "$cur" 2>/dev/null || echo 700)"
  if (( (8#$mode & 8#222) == 0 )) || [ ! -w "$cur" ]; then
    _die_usage "$label: directory is read-only / not writable ($cur)"
  fi
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$cur" <<'RO_PY' || ro_rc=$?
import os, stat, sys
d = sys.argv[1]
try:
    st = os.lstat(d)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        sys.exit(2)
    if (stat.S_IMODE(st.st_mode) & 0o222) == 0:
        sys.exit(3)
    vfs = os.statvfs(d)
    fl = getattr(vfs, "f_flag", None)
    if isinstance(fl, int) and hasattr(os, "ST_RDONLY") and (fl & os.ST_RDONLY):
        sys.exit(4)
except OSError:
    sys.exit(5)
RO_PY
    if [ "$ro_rc" -ne 0 ]; then
      _die_usage "$label: directory is read-only or inaccessible ($cur)"
    fi
  fi
}
_die_usage() {
  echo "fuzz.sh: $(_scrub_pii "$*")" >&2
  exit 2
}
_reject_unsafe_path() {
  local label="$1" raw="$2" resolved="" cur=""
  if [ -z "$raw" ] || [ -z "${raw//[[:space:]]/}" ]; then
    _die_usage "$label must not be empty"
  fi
  local norm="${raw//\\//}"
  local collapsed="$norm"
  while [[ "$collapsed" == //* ]]; do collapsed="/${collapsed#//}"; done
  case "$collapsed" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*) _die_usage "$label must not point into /dev, /proc, or /sys: $raw" ;;
  esac
  case "$norm" in
    ".."|"../"*|*"/.."|*"/../"*) _die_usage "$label must not contain '..' traversal: $raw" ;;
  esac
  case "$raw" in
    *[[:cntrl:]]*) _die_usage "$label contains control characters" ;;
    ".."|"../"*|*"/.."|*"/../"*) _die_usage "$label must not contain '..' traversal: $raw" ;;
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*) _die_usage "$label must not point into /dev, /proc, or /sys: $raw" ;;
  esac
  if command -v realpath >/dev/null 2>&1; then
    resolved="$(realpath -m -- "$raw" 2>/dev/null || true)"
    case "$resolved" in
      /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
        _die_usage "$label resolves into /dev, /proc, or /sys: $resolved" ;;
    esac
  fi
  cur="$raw"
  local _is_first=1
  while [ -n "$cur" ] && [ "$cur" != "/" ] && [ "$cur" != "." ]; do
    if [ -L "$cur" ]; then
      _die_usage "$label must not be or traverse a symlink: $cur"
    fi
    if [ -p "$cur" ] || [ -S "$cur" ] || [ -b "$cur" ] || [ -c "$cur" ]; then
      _die_usage "$label must not be or traverse a special file: $cur"
    fi
    if [ "$_is_first" -eq 0 ] && [ -e "$cur" ] && [ ! -d "$cur" ]; then
      _die_usage "$label must not traverse a non-directory ancestor: $cur"
    fi
    _is_first=0
    local next="${cur%/*}"
    [ "$next" = "$cur" ] && break
    cur="${next:-/}"
  done
}

if [ "$#" -gt 1 ]; then
  _die_usage "usage: $0 [seconds]"
fi
SECS="${1:-${FUZZ_SECONDS:-60}}"
case "$SECS" in ''|*[!0-9]*) _die_usage "seconds must be a non-negative integer, got '$SECS'" ;; esac
if [ "$SECS" -gt 86400 ]; then
  _die_usage "seconds exceeds 86400: '$SECS'"
fi
ART="${FUZZ_ARTIFACT_DIR-$ROOT/testing/results/fuzz}"
_reject_unsafe_path "FUZZ_ARTIFACT_DIR" "$ART"
if [ -e "$ART" ] && [ ! -d "$ART" ]; then
  _die_usage "FUZZ_ARTIFACT_DIR exists and is not a directory: $ART"
fi
_reject_readonly_dir "FUZZ_ARTIFACT_DIR" "$ART"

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
