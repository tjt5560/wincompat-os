#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# TSan job (CONTRIBUTING section 6: threaded code also under ThreadSanitizer). Also: make tsan
#
# What it builds with -fsanitize=thread (clang preferred, else gcc):
#   1. compat/peloader unit tests (tests/test_pe.c + the loader sources) and the wcos-peload CLI, then
#      runs test_pe and tests/cli_tests.sh under TSan. The loader is single-threaded TODAY, so these
#      runs can only catch accidental sharing (fork, signal handlers); the gate exists so new threaded
#      code lands under TSan from day one.
#   2. testing/ci/tsan_selftest.c: "race" mode MUST be reported as a data race and "clean" mode must
#      pass, which proves the job can actually fail.
# Add new threaded C components to the COMPONENTS section below. No Makefile of another team is touched;
# everything is built into testing/results/tsan/ (git-ignored).
# Option: --probe   only check that a TSan-capable compiler exists (exit 0, or 77).
# Exit: 0 pass | 1 a test failed or the self-test did not detect the race | 2 usage | 77 no TSan-capable compiler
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
  echo "tsan: $(_scrub_pii "$*")" >&2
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

PROBE_ONLY=0
if [ "$#" -gt 1 ]; then
  _die_usage "usage: $0 [--probe]"
fi
case "${1:-}" in
  "") ;;
  --probe) PROBE_ONLY=1 ;;
  *) _die_usage "usage: $0 [--probe]" ;;
esac

if [ -n "${CC_TSAN:-}" ]; then
  case "$CC_TSAN" in
    *[[:cntrl:][:space:]]*) _die_usage "CC_TSAN contains whitespace or control characters" ;;
    -*|*[!A-Za-z0-9_./+-]*) _die_usage "CC_TSAN contains unsafe characters: $CC_TSAN" ;;
  esac
  if [[ "$CC_TSAN" == */* ]]; then
    _reject_unsafe_path "CC_TSAN" "$CC_TSAN"
    if [ -e "$CC_TSAN" ] && [ ! -f "$CC_TSAN" ]; then
      _die_usage "CC_TSAN must be a regular executable file: $CC_TSAN"
    fi
  fi
fi

OUT="${TSAN_OUT-$ROOT/testing/results/tsan}"
_reject_unsafe_path "TSAN_OUT" "$OUT"
if [ -e "$OUT" ] && [ ! -d "$OUT" ]; then
  _die_usage "TSAN_OUT exists and is not a directory: $OUT"
fi
_reject_readonly_dir "TSAN_OUT" "$OUT"
mkdir -p "$OUT" || _die_usage "cannot create TSAN_OUT: $OUT"
chmod 0700 "$OUT" 2>/dev/null || true

PROBE_BASE=""
cleanup() { [ -z "$PROBE_BASE" ] || rm -f -- "$PROBE_BASE" "$PROBE_BASE.c"; }
trap cleanup EXIT INT TERM

export TSAN_OPTIONS="halt_on_error=1:exitcode=66:second_deadlock_stack=1"
SAN=(-fsanitize=thread -fno-omit-frame-pointer)
CFLAGS=(-O1 -g -std=c11 -Wall -Wextra -Wno-unused-parameter)

pick_cc() {
  local cc probe="$OUT/.probe.$$"
  PROBE_BASE="$probe"
  for cc in "${CC_TSAN:-}" clang gcc; do
    [ -n "$cc" ] || continue
    command -v "$cc" >/dev/null 2>&1 || continue
    printf 'int main(void){return 0;}\n' > "$probe.c"
    if "$cc" "${SAN[@]}" -o "$probe" "$probe.c" >/dev/null 2>&1 && "$probe" >/dev/null 2>&1; then
      rm -f -- "$probe" "$probe.c"
      echo "$cc"; return
    fi
  done
  rm -f -- "$probe" "$probe.c"
}
CC="$(pick_cc)"
[ -n "$CC" ] || { echo "tsan: SKIP no compiler with a working -fsanitize=thread (install clang or gcc+libtsan)"; exit 77; }
[ "$PROBE_ONLY" -eq 1 ] && { echo "tsan: probe ok ($CC)"; exit 0; }
echo "tsan: compiler $($CC --version | head -1)"
fail=0
step() { local name=$1; shift; echo "=== tsan: $name"; local rc=0; "$@" || rc=$?; if [ $rc -eq 0 ]; then echo "--- $name: pass"; else echo "--- $name: FAIL (exit $rc)"; fail=1; fi; }

# ---- COMPONENTS ------------------------------------------------------------------------------
PL="$ROOT/compat/peloader"
SRC=("$PL/src/pe.c" "$PL/src/loader.c" "$PL/src/win32.c")
# shellcheck disable=SC2317  # functions below are called indirectly through step()
build_peloader() {
  "$CC" "${CFLAGS[@]}" "${SAN[@]}" -I"$PL/src" -o "$OUT/test_pe_tsan" "${SRC[@]}" "$PL/tests/test_pe.c" &&
  "$CC" "${CFLAGS[@]}" "${SAN[@]}" -I"$PL/src" -o "$OUT/wcos-peload_tsan" "${SRC[@]}" "$PL/src/main.c"
}
step "build compat/peloader with TSan" build_peloader
if [ -x "$OUT/test_pe_tsan" ] && [ -x "$OUT/wcos-peload_tsan" ]; then
  step "peloader test_pe (TSan)" "$OUT/test_pe_tsan" "$PL/fixtures/bin"
  step "peloader cli_tests (TSan binary)" "$PL/tests/cli_tests.sh" "$OUT/wcos-peload_tsan" "$PL/fixtures/bin"
fi

# ---- self-test: the job must be able to fail -------------------------------------------------
# shellcheck disable=SC2317
selftest() {
  "$CC" "${CFLAGS[@]}" "${SAN[@]}" -pthread -o "$OUT/tsan_selftest" "$HERE/tsan_selftest.c" || return 1
  local c=0; "$OUT/tsan_selftest" clean > "$OUT/selftest-clean.log" 2>&1 || c=$?
  local r=0; "$OUT/tsan_selftest" race > "$OUT/selftest-race.log" 2>&1 || r=$?
  chmod 0600 "$OUT/selftest-clean.log" "$OUT/selftest-race.log" 2>/dev/null || true
  echo "selftest clean: exit $c; race: exit $r (expected 0 and 66)"
  [ "$c" -eq 0 ] && [ "$r" -eq 66 ] && head -c 1048576 "$OUT/selftest-race.log" | grep -q "ThreadSanitizer: data race" \
    && ! head -c 1048576 "$OUT/selftest-clean.log" | grep -q "ThreadSanitizer"
}
step "TSan detects a seeded data race, passes the locked variant" selftest

[ "$fail" -eq 0 ] && echo "tsan: PASS" || echo "tsan: FAIL"
exit "$fail"
