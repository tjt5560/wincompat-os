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
# Exit: 0 pass | 1 a test failed or the self-test did not detect the race | 77 no TSan-capable compiler
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../.." && pwd)"
OUT="${TSAN_OUT:-$ROOT/testing/results/tsan}"; mkdir -p "$OUT"
export TSAN_OPTIONS="halt_on_error=1:exitcode=66:second_deadlock_stack=1"
SAN=(-fsanitize=thread -fno-omit-frame-pointer)
CFLAGS=(-O1 -g -std=c11 -Wall -Wextra -Wno-unused-parameter)

pick_cc() {
  local cc probe="$OUT/.probe"
  for cc in "${CC_TSAN:-}" clang gcc; do
    [ -n "$cc" ] || continue
    command -v "$cc" >/dev/null 2>&1 || continue
    printf 'int main(void){return 0;}\n' > "$probe.c"
    if "$cc" "${SAN[@]}" -o "$probe" "$probe.c" >/dev/null 2>&1 && "$probe" >/dev/null 2>&1; then echo "$cc"; return; fi
  done
}
CC="$(pick_cc)"
[ -n "$CC" ] || { echo "tsan: SKIP no compiler with a working -fsanitize=thread (install clang or gcc+libtsan)"; exit 77; }
[ "${1:-}" = "--probe" ] && { echo "tsan: probe ok ($CC)"; exit 0; }
echo "tsan: compiler $($CC --version | head -1)"
fail=0
step() { local name=$1; shift; echo "=== tsan: $name"; "$@"; local rc=$?; if [ $rc -eq 0 ]; then echo "--- $name: pass"; else echo "--- $name: FAIL (exit $rc)"; fail=1; fi; }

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
  "$OUT/tsan_selftest" clean > "$OUT/selftest-clean.log" 2>&1; local c=$?
  "$OUT/tsan_selftest" race > "$OUT/selftest-race.log" 2>&1; local r=$?
  echo "selftest clean: exit $c; race: exit $r (expected 0 and 66)"
  [ "$c" -eq 0 ] && [ "$r" -eq 66 ] && grep -q "ThreadSanitizer: data race" "$OUT/selftest-race.log" \
    && ! grep -q "ThreadSanitizer" "$OUT/selftest-clean.log"
}
step "TSan detects a seeded data race, passes the locked variant" selftest

[ "$fail" -eq 0 ] && echo "tsan: PASS" || echo "tsan: FAIL"
exit "$fail"
