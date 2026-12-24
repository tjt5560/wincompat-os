#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Python fuzz tools check (NEXT_ACTIONS 0.4): proves hypothesis and atheris work, using the
# git-ignored venv .venv-fuzz/ that 'make fuzz-tools' creates.
#
#   testing/ci/python_fuzz.sh [seconds-per-atheris-target]      (default 3; PYFUZZ_SECONDS also works)
#
# 1. hypothesis: a small property check (testing/ci/hypothesis_check.py) run with the venv python.
# 2. atheris: the security team's Python fuzz targets that support '--atheris' (fuzz_archive,
#    fuzz_ipc, fuzz_manifest, fuzz_broker_config, fuzz_event_consumer, fuzz_amsi_stub,
#    fuzz_offline_bundle, fuzz_fw_policy) each run coverage-guided for a short budget. The
#    seeded standalone drivers stay the smoke default; this only adds the atheris engine.
#    fuzz_rules.py has no atheris mode, so it is not run here.
# The venv has no system site-packages, so the distro python3-yara module is appended to sys.path.
# Runs with PYTHONDONTWRITEBYTECODE=1 so no __pycache__ is written into security/.
# No security/ file is modified. A target that printed the fuzz_common fallback line
# ("atheris requested but not installed") counts as a failure, not a pass.
# Exit: 0 pass | 1 failure | 2 usage | 77 venv, hypothesis or atheris missing
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../.." && pwd)"
SECS="${1:-${PYFUZZ_SECONDS:-3}}"
case "$SECS" in ''|*[!0-9]*) echo "python_fuzz.sh: seconds must be a non-negative integer, got '$SECS'" >&2; exit 2 ;; esac
UNIT_TIMEOUT="${PYFUZZ_UNIT_TIMEOUT:-20}"
case "$UNIT_TIMEOUT" in ''|0|*[!0-9]*) echo "python_fuzz.sh: PYFUZZ_UNIT_TIMEOUT must be a positive integer, got '$UNIT_TIMEOUT'" >&2; exit 2 ;; esac
VENV="${WCOS_FUZZ_VENV:-$ROOT/.venv-fuzz}"
PY="$VENV/bin/python"
if [ ! -x "$PY" ]; then echo "SKIP: python-fuzz: $VENV not found (run 'make fuzz-tools')"; exit 77; fi
for m in hypothesis atheris; do
  "$PY" -c "import $m" >/dev/null 2>&1 || { echo "SKIP: python-fuzz: $m not installed in $VENV (run 'make fuzz-tools')"; exit 77; }
done
export PYTHONDONTWRITEBYTECODE=1
SYSDIST="$(python3 -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])' 2>/dev/null)"
export PYTHONPATH="${PYTHONPATH:+$PYTHONPATH:}$SYSDIST"
OUT="$ROOT/testing/results/python-fuzz"; mkdir -p "$OUT"
ARTIFACTS="$(mktemp -d "${TMPDIR:-/tmp}/wcos-pyfuzz.XXXXXX")"
trap 'rm -rf "$ARTIFACTS"' EXIT
fail=0

if "$PY" "$HERE/hypothesis_check.py" > "$OUT/hypothesis.log" 2>&1; then
  cat "$OUT/hypothesis.log"
else
  fail=1; echo "python-fuzz: hypothesis check FAILED"; cat "$OUT/hypothesis.log"
fi

TARGETS=(
  security/scanner-proto/tests/fuzz_archive.py
  security/scanner-proto/tests/fuzz_ipc.py
  security/scanner-proto/tests/fuzz_manifest.py
  security/scanner-proto/tests/fuzz_broker_config.py
  security/scanner-proto/tests/fuzz_event_consumer.py
  security/scanner-proto/tests/fuzz_amsi_stub.py
  security/scanner-proto/tests/fuzz_offline_bundle.py
  security/firewall/tests/fuzz_fw_policy.py
)
ok=0
for t in "${TARGETS[@]}"; do
  name="$(basename "$t" .py)"
  if [ ! -f "$ROOT/$t" ]; then echo "python-fuzz: $name missing ($t)"; fail=1; continue; fi
  log="$OUT/$name.log"
  ( cd "$(dirname "$ROOT/$t")" && "$PY" "$(basename "$t")" --atheris -- -max_total_time="$SECS" -timeout="$UNIT_TIMEOUT" -artifact_prefix="$ARTIFACTS/${name}-" ) > "$log" 2>&1
  rc=$?
  runs="$(grep -oE '^Done [0-9]+ runs' "$log" | tail -1)"
  if [ "$rc" -ne 0 ]; then
    fail=1; echo "python-fuzz: $name atheris FAILED (exit $rc)"; tail -n 15 "$log"
  elif grep -q 'atheris requested but not installed' "$log"; then
    fail=1; echo "python-fuzz: $name FAILED: fell back to the seeded loop (atheris not used)"
  elif [ -z "$runs" ]; then
    fail=1; echo "python-fuzz: $name FAILED: no 'Done N runs' line from atheris"; tail -n 15 "$log"
  elif grep -qE 'ERROR: (AddressSanitizer|libFuzzer)|Traceback' "$log"; then
    fail=1; echo "python-fuzz: $name FAILED: error in log"; tail -n 15 "$log"
  else
    ok=$((ok+1)); echo "python-fuzz: $name atheris OK ($runs, ${SECS}s budget)"
  fi
done
echo "python-fuzz: atheris $ok/${#TARGETS[@]} targets OK; logs in testing/results/python-fuzz/"
if [ "$fail" -eq 0 ]; then echo "python-fuzz: OK"; exit 0; fi
echo "python-fuzz: FAILED"; exit 1
