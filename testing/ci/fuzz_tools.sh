#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Fuzz tools for Python (NEXT_ACTIONS 0.4): hypothesis and atheris in the git-ignored venv .venv-fuzz/.
# No sudo and no system pip changes: everything is installed into the venv from PyPI.
#
#   testing/ci/fuzz_tools.sh            create .venv-fuzz if missing, install the pinned versions
#                                       (requirements-fuzz.txt) of whatever is missing or differs, report
#   testing/ci/fuzz_tools.sh --check    only report; exit 77 if the venv, hypothesis or atheris is missing
#
# The venv is deliberately NOT created with --system-site-packages. The security fuzz targets still need
# the distro python3-yara module, so python_fuzz.sh adds the system dist-packages at the END of sys.path.
# Exit: 0 tools available | 1 install failed | 2 usage | 77 missing (--check only)
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../.." && pwd)"
VENV="${WCOS_FUZZ_VENV:-$ROOT/.venv-fuzz}"
PY="$VENV/bin/python"
CHECK=0
case "${1:-}" in "") ;; --check) CHECK=1 ;; *) echo "fuzz-tools: usage: $0 [--check]" >&2; exit 2 ;; esac

have() { [ -x "$PY" ] && "$PY" -c "import $1" >/dev/null 2>&1; }
report() {
  local m v
  for m in hypothesis atheris; do
    if have "$m"; then
      v="$("$PY" -c "import importlib.metadata as md; print(md.version('$m'))" 2>/dev/null)"
      echo "fuzz-tools: $m $v OK ($VENV)"
    else
      echo "fuzz-tools: $m missing"
    fi
  done
}

if [ "$CHECK" -eq 1 ]; then
  if [ ! -x "$PY" ]; then echo "SKIP: fuzz-tools: $VENV not found (run 'make fuzz-tools')"; exit 77; fi
  report
  if have hypothesis && have atheris; then echo "fuzz-tools: OK"; exit 0; fi
  echo "SKIP: fuzz-tools: hypothesis or atheris missing in $VENV (run 'make fuzz-tools')"; exit 77
fi

if [ ! -x "$PY" ]; then
  echo "fuzz-tools: creating $VENV"
  python3 -m venv "$VENV" || { echo "fuzz-tools: FAILED: python3 -m venv $VENV"; exit 1; }
fi
if ! git -C "$ROOT" check-ignore -q "$VENV/pyvenv.cfg" 2>/dev/null; then
  echo "fuzz-tools: note: $VENV is not git-ignored"
fi
# Pinned versions (testing/ci/requirements-fuzz.txt): install any tool that is missing or at
# another version, so an old venv is brought to the pins instead of drifting with PyPI.
REQS="$HERE/requirements-fuzz.txt"
[ -f "$REQS" ] || { echo "fuzz-tools: FAILED: $REQS missing"; exit 1; }
pinned() { sed -nE "s/^$1==([^[:space:]#]+).*/\1/p" "$REQS" | head -1; }
installed() { "$PY" -c "import importlib.metadata as md; print(md.version('$1'))" 2>/dev/null; }
stale=()
for m in hypothesis atheris; do
  want="$(pinned "$m")"
  [ -n "$want" ] || { echo "fuzz-tools: FAILED: no $m== pin in $REQS"; exit 1; }
  if ! have "$m" || [ "$(installed "$m")" != "$want" ]; then stale+=("$m"); fi
done
if [ ${#stale[@]} -gt 0 ]; then
  echo "fuzz-tools: pip install (pinned) ${stale[*]} from $REQS"
  "$PY" -m pip install --disable-pip-version-check -q -r "$REQS" || { echo "fuzz-tools: FAILED: pip install -r $REQS"; exit 1; }
fi
report
if have hypothesis && have atheris; then echo "fuzz-tools: OK"; exit 0; fi
echo "fuzz-tools: FAILED: hypothesis or atheris still missing"; exit 1
