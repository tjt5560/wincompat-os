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
  echo "python_fuzz.sh: $(_scrub_pii "$*")" >&2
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
  while [ -n "$cur" ] && [ "$cur" != "/" ] && [ "$cur" != "." ]; do
    if [ -L "$cur" ]; then
      _die_usage "$label must not be or traverse a symlink: $cur"
    fi
    if [ -p "$cur" ] || [ -S "$cur" ] || [ -b "$cur" ] || [ -c "$cur" ]; then
      _die_usage "$label must not be or traverse a special file: $cur"
    fi
    local next="${cur%/*}"
    [ "$next" = "$cur" ] && break
    cur="${next:-/}"
  done
}

if [ "$#" -gt 1 ]; then
  echo "python_fuzz.sh: usage: $0 [seconds-per-atheris-target]" >&2; exit 2
fi
SECS="${1:-${PYFUZZ_SECONDS:-3}}"
case "$SECS" in ''|*[!0-9]*) echo "python_fuzz.sh: seconds must be a non-negative integer, got '$SECS'" >&2; exit 2 ;; esac
if [ "$SECS" -gt 86400 ]; then
  echo "python_fuzz.sh: seconds exceeds 86400: '$SECS'" >&2; exit 2
fi
UNIT_TIMEOUT="${PYFUZZ_UNIT_TIMEOUT:-20}"
case "$UNIT_TIMEOUT" in ''|0|*[!0-9]*) echo "python_fuzz.sh: PYFUZZ_UNIT_TIMEOUT must be a positive integer, got '$UNIT_TIMEOUT'" >&2; exit 2 ;; esac
if [ "$UNIT_TIMEOUT" -gt 3600 ]; then
  echo "python_fuzz.sh: PYFUZZ_UNIT_TIMEOUT exceeds 3600: '$UNIT_TIMEOUT'" >&2; exit 2
fi
VENV="${WCOS_FUZZ_VENV-$ROOT/.venv-fuzz}"
_reject_unsafe_path "WCOS_FUZZ_VENV" "$VENV"
if [ -e "$VENV" ] && [ ! -d "$VENV" ]; then
  _die_usage "WCOS_FUZZ_VENV exists and is not a directory: $VENV"
fi
OUT="${PYFUZZ_OUT-$ROOT/testing/results/python-fuzz}"
_reject_unsafe_path "python-fuzz output dir" "$OUT"
if [ -e "$OUT" ] && [ ! -d "$OUT" ]; then
  _die_usage "output path exists and is not a directory: $OUT"
fi
_reject_readonly_dir "python-fuzz output dir" "$OUT"

PY="$VENV/bin/python"
if [ ! -x "$PY" ]; then echo "SKIP: python-fuzz: $VENV not found (run 'make fuzz-tools')"; exit 77; fi
for m in hypothesis atheris; do
  "$PY" -c "import $m" >/dev/null 2>&1 || { echo "SKIP: python-fuzz: $m not installed in $VENV (run 'make fuzz-tools')"; exit 77; }
done
export PYTHONDONTWRITEBYTECODE=1
SYSDIST="$(python3 -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])' 2>/dev/null)"
export PYTHONPATH="${PYTHONPATH:+$PYTHONPATH:}$SYSDIST"
mkdir -p "$OUT" || _die_usage "cannot create output dir: $OUT"
chmod 0700 "$OUT" 2>/dev/null || true
ARTIFACTS="$(mktemp -d "${TMPDIR:-/tmp}/wcos-pyfuzz.XXXXXX")"
chmod 0700 "$ARTIFACTS" 2>/dev/null || true
trap 'rm -rf "$ARTIFACTS"' EXIT INT TERM
fail=0

if "$PY" "$HERE/hypothesis_check.py" > "$OUT/hypothesis.log" 2>&1; then
  chmod 0600 "$OUT/hypothesis.log" 2>/dev/null || true
  head -c 1048576 "$OUT/hypothesis.log"
else
  chmod 0600 "$OUT/hypothesis.log" 2>/dev/null || true
  fail=1; echo "python-fuzz: hypothesis check FAILED"; head -c 1048576 "$OUT/hypothesis.log"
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
  if [ ! -f "$ROOT/$t" ] || [ -L "$ROOT/$t" ]; then echo "python-fuzz: $name missing or symlink ($t)"; fail=1; continue; fi
  log="$OUT/$name.log"
  rc=0
  ( cd "$(dirname "$ROOT/$t")" && "$PY" "$(basename "$t")" --atheris -- -max_total_time="$SECS" -timeout="$UNIT_TIMEOUT" -artifact_prefix="$ARTIFACTS/${name}-" ) > "$log" 2>&1 || rc=$?
  chmod 0600 "$log" 2>/dev/null || true
  cap="$ARTIFACTS/${name}.cap.log"
  head -c 16777216 "$log" > "$cap"
  runs="$(grep -oE '^Done [0-9]+ runs' "$cap" | tail -1 || true)"
  if [ "$rc" -ne 0 ]; then
    fail=1; echo "python-fuzz: $name atheris FAILED (exit $rc)"; tail -n 15 "$cap"
  elif grep -q 'atheris requested but not installed' "$cap"; then
    fail=1; echo "python-fuzz: $name FAILED: fell back to the seeded loop (atheris not used)"
  elif [ -z "$runs" ]; then
    fail=1; echo "python-fuzz: $name FAILED: no 'Done N runs' line from atheris"; tail -n 15 "$cap"
  elif grep -qE 'ERROR: (AddressSanitizer|libFuzzer)|Traceback' "$cap"; then
    fail=1; echo "python-fuzz: $name FAILED: error in log"; tail -n 15 "$cap"
  else
    ok=$((ok+1)); echo "python-fuzz: $name atheris OK ($runs, ${SECS}s budget)"
  fi
done
echo "python-fuzz: atheris $ok/${#TARGETS[@]} targets OK; logs in testing/results/python-fuzz/"
if [ "$fail" -eq 0 ]; then echo "python-fuzz: OK"; exit 0; fi
echo "python-fuzz: FAILED"; exit 1
