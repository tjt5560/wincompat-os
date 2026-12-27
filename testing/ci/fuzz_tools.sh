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
_die_usage() {
  echo "fuzz-tools: $(_scrub_pii "$*")" >&2
  exit 2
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
  echo "fuzz-tools: usage: $0 [--check]" >&2; exit 2
fi
CHECK=0
case "${1:-}" in "") ;; --check) CHECK=1 ;; *) echo "fuzz-tools: usage: $0 [--check]" >&2; exit 2 ;; esac

VENV="${WCOS_FUZZ_VENV-$ROOT/.venv-fuzz}"
_reject_unsafe_path "WCOS_FUZZ_VENV" "$VENV"
if [ -e "$VENV" ] && [ ! -d "$VENV" ]; then
  _die_usage "WCOS_FUZZ_VENV exists and is not a directory: $VENV"
fi
PY="$VENV/bin/python"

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
  _reject_readonly_dir "WCOS_FUZZ_VENV" "$VENV"
  echo "fuzz-tools: creating $VENV"
  python3 -m venv "$VENV" || { echo "fuzz-tools: FAILED: python3 -m venv $VENV"; exit 1; }
  chmod 0700 "$VENV" 2>/dev/null || true
fi
if [ -e "$ROOT/.git" ] && command -v git >/dev/null 2>&1; then
  if ! git -C "$ROOT" check-ignore -q "$VENV/pyvenv.cfg" 2>/dev/null; then
    echo "fuzz-tools: note: $(_scrub_pii "$VENV") is not git-ignored"
  fi
fi
# Pinned versions (testing/ci/requirements-fuzz.txt): install any tool that is missing or at
# another version, so an old venv is brought to the pins instead of drifting with PyPI.
REQS="$HERE/requirements-fuzz.txt"
_reject_unsafe_path "requirements-fuzz.txt" "$REQS"
REQS_MODE="$(stat -c '%a' -- "$REQS" 2>/dev/null || echo 0)"
[ -f "$REQS" ] && [ ! -L "$REQS" ] && [ -r "$REQS" ] && (( (8#$REQS_MODE & 0444) != 0 )) || { echo "fuzz-tools: FAILED: $(_scrub_pii "$REQS") missing, unreadable, or unsafe" >&2; exit 1; }
req_bytes="$(wc -c < "$REQS" 2>/dev/null || echo 0)"
if [ "$req_bytes" -gt 1048576 ]; then
  echo "fuzz-tools: FAILED: $REQS exceeds 1 MiB" >&2; exit 1
fi
pinned() { head -c 1048576 "$REQS" | sed -nE "s/^$1==([^[:space:]#]+).*/\1/p" | head -1; }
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
