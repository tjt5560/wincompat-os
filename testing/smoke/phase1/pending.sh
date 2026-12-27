#!/bin/sh
# SPDX-License-Identifier: MIT
# Phase 1 exit checks (docs/roadmap/PHASES.md, Testing M1 section 3a), written as SKIP-until-feature.
# Each check runs its owning team's hook script once that script exists; until then it exits 77
# (smoke.py SKIP) and says which hook it is waiting for. A hook must boot the guest itself and print
# the PHASE1-* lines that suite.toml expects. Hook paths are proposals until the owning team confirms.
#   nonroot   Kernel: no hook. The wine guest (boot.qemu.wine-7zip) prints PHASE1-NONROOT: uid <n> PASS|FAIL
#             as the user the checks run as; this check reads the newest wine-7zip log instead of booting
#             again. Run it in the same smoke run, after boot.qemu.wine-7zip (suite order does this).
#   scopes    Compat         compat/launcher/tests/two-scope-test.sh PHASE1-SCOPES: 2 apps, 2 scopes PASS
#   firewall  Kernel/Security security/firewall/tests/boot-firewall-test.sh
#                                PHASE1-FIREWALL: inbound dropped PASS / PHASE1-FIREWALL: outbound ok PASS
set -eu
IFS='
	'
umask 077

_scrub_pii() {
  _sed=""
  if command -v sed >/dev/null 2>&1; then _sed="$(command -v sed)"
  elif [ -x /usr/bin/sed ]; then _sed=/usr/bin/sed
  elif [ -x /bin/sed ]; then _sed=/bin/sed
  fi
  if [ -n "$_sed" ]; then
    _s='(/|\\|%2[Ff]|%5[Cc]|%252[Ff]|%255[Cc]|%25252[Ff]|%25255[Cc]|%[Uu]002[Ff]|%[Uu]005[Cc]|&#0*47;|&#0*92;|&#[Xx]0*2[Ff];|&#[Xx]0*5[Cc];|&sol;|&bsol;)'
    _r='([Rr]|%72|%52|%2572|%2552|%252572|%252552)[Oo][Oo][Tt]'
    printf '%s' "$1" | "$_sed" -E \
      -e "s~[A-Za-z]:${_s}+Users${_s}+[^/\\[:space:]\"'):%&]+~/<user-dir>~gI" \
      -e "s~${_s}(home|Users|run${_s}media|media|mnt)${_s}[^/\\[:space:]\"'):%&]+~/<user-dir>~gI" \
      -e "s~${_s}${_r}${_s}[^[:space:]\"'):]+~/<user-dir>~g" \
      -e "s~${_s}${_r}([^A-Za-z0-9_-]|\$)~/<user-dir>\\3~g"
  else
    printf '%s' "$1"
  fi
}

_die_usage() {
  echo "phase1: $(_scrub_pii "$1")" >&2
  exit 2
}

if [ "$#" -ne 1 ]; then
  _die_usage "usage: pending.sh nonroot|scopes|firewall"
fi

case "$1" in
  *[[:cntrl:]]*)
    _die_usage "argument contains control characters" ;;
esac

_p1_reject_unsafe_path() {
  _label="$1"
  _p="$2"
  if [ -z "$(printf '%s' "$_p" | tr -d '[:space:]')" ]; then
    _die_usage "$_label is empty or whitespace-only"
  fi
  _norm="$(printf '%s' "$_p" | tr '\\' '/')"
  _collapsed="$_norm"
  while :; do
    case "$_collapsed" in
      //*) _collapsed="/${_collapsed#//}" ;;
      *) break ;;
    esac
  done
  case "$_p" in
    ""|*[[:cntrl:]]*)
      _die_usage "$_label is empty or contains control characters" ;;
  esac
  case "$_norm" in
    ..|../*|*/..|*/../*)
      _die_usage "$_label refuses parent traversal: $_p" ;;
  esac
  case "$_collapsed" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      _die_usage "$_label refuses system path: $_p" ;;
  esac
  if [ -L "$_p" ] || [ -p "$_p" ] || [ -S "$_p" ] || [ -b "$_p" ] || [ -c "$_p" ]; then
    _die_usage "$_label refuses symlink or special file: $_p"
  fi
  _cur="$_p"
  while [ "$_cur" != "/" ] && [ "$_cur" != "." ] && [ -n "$_cur" ]; do
    if [ -L "$_cur" ] || [ -p "$_cur" ] || [ -S "$_cur" ] || [ -b "$_cur" ] || [ -c "$_cur" ]; then
      _die_usage "$_label refuses symlinked or special ancestor: $_cur"
    fi
    _cur="$(dirname "$_cur")"
  done
}

_p1_reject_unreadable_file() {
  _label="$1"
  _f="$2"
  if [ ! -f "$_f" ] || [ -L "$_f" ] || [ ! -r "$_f" ]; then
    _die_usage "$_label is unreadable or not a regular file: $_f"
  fi
  if command -v python3 >/dev/null 2>&1; then
    _mode_rc=0
    python3 - "$_f" <<'MODE_PY' || _mode_rc=$?
import os, stat, sys
try:
    st = os.lstat(sys.argv[1])
    if not stat.S_ISREG(st.st_mode):
        sys.exit(2)
    if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
        sys.exit(3)
except OSError:
    sys.exit(4)
MODE_PY
    if [ "$_mode_rc" -ne 0 ]; then
      _die_usage "$_label has no read permission bits or is inaccessible: $_f"
    fi
  fi
}

cd "$(dirname "$0")/../../.." || exit 1
if [ "$1" = "nonroot" ]; then
  results_dir="${PHASE1_RESULTS_DIR:-testing/results}"
  _p1_reject_unsafe_path "results dir" "$results_dir"
  log=""
  for d in $(ls -1d "$results_dir"/2*/ 2>/dev/null | sort -r || true); do
    _cand="${d}boot.qemu.wine-7zip.log"
    if [ -L "$_cand" ] || [ -p "$_cand" ] || [ -S "$_cand" ] || [ -b "$_cand" ] || [ -c "$_cand" ]; then
      _die_usage "log refuses symlink or special file: $_cand"
    fi
    if [ -f "$_cand" ]; then
      log="$_cand"
      break
    fi
  done
  if [ -z "$log" ]; then
    echo "phase1 nonroot: SKIP no boot.qemu.wine-7zip log in $(_scrub_pii "$results_dir") yet"
    exit 77
  fi
  _p1_reject_unsafe_path "log" "$log"
  _p1_reject_unreadable_file "log" "$log"
  echo "phase1 nonroot: source $(_scrub_pii "$log")"
  lines="$(head -c 16777216 "$log" | tr -d '\r' | grep -E -- '^(WCOS-WINE: )?PHASE1-NONROOT: ' | sed 's/^WCOS-WINE: //' || true)"
  if [ -z "$lines" ]; then
    echo "phase1 nonroot: SKIP pending feature: no PHASE1-NONROOT line in that log yet"
    exit 77
  fi
  echo "$lines"
  exit 0
fi
case "$1" in
  scopes)   hook="compat/launcher/tests/two-scope-test.sh" ;;
  firewall) hook="security/firewall/tests/boot-firewall-test.sh" ;;
  *) _die_usage "unknown check '$1' (expected nonroot|scopes|firewall)" ;;
esac
_p1_reject_unsafe_path "hook" "$hook"
if [ ! -f "$hook" ] || [ ! -r "$hook" ] || [ ! -x "$hook" ]; then
  echo "phase1 $1: SKIP pending feature: $hook not present yet"
  exit 77
fi
exec "$hook"
