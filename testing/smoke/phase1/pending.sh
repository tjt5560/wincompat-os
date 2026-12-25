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

if [ "$#" -ne 1 ]; then
  echo "usage: $0 nonroot|scopes|firewall" >&2
  exit 2
fi

_p1_reject_unsafe_path() {
  _label="$1"
  _p="$2"
  if [ -z "$(printf '%s' "$_p" | tr -d '[:space:]')" ]; then
    echo "phase1: $_label is empty or whitespace-only" >&2
    exit 2
  fi
  case "$_p" in
    ""|*[[:cntrl:]]*)
      echo "phase1: $_label is empty or contains control characters" >&2
      exit 2 ;;
    ..|../*|*/..|*/../*)
      echo "phase1: $_label refuses parent traversal: $_p" >&2
      exit 2 ;;
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "phase1: $_label refuses system path: $_p" >&2
      exit 2 ;;
  esac
  if [ -L "$_p" ] || [ -p "$_p" ] || [ -S "$_p" ] || [ -b "$_p" ] || [ -c "$_p" ]; then
    echo "phase1: $_label refuses symlink or special file: $_p" >&2
    exit 2
  fi
  _cur="$_p"
  while [ "$_cur" != "/" ] && [ "$_cur" != "." ] && [ -n "$_cur" ]; do
    if [ -L "$_cur" ] || [ -p "$_cur" ] || [ -S "$_cur" ] || [ -b "$_cur" ] || [ -c "$_cur" ]; then
      echo "phase1: $_label refuses symlinked or special ancestor: $_cur" >&2
      exit 2
    fi
    _cur="$(dirname "$_cur")"
  done
}

cd "$(dirname "$0")/../../.." || exit 1
if [ "$1" = "nonroot" ]; then
  log=""
  for d in $(ls -1d testing/results/2*/ 2>/dev/null | sort -r || true); do
    if [ -f "${d}boot.qemu.wine-7zip.log" ] && [ ! -L "${d}boot.qemu.wine-7zip.log" ]; then
      log="${d}boot.qemu.wine-7zip.log"
      break
    fi
  done
  if [ -z "$log" ]; then
    echo "phase1 nonroot: SKIP no boot.qemu.wine-7zip log in testing/results yet"
    exit 77
  fi
  _p1_reject_unsafe_path "log" "$log"
  echo "phase1 nonroot: source $log"
  lines="$(tr -d '\r' < "$log" | grep -E '^(WCOS-WINE: )?PHASE1-NONROOT: ' | sed 's/^WCOS-WINE: //' || true)"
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
  *) echo "usage: $0 nonroot|scopes|firewall" >&2; exit 2 ;;
esac
_p1_reject_unsafe_path "hook" "$hook"
if [ ! -f "$hook" ] || [ ! -x "$hook" ]; then
  echo "phase1 $1: SKIP pending feature: $hook not present yet"
  exit 77
fi
exec "$hook"
