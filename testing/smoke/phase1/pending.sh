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
set -u
cd "$(dirname "$0")/../../.." || exit 1
if [ "${1:-}" = nonroot ]; then
  log=""
  for d in $(ls -1d testing/results/2*/ 2>/dev/null | sort -r); do
    if [ -f "${d}boot.qemu.wine-7zip.log" ]; then log="${d}boot.qemu.wine-7zip.log"; break; fi
  done
  if [ -z "$log" ]; then echo "phase1 nonroot: SKIP no boot.qemu.wine-7zip log in testing/results yet"; exit 77; fi
  echo "phase1 nonroot: source $log"
  lines=$(tr -d '\r' < "$log" | grep -E '^(WCOS-WINE: )?PHASE1-NONROOT: ' | sed 's/^WCOS-WINE: //')
  if [ -z "$lines" ]; then
    echo "phase1 nonroot: SKIP pending feature: no PHASE1-NONROOT line in that log yet"
    exit 77
  fi
  echo "$lines"
  exit 0
fi
case "${1:-}" in
  scopes)   hook=compat/launcher/tests/two-scope-test.sh ;;
  firewall) hook=security/firewall/tests/boot-firewall-test.sh ;;
  *) echo "usage: $0 nonroot|scopes|firewall" >&2; exit 2 ;;
esac
if [ ! -x "$hook" ]; then
  echo "phase1 $1: SKIP pending feature: $hook not present yet"
  exit 77
fi
exec "$hook"
