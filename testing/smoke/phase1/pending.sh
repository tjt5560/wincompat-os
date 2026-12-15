#!/bin/sh
# SPDX-License-Identifier: MIT
# Phase 1 exit checks (docs/roadmap/PHASES.md, Testing M1 section 3a), written as SKIP-until-feature.
# Each check runs its owning team's hook script once that script exists; until then it exits 77
# (smoke.py SKIP) and says which hook it is waiting for. A hook must boot the guest itself and print
# the PHASE1-* lines that suite.toml expects. Hook paths are proposals until the owning team confirms.
#   nonroot   Kernel/Compat  kernel/boot/phase1-nonroot-test.sh    PHASE1-NONROOT: uid <n> PASS  (n != 0)
#   scopes    Compat         compat/launcher/tests/two-scope-test.sh PHASE1-SCOPES: 2 apps, 2 scopes PASS
#   firewall  Kernel/Security security/firewall/tests/boot-firewall-test.sh
#                                PHASE1-FIREWALL: inbound dropped PASS / PHASE1-FIREWALL: outbound ok PASS
set -u
cd "$(dirname "$0")/../../.." || exit 1
case "${1:-}" in
  nonroot)  hook=kernel/boot/phase1-nonroot-test.sh ;;
  scopes)   hook=compat/launcher/tests/two-scope-test.sh ;;
  firewall) hook=security/firewall/tests/boot-firewall-test.sh ;;
  *) echo "usage: $0 nonroot|scopes|firewall" >&2; exit 2 ;;
esac
if [ ! -x "$hook" ]; then
  echo "phase1 $1: SKIP pending feature: $hook not present yet"
  exit 77
fi
exec "$hook"
