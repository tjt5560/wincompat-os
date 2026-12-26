# D-0038: Phase 1 closed
<!-- SPDX-License-Identifier: MPL-2.0 -->

- id: D-0038
- date: 2026-12-16
- owner: Coordinator
- status: accepted

## Decision
Phase 1 (Reliable Guest Environment) is **closed** on 2026-12-16: the Phase 1 exit criteria are met, with the Wine app running on the WCOS kernel in QEMU and CI green on the public mirror. Phase 2 (Core Compatibility Expansion) is now the current phase.

Carried over to Phase 2:
- A/B rollback (exit 5) under KVM, plus adding it to smoke.
- fwcheck under KVM on the test PC.
- Cutting the ~56 s Wine setup.
- The Compat hash-citation cleanup.

## Why
The Phase 1 close-out records all six exits as met (exit 1 under KVM on the test PC, exits 2 to 5 in emulated QEMU, exit 6 on both machines). Later on 2026-12-16, exit 5 was also rerun on a clean tree under KVM on the test PC (bootcheck 10/0, watchdog 9/0) and signed off by the Coordinator, and the slot-B rollback checks were added to `make smoke-all`. The carry-overs above are follow-ups that do not block the close. Status when Phase 1 closed: Compat's hash-citation cleanup landed on 2026-12-16 evening.

## Links
- [kernel/PHASE1_CLOSEOUT.md](../../kernel/PHASE1_CLOSEOUT.md), section "Sign-off"
- [PHASES.md](../roadmap/PHASES.md), Phase 1 exit criteria
- [ROADMAP.md](../ROADMAP.md), section "Phase 1 status in detail"
- [D-0029](D-0029-phase1-exit6-met.md), Phase 1 Exit 6 met
