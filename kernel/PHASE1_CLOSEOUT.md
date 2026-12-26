<!-- SPDX-License-Identifier: MPL-2.0 -->
# Phase 1 close-out: Reliable Guest Environment

Prepared by Kernel for the coordinator's sign-off, 2026-12-16. All times are ET. Results were
checked against git history, `testing/regression/`, saved run folders and `docs/JOURNAL.md`.
Differences are listed near the end.

## Roadmap status quoted (`docs/roadmap/PHASES.md`)

Current Status (as of 2026-12-15 21:00 ET):

> WCOS is in Phase 1 (Reliable Guest Environment), and all six of its exits now have recorded
> runs. Exits 2 to 5 are met in emulated QEMU, exit 1 is met under KVM on the test PC, and exit 6 is
> met on both machines. Phase 1 has not yet been formally closed, and Phase 2 is not yet marked as the
> current phase.

> All six exits have recorded runs. Formally closing Phase 1 is still to be confirmed. Owners: Kernel
> and Testing. (est. ~Dec 16, rough)

Phase 1 status line:

> **Status (2026-12-15 21:00 ET):** all six exits met. Exits 2, 3, 4 and 5 met in emulated QEMU; exit 1
> met under KVM on the test PC (kernel 10/10, wine-7zip 3/3 at 24/0, Testing 2c1b8db); exit 6 met on
> the box and on the test PC (test PC `smoke-all` 35 passed, 0 failed, 3 skipped at e155d27, Testing
> 6c5cd26). Formal close still to be confirmed.

## Summary

| Exit | Status | Where met | Main evidence |
|---|---|---|---|
| 1 | Met | Test PC, KVM | kernel 10/10, wine-7zip 3/3 at 24/0 (Testing 2c1b8db) |
| 2 | Met | Box, emulated (TCG); also test PC, KVM | `PHASE1-NONROOT: uid 1001 PASS` |
| 3 | Met | Box, emulated (TCG); also test PC, KVM | `phase1.boot-firewall` PASS |
| 4 | Met | Box, emulated (TCG); also test PC, KVM | `PHASE1-SCOPES: 2 apps, 2 scopes PASS` |
| 5 | Met | Box, emulated (TCG) only | A/B rollback bootcheck 10/0, watchdog 9/0 (Kernel fd20ab9) |
| 6 | Met | Both machines | test PC smoke-all 35/0/3 at e155d27; box `make smoke` 24/0/2 at e155d27 |

Exits 2 to 4 were first met in emulated QEMU on the box and also passed later under KVM on the
test PC (smoke-all rerun 3 at e155d27). Exit 5 has only emulated evidence.

## Exit 1: KVM repeat runs on the test PC

> 1. On the test PC under KVM, `boot.qemu.wcos-kernel` passes 10 of 10 consecutive boots, and
>    `boot.qemu.wine-7zip` passes 3 of 3 runs with the current expected summary.

**Met, test PC under KVM.** Record `testing/regression/RUN_20261215-phase1-minipc-kvm.md`
(Testing 2c1b8db, 2026-12-15 18:29 ET); source `549386a`; images `bzImage-wcos 84c3120e`,
`rootfs-wine.ext4 07526b5a`, `wcos-systemd.img 574684c1`.

- `boot.qemu.wcos-kernel`: first attempt 17:53:12 to 17:53:18 ET was 0/10
  (`PHASE1-SUMMARY kernel10: 0/10 passed`); runs took 0.03 to 0.05 s, so no boot ran. Rerun
  17:53:52 to 17:54:12 ET: **10/10 PASS**, each `boot-test: 5 passed, 0 failed`, exit 0,
  1.74 to 2.55 s. The record says the cause of the 0/10 (a missing host tool) is Kernel's account
  and cannot be confirmed from saved files.
- `boot.qemu.wine-7zip`, 18:02 to 18:04 ET: **3/3 PASS**, each `WCOS-WINE: summary 24 passed, 0 failed`,
  `PHASE1-NONROOT: uid 1001 PASS`, `accel=kvm`.
- Record: "Coordinator decision: **Exit 1 is met.**"
- Related, not in the exit wording: `boot.qemu.slot3-security.kvm` 3/3 PASS under KVM, 17:06 to
  17:08 ET (`testing/regression/RUN_20261215-1706-minipc-kvm-slot3.md`).

## Exit 2: non-root guest apps

> 2. The guest Wine checks run as a non-root user, shown by `id -u` not equal to 0 in the guest
>    log, and the full expected summary still passes.

**Met, emulated QEMU on the box.** Guest change Kernel e06ceb0 (00:45 ET). Run
`20261215-081157-box-0217`: `make smoke-all` at `10ea028`, `dirty: False`, TCG, 08:11:57 to
08:22:45 ET, 32 passed, 0 failed, 0 skipped. Record
`testing/regression/RUN_20261215-081157-box-0217.md` (9ce50d8, updated 1b15df4).
`phase1.nonroot.log` and `boot.qemu.wine-7zip.log` both show `PHASE1-NONROOT: uid 1001 PASS`;
the Wine log ends `WCOS-WINE: summary 24 passed, 0 failed`.

Also under KVM on the test PC: the exit 1 wine-7zip runs, and `phase1.nonroot` pass in rerun 3 at
e155d27 (git-ignored logs in `kernel/minipc/work/phase1-rerun3/smokeall/`).

## Exit 3: boot-time firewall

> 3. A boot-time firewall check passes in the guest: an unsolicited inbound connection is dropped,
>    an outbound connection succeeds, and the rules are loaded before networking is up
>    (Testing M1 section 3a, firewall row).

**Met, emulated QEMU on the box.** Test Security 67e5ae6; entry made strict by Testing 8a736cb.
Same run `20261215-081157-box-0217`. `phase1.boot-firewall.log`:

```
PHASE1-FIREWALL: inbound dropped PASS (inbound dropped PASS drop-counter 0->13 host-connections-accepted=0 loopback-listener=ok; host probes=6 connected=0)
PHASE1-FIREWALL: outbound ok PASS (tcp 10.0.2.2:46507 banner=ok; icmp=reply; dns=reply)
PHASE1-FIREWALL: summary 0 failed (logs in testing/results/phase1-boot-firewall-20261215-082151)
```

The boot printed `WCOS-BOOTCHECK: OK firewall=policy live=ok wcos.slice=active`. "Before
networking is up" rests on the unit ordering (kernel/M1_SPEC.md, exits 3/4) and that boot check;
the lines above show the drop and outbound result directly. Also under KVM: rerun 3 at e155d27,
`phase1.boot-firewall` pass, `inbound dropped PASS`, `outbound ok PASS`, `summary 0 failed`.

## Exit 4: two apps in separate scopes

> 4. A launcher isolation check shows two Windows apps running in separate scopes.

**Met, emulated QEMU on the box.** Test Compat a580c9d (04:24 ET, then "not yet guest-verified");
entry made strict by Testing 10ea028. Same run `20261215-081157-box-0217`,
`phase1.launcher-scopes.log`: `PHASE1-SCOPES: 2 apps, 2 scopes PASS`. Also under KVM: rerun 3
at e155d27, `phase1.launcher-scopes` pass with the same line.

## Exit 5: bless-boot and rollback

> 5. `systemd-bless-boot` marks a healthy boot good on the systemd image, recorded in a guest run.

**Met, emulated QEMU on the box only.** Kernel fd20ab9 (10:12 ET), commit message: "Test:
ab-rollback-test MODE=bootcheck: 10 passed, 0 failed; MODE=watchdog: 9 passed, 0 failed (TCG,
normal image sha unchanged)". Roadmap marked it met in b11f3fe (10:14 ET).

Smoke run `20261215-102333-box-42b5` (entries added in 78b401a, tag `ab-rollback`, not in fast
or slow), 10:23:33 to 10:28:49 ET, `accel=tcg`, 2 passed, 0 failed:

- `ab-rollback-test: 10 passed, 0 failed` (bootcheck, 123.45 s); `ab-rollback-test: 9 passed, 0 failed`
  (watchdog, 192.92 s)
- Guest, both modes: `WCOS-SELFTEST: boot-assessment entry=wcos-b.conf ... boot-complete=active bless=good`
  and `WCOS-AB: boot complete on entry wcos-b.conf`; slot A renamed `wcos-a+0-3.conf`.

Caveats: `summary.json` says `git: 7b47739`, `dirty: true`, 15 uncommitted files from other
teams. Between fd20ab9 and 7b47739 the only `kernel/systemd-image/` change is a comment
(cd1cd29). There is no tracked regression record; logs are in git-ignored
`testing/results/20261215-102333-box-42b5/` and `kernel/systemd-image/work/`.

## Exit 6: `make smoke` with 0 failed on both machines

> 6. `make smoke` passes with 0 failed on a clean tree, on both the box (TCG) and the test PC.

**Met on both machines, at e155d27.** Record
`testing/regression/RUN_20261215-1931-minipc-smokeall-root-rerun3.md` (Testing 6c5cd26, 19:40 ET).

Test PC, KVM, as root, run `20261215-193140-minipc-kvm-9bab`, 19:31:40 to 19:39:10 ET:

- `checkout: e155d27 (0 changed files)`; `summary.json` `dirty: false`
- `smoke: 35 passed, 0 failed, 3 skipped  -> testing/results/20261215-193140-minipc-kvm-9bab  [runner minipc-kvm, accel kvm]`
- `PHASE1-SUMMARY smokeall: rc=0 35 passed, 0 failed, 3 skipped, 0 timeout`
- Images `bzImage-wcos 84c3120e`, `rootfs-wine.ext4 07526b5a`, `wcos-systemd.img 574684c1`
- Skips: `shell.mockup.render` (Playwright), `compat.launcher-unit` (root), `testing.rust-check`
  (`SKIP: rust-check: no Rust crates found`)

Box, TCG, clean worktree, run `20261215-192439-box-1442`, 19:24:39 to 19:27:37 ET: `git: e155d27`,
`dirty: false`, tags `fast`, 24 passed, 0 failed, 2 skipped (missing `.venv-fuzz` and initramfs in
a fresh checkout). It ran no QEMU boot entries. The saved copy is outside `testing/results/`.
The earlier box `make smoke-all` at `10ea028` (run `20261215-081157-box-0217`, clean, TCG) was
32 passed, 0 failed, 0 skipped and included the boot entries.

Record: "The coordinator confirmed Exit 6 is met at `e155d27`." Earlier test PC smoke-all runs,
all not met: 17:54 ET 30/5/1/1, 18:04 ET 31/4/1/1, 18:37 ET 33/2/2, 18:58 ET 33/2/2.

## Known gaps and caveats carried into Phase 2

- **Exit 5** was never run under KVM, its smoke run was on a dirty tree, and the ab-rollback
  entries are not in `make smoke` or `make smoke-all`.
- **Rare TCG stall after a watchdog reset** during exit 5 work, root cause not found. fd20ab9 adds
  an optional stall watcher; it did not fire in the passing runs.
- **Test PC kernel lacks CONFIG_NFT_SOCKET.** Firewall tests probe and skip those checks with a
  reason (Security ea34187, 3b8f611); in rerun 3 `security.firewall-guest-build` was
  `45 passed, 0 failed, 1 skipped`.
- **Test PC smoke-all ran as root**, with the three skips above.
- **Rust check now required:** `testing.rust-check` since 0684dbe (20:01 ET). Kernel installed the
  Rust tools in the test PC's Linux environment; `make rust-check` passed there on a clean clone
  of 8c37668 (journal, Kernel, 20:04 ET). No later test PC smoke-all is recorded.
- **Smoke-all as a normal user on the test PC** is a Phase 2 item (`testing/M1_SPEC.md`, 2c1b8db).
- **Emulated vs KVM:** exits 2 to 4 also passed under KVM in rerun 3; exit 5 did not.
- **7-Zip launch scan** passed on image 8e5d43ab in emulation (18:24 ET, 8f20404) and under KVM
  (18:51 ET, first start 6.1 s, ae35e0e). Single runs; not a Phase 1 exit.

## Differences found while checking

1. The box run at e155d27 was called smoke-all; its `summary.json` has tags `["fast"]`, so it was
   `make smoke`. Counts 24/0/2 and `dirty: false` match.
2. Run `20261215-192439-box-1442` is not in `testing/results/`; a copy is kept elsewhere on the box.
3. PHASES.md lists exits 2 to 4 as met in emulated QEMU; rerun 3 logs show they also passed under
   KVM. This adds evidence.
4. The exit 5 smoke run was on a dirty tree.

All other anchors matched: exit 1 (10/10, 3/3 at 24/0, `PHASE1-NONROOT: uid 1001 PASS`, 2c1b8db),
exit 6 on the test PC (35/0/3, rc=0, accel kvm, images 84c3120e, 07526b5a, 574684c1, 6c5cd26), and
exit 5 counts (10/0, 9/0).

## Sign-off

Coordinator decision (Phase 1 closed / not closed), date and time (ET):

**Coordinator, 2026-12-16, Phase 1 closed.** (Signed 2026-12-16 20:45 EST; see decision note D-0038 in docs/decisions/.)

## Next steps / decisions needed

- Coordinator: sign off on the Phase 1 close, or say which exit needs more evidence.
- Coordinator: decide whether exit 5 needs a clean-tree rerun, or a KVM run, before or after sign-off.
- Testing: record the box clean-worktree run at e155d27 in `testing/regression/` if a tracked copy is wanted.
- Phase 2: test PC smoke-all as a normal user, and with the Rust check required.
