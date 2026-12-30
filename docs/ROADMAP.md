# WCOS roadmap
<!-- SPDX-License-Identifier: MPL-2.0 -->

> **This is a living document.** It is updated regularly as work lands and plans change.
> **Last updated: 2026-12-29 22:48 ET.**
> Every date in the "Now", "Next" and "Future" sections is a **rough estimate, not a promise**.
> Small teams move fast on some items and get stuck on others; estimates are revised in each update.
> For what the teams did day to day, in their own words, see the [team journal](JOURNAL.md).

WCOS (working name) is a new operating system that runs your Windows apps, respects your privacy,
and stays fast and quiet. It is built on a Linux kernel with a Wine-based compatibility layer, its
own original desktop and a built-in security suite. Our guiding principles are in
[PRODUCT_DIRECTION.md](PRODUCT_DIRECTION.md). The detailed phase plan, with every exit criterion, is
in [roadmap/PHASES.md](roadmap/PHASES.md).

## At a glance

| Phase | Name | Status (2026-12-29 22:48 ET) | Rough time range *(estimate)* |
|---|---|---|---|
| 0 | Foundations | **Done** (2026-12-14) | done |
| 1 | Reliable Guest Environment | **Closed**: all six exits met; Coordinator sign-off 2026-12-16 (decision note D-0038). | closed 2026-12-16 |
| 2 | Core Compatibility Expansion | **Closed 2026-12-22**: all five exits met and signed off ([PHASE2_SIGNOFF.md](roadmap/PHASE2_SIGNOFF.md)); 10/10 listed apps passed 3/3 consecutive runs on the same rebuilt preview image on both machines; 24/24 corpus apps pass on the test PC, 23/24 on the box (DB Browser crashes under emulation). | closed 2026-12-22 |
| 3 | Desktop Shell v1 | **Closed 2026-12-23**: all five exits met and signed off ([PHASE3_SIGNOFF.md](roadmap/PHASE3_SIGNOFF.md)); native Wayland GTK 4 shell (`wcos-shell`), Files, Compatibility Center, Security Status panel, and three original themes verified under KVM (`0` network packets). | closed 2026-12-23 |
| 4 | Security & Updates Hardening | **Closed 2026-12-23**: all seven exits met and signed off ([PHASE4_SIGNOFF.md](roadmap/PHASE4_SIGNOFF.md)); scanner, quarantine, nftables firewall, verified boot/A/B rollback, and offline security defaults verified. | closed 2026-12-23 |
| 5 | Installer & Dual-Boot Excellence | **Closed 2026-12-23**: all six exits met and signed off ([PHASE5_SIGNOFF.md](roadmap/PHASE5_SIGNOFF.md)); rebuilt 65.2 MiB UEFI hybrid Live ISO (`1d667e69bab20895…`), 3/3 KVM dual-boot + power-loss proofs, offline OOBE/install handoff, and Live-ISO security verification all PASS. | closed 2026-12-23 |
| 6 | Polish & Ecosystem | **Current** (3/4 exits verified, [PHASE6_SIGNOFF.md](roadmap/PHASE6_SIGNOFF.md), refreshed 2026-12-24): Exit 1 PASS (23/24 corpus apps published in `COMPATIBILITY_LIST.md`), Exit 2 PASS (recorded KVM public demo boot on refreshed 65.9 MiB Live ISO `3e35a5fb…` + 7/7 demo apps in 11.98 s), Exit 3 PASS (`CONTRIBUTING.md`, `LICENSES/MPL-2.0.txt`, 825/825 first-party SPDX = 100%, 125/125 vendored Rust crates checked); Exit 4 pending real outside-tester feedback. | active (Dec 2026) |
| 7 | Desktop Polish, Ecosystem & Broad Hardware Compatibility | **Verified (5/5 exits PASS, 2026-12-24; refreshed 2026-12-27, strict SPDX `1623/1623`)** ([PHASE7_PLAN.md](roadmap/PHASE7_PLAN.md), [PHASE7_SIGNOFF.md](roadmap/PHASE7_SIGNOFF.md)): 41/41 features (`P7-01`–`P7-41` across Tiers 1–3) + `P7-DRV` (10/10 bare-metal hardware/driver subsystems, 8 modular Kconfig fragments, `HARDWARE_DRIVER_MATRIX.md`) verified with `1162/1162` strict SPDX (`missing=0`), offline PII-scrubbed `wcos-system-check` diagnostics, and repo-wide strict v2 bare-metal parity suites (`791` suites in `testing/smoke/suite.toml`). | verified 2026-12-24 |
| 8+ | Research horizon | Not scheduled | late 2027 and beyond |

**Tester preview path** *(estimates)*:
1. **VM image preview** (a QEMU virtual machine image for technical testers): both `systemd` and
   `wine` preview images are rebuilt cleanly from one commit (`46f9ecf`), verified on both machines,
   and packaged with Linux and Windows PowerShell launchers, `--strict-release` preflight checks,
   and test-only image guards. Publishing `0.1.0-preview` is next. Est. release ~Jan 2 to Jan 6, 2027.
2. **Desktop preview** (a VM image that boots to the WCOS desktop): Phase 3 closed 2026-12-23;
   native GTK 4 Wayland desktop image verified under KVM. Ready alongside the USB preview.
3. **USB installer for outside testers** (try live, then install next to Windows): Phase 5 closed
   2026-12-23; refreshed 65.9 MiB UEFI hybrid Live ISO (`3e35a5fb…`) with 7-file `tester-bundle`,
   `wcos-safe.conf`, and offline `wcos-system-check` verified under KVM and awaiting recorded
   outside-tester trials. Est. ~Dec 2026 to Jan 2027.

How to read this page: an item is listed as **Completed** only when a commit and a recorded run (a
smoke result, a guest summary or a timed run) back it. "Emulated" means QEMU software emulation
(TCG) on the shared build machine; "KVM" means hardware virtualization on the test PC. Times are
America/Toronto (ET). Completion times come from the commit time, rounded to 10 minutes.

---

## Phase 1 status in detail (2026-12-15 21:00 ET; closed 2026-12-16, *Updated 2026-12-16 20:45 EST*)

Phase 1 goal: a guest that boots the same way every time, on the test PC under KVM and in
emulation, runs apps as a normal user, keeps apps apart and starts with the firewall defaults in
place. Exit criteria are in [PHASES.md](roadmap/PHASES.md#phase-1-reliable-guest-environment-closed).

| Exit | What it asks | Status | Evidence |
|---|---|---|---|
| 1 | Test PC under KVM: `boot.qemu.wcos-kernel` 10 of 10 consecutive boots, and `boot.qemu.wine-7zip` 3 of 3 runs with the current expected summary | **Met** (KVM) | `boot.qemu.wcos-kernel` 10 of 10 PASS on the rerun (1.74 to 2.55 s per boot, 17:53 to 17:54 ET); the first attempt was 0/10 before any boot ran; Kernel reports a tool was missing on the test PC, which the saved log does not show. `boot.qemu.wine-7zip` 3 of 3 PASS at `WCOS-WINE: summary 24 passed, 0 failed`, with `PHASE1-NONROOT: uid 1001 PASS` (18:02 to 18:04 ET). Recorded by Testing in 2c1b8db; the coordinator ruled exit 1 met. |
| 2 | Wine checks run as a non-root user | **Met** (emulated) | `PHASE1-NONROOT: uid 1001 PASS` in run 20261215-081157-box-0217 (Kernel e06ceb0) |
| 3 | Boot-time firewall: inbound dropped, outbound works, rules loaded before networking | **Met** (emulated) | `phase1.boot-firewall` PASS in the same run (Security 67e5ae6, Testing 8a736cb) |
| 4 | Two Windows apps run in separate scopes | **Met** (emulated) | `PHASE1-SCOPES: 2 apps, 2 scopes PASS` in the same run (Compat a580c9d, Testing 10ea028) |
| 5 | A healthy boot is marked good; a bad boot rolls back | **Met** (emulated) | A/B rollback test bootcheck mode 10/0 and watchdog mode 9/0 (Kernel fd20ab9, cd1cd29) |
| 6 | `make smoke` 0 failed on a clean tree, on the build machine and the test PC | **Met** (both machines) | Test PC under KVM: full `make smoke-all` on a clean tree at e155d27, 35 passed, 0 failed, 3 skipped, rc=0 (19:31 to 19:39 ET; Kernel 4416840, Testing 6c5cd26). The three skips are capability or design skips with stated reasons (shell mockup render: Playwright not installed; launcher unit test: needs a non-root user; Rust check: no Rust crates yet at that commit). Build machine: clean worktree at e155d27, `make smoke` 24 passed, 0 failed, 2 skipped (fresh-checkout skips). Earlier test PC runs were not clean: 31/4/1/1, then 33/2/2 twice. |

**Phase 1:** all six exits now have recorded runs, the last being exit 6 at ~19:40 ET. Closing
Phase 1 formally, and moving on to Phase 2 as the current phase, is still to be confirmed. Owners:
Kernel and Testing.

**Phase 1 closed (2026-12-16, *Updated 2026-12-16 20:45 EST*):** the Coordinator signed off the
Phase 1 close-out ([kernel/PHASE1_CLOSEOUT.md](../kernel/PHASE1_CLOSEOUT.md)): Phase 1 closed. On
2026-12-16, exit 5 was also rerun on a clean tree under KVM on the test PC (bootcheck 10/0,
watchdog 9/0) and signed off, and the slot-B rollback checks were added to `make smoke-all`.
Action 0.1 (systemd UEFI guest image and supervised-service restart within 2 s) is signed off:
`boot.qemu.systemd-image` passed 13/0 in three emulated runs on the build machine and in a KVM
rerun on the test PC. Phase 2 is now the current phase. Decision note:
[D-0038](decisions/D-0038-phase1-closed.md).

The KVM speed-up is real: the security image booted in about 26 s under KVM against about 87 s in
emulation, and the 7-Zip launcher test's first start took about 6 s under KVM against about a minute
in emulation.

---

## ✅ Completed

Grouped by phase, then by area. Each line: what it is, what verified it, and when (commit hash).

### Phase 0: Foundations (all done 2026-12-14)

**Kernel and boot**
- **WCOS kernel boots in a VM.** Our configured Linux 7.3.9 kernel and initramfs boot in QEMU and pass
  the start-up self-checks. Verified by `boot.qemu.wcos-kernel` PASS. (done ~2026-12-14 20:20 ET, 2e44de9)
- **Four virtual CPUs by default.** QEMU boots use 4 vCPUs and the boot test checks they all come
  online. Verified by `boot.qemu.wcos-kernel`. (done ~2026-12-14 21:10 ET, c70b590)
- **Security and reliability kernel options switched on** (file-access monitoring, BPF security
  hooks, nftables, Landlock sandboxing, Yama, integrity measurement, pstore and watchdog). Verified by the in-guest
  rerun recorded in f5a98e9 and the config check `kernel.config.fragment`. (done ~2026-12-14 21:30 ET, fd19ecf)
- **Kernel security-module list fixed and extended** (SafeSetID, pressure stall info, watchdog
  sysfs), with a config check that compares built options. (done ~2026-12-14 22:20 ET, d3d27f0)
- **systemd UEFI guest image** with supervised-service restart and crash capture (pstore). Verified by
  `boot.qemu.systemd-image` and `boot.qemu.pstore` PASS. (done ~2026-12-14 21:50 ET, 6d5dd8e)
- **Test PC runner with hardware virtualization.** A transfer bundle and runner for the test PC;
  first KVM boot passed 5/0 in about 1.0 s against about 4.1 s in emulation. (done ~2026-12-14 22:10 ET, c974fdd, 8bc534d)
- **Stale-module boot flake fixed.** The WCOS initramfs carries no stale modules and the boot test
  fails if stale-module messages reach the console. Verified by fast entries
  `kernel.initramfs.no-stale-ko` and `kernel.boot.initrd-line`. (done ~2026-12-14 22:50 ET, 0ccb0ff)

- **Opt-in GPU `systemd-sysext` preview packaging and ABI lockstep checks**: added manifest
  metadata, `--dry-run`, and kernel/ABI lockstep verification to `package-vm-preview.sh` and
  `verify-preview-release.sh` (`test_preview_gpu_sysext.py` 6/0, `test_package_vm_preview.sh` 55/0,
  `shellcheck` clean, fast kernel smoke 18/0/0).
  (done ~2026-12-21 16:40 ET, 277e845)
- **Forced dm-verity signature build guard, systemd advisory audit, security broker installer fix,
  and build-tool preflight checks**: added `kernel/config/check_verity_sig.py` (8/0 offline tests)
  so `build-kernel.sh` stops if a fragment's forced dm-verity signature option would be silently
  dropped; audited guest Debian `systemd` `257.13-1~deb13u1` and documented two low-severity local
  denial-of-service bugs as known issues in preview release notes (`test_package_vm_preview.sh`
  57/0); fixed the guest installer to copy all five modules imported by the current security
  broker; and updated `build-kernel.sh` and `build-image.sh` to report missing host tools upfront
  and rebuild damaged cached root folders (unit-tested; rebuilt guest images not yet booted).
  (done ~2026-12-21 22:20 to 22:30 ET, 94fdaaa, 2528a22, d163ff4, 6c92695, 1e38046)

**Compatibility**
- **Clean-room PE/COFF loader** with unit tests, sanitizers and a fuzz harness. Verified by
  `peloader.unit+asan+cli` PASS. (done ~2026-12-14 20:20 ET, 2e44de9; fuzz ~21:00 ET, 6437977)
- **Wine runs real Windows apps on the WCOS kernel.** Wine 10.0 runs 7-Zip 26.06 (compress and
  extract with matching SHA-256), the 7-Zip installer, cmd and reg; Notepad and Minesweeper open
  windows. Verified by the guest run in 2ba3510 and `boot.qemu.wine-7zip`. (done ~2026-12-14 21:10 ET, 2ba3510)
- **10-app pinned corpus** (7-Zip, PuTTY, plink, curl, SQLite, NASM, jq, ripgrep and more), each pinned
  by SHA-256. Verified: 10 of 10 apps pass, guest summary 15/0. (done ~2026-12-14 21:40 ET, b4d1fa8, 08b8c98)
- **Notepad++ works end to end**, the first real Windows GUI app: it opens, its text is read back, Save
  As works and it closes cleanly. Verified by `boot.qemu.wine-7zip` at
  `WCOS-WINE: summary 19 passed, 0 failed`. (done ~2026-12-14 23:30 ET, 3a5bd89, be99ea4)
- **App launcher prototype** (`wcos-run`, gate, threat model). Verified by `compat.launcher-unit`.
  (done ~2026-12-14 22:10 ET, 46562a5)

**Security**
- **Security suite M1 spec** (scanner, quarantine, firewall, Secure Boot plan). (done ~2026-12-14 20:40 ET, 0a36a80)
- **Fail-closed scanner inputs and crash-safe quarantine.** Corrupt rules or hash files stop the scan
  with an error. Verified by `security.scanner-proto`. (done ~2026-12-14 21:00 ET, 04c8210)
- **Bounded archive scanning** for zip, 7z and cab (depth, member, size, ratio and time limits).
  Verified by the archive tests in `security.scanner-proto`. (done ~2026-12-14 21:10 ET, 654f379)
- **Privilege-separated scan engine and broker skeleton** (sandboxed worker, seccomp deny list).
  (done ~2026-12-14 21:20 ET, 7e249f6)
- **Signed definition updates.** (done ~2026-12-14 21:40 ET, cd62c03)
- **Per-app firewall baseline** (nftables policy parser, ruleset generator, atomic apply and rollback).
  Verified in a running guest by `boot.qemu.fwcheck` 53 passed, 0 failed. (done ~2026-12-14 22:00 ET, fa85757; guest check ~23:20 ET, 24c7427)

- **Single-thread sandbox guard, `io_uring`/Landlock rules, security broker interface contract
  1.0 (draft), and engine load time correction**: updated `sandbox.py` so the scan worker refuses
  to start if more than one thread is present or thread count cannot be verified, added live host
  tests for `io_uring` denial and inherited/ring fds, documented `TSYNC`/`io_uring` rules in
  `docs/security/ENGINE_BROKER_IPC.md`, published the draft `org.wcos.Security1` contract in
  `docs/contracts/security-broker.md` with automated contract tests (verified on build machine; not
  yet re-run in guest), and corrected the misread 15 s engine load figure to report load time
  without the test delay.
  (done ~2026-12-21 22:20 to 22:30 ET, da68e75, cf84f00, 85b0378)

**Testing and tooling**
- **Smoke harness and CI scripts** (TOML suite, JUnit and JSON results; CI runs on GitHub Actions on
  the public mirror, triggered by the nightly public sync). CI has run there and failed twice on the
  `build-test` job; a fix landed in 6b6fa8d, and the new `rust` CI job runs there for the first time
  with the 2026-12-15 nightly push. (done ~2026-12-14 20:20 ET, 43083a9; CI host recorded ~19:10 ET, 42b857c)
- **Local CI mirror, change gate, TSan and libFuzzer jobs.** "Every change ships a test" gate with 19
  unit tests. (done ~2026-12-14 21:30 ET, 59fa3fd, bd73fc5, 88652f9, 50547ef)
- **Runner labels and log import** so test-PC runs are judged against the same suite. (done ~2026-12-14 21:50 ET, d214970, 7338e7b)
- **Flaky-test register.** (done ~2026-12-14 22:50 ET, 9196bc2)
- **Privacy lint** for tracked files, part of fast smoke as `repo.privacy-lint`. (done ~2026-12-14 23:20 ET, cd5d0e6, 3f69a3b)

**Docs, design and project**
- **Team specs, architecture and ADRs.** (done ~2026-12-14 20:20 ET, 29708b5)
- **Clean-room and IP guidelines.** (done ~2026-12-14 20:30 ET, 539d1fe)
- **Shell mockup**: taskbar on any of the four edges, removable Recommended, labelled buttons.
  Verified by `shell.mockup.render` against committed baselines. (done ~2026-12-14 21:00 ET, 74f6b21; baselines ~21:20 ET, 3f4fb6d)
- **Desktop themes and feel decided**: three original themes, Aurora, Glass Silk and Dusk Ridges.
  (done ~2026-12-14 22:30 ET, ecc31b2)
- **Official product direction and this public roadmap.** (done ~2026-12-14 22:40 ET, 3b03c63, 9ddc447)
- **MPL-2.0 licence and DCO contribution guide.** (done ~2026-12-14 23:20 ET, f7a8441)
- **Repository published** publicly after a privacy scrub of content and history (about 23:40 ET).
- **Owner decisions recorded** (11 decisions, ADR-0006). (done ~2026-12-14 23:40 ET, a2427f6)

### Phase 1: Reliable Guest Environment (2026-12-15)

**Kernel and boot**
- **Windows apps run as a normal user.** Guest Wine checks run as `wcos-app` (uid 1001). Verified by
  `phase1.nonroot` PASS (`PHASE1-NONROOT: uid 1001 PASS`). (done ~2026-12-15 00:50 ET, e06ceb0)
- **App slice, app account and fail-closed boot firewall in the systemd image.** (done ~2026-12-15 01:20 ET, 675b6bf; review fixes ~01:50 ET, e662ebd)
- **A/B kernel slots with boot assessment.** A healthy boot is marked good; a bad boot falls back.
  Verified by the A/B rollback test: bootcheck mode 10/0 and watchdog mode 9/0, emulated. One rare,
  unexplained stall after a watchdog reset is recovered automatically by the runner. (slots ~2026-12-15 01:20 ET, 521eabf; passing ~10:10 ET, fd20ab9)
- **Supervised-service restart measured to the millisecond** and held to 2 s. Verified by
  `boot.qemu.systemd-image` 13/0. (done ~2026-12-15 03:50 ET, 88a678c, 6d19313)
- **Wine-enabled systemd image variant** with the launcher, the scanner and a separate non-admin test
  user `wcos-user` (uid 1002). Verified by `kernel.systemd-image.wine-image-unit` 50/0 (host checks).
  (done ~2026-12-15 10:50 ET, 17adc74, f73ec4e; 50/0 ~16:50 ET, ce0d70d)
- **Security service restarts fast under KVM** on the test PC. Verified by
  `boot.qemu.slot3-security.kvm` 3 of 3 PASS (13/0 each), boots 25.65 to 25.77 s, broker restarts
  928 to 936 ms against 2000 ms. (done ~2026-12-15 17:10 ET, a6fc4eb, f6dfb69)

**Compatibility**
- **The first app list passes in emulation**: Notepad++, 7-Zip, PuTTY (and psftp), WinSCP and the
  SumatraPDF reader. Verified by `boot.qemu.wine-7zip` at `WCOS-WINE: summary 24 passed, 0 failed`,
  rerun in the 32/0 smoke-all run at 08:11 ET. Also passed 3 of 3 under KVM on the test PC at 24/0
  (18:02 to 18:04 ET, Testing 2c1b8db). (WinSCP and psftp checks
  ~2026-12-14 23:50 ET, ad31ba8; WinSCP close fix ~2026-12-15 02:00 ET, 1c08ea2; SumatraPDF 24/0 ~03:40 ET, c6e9306)
- **PE loader coverage report**: export directory, delay imports and TLS parsing, plus coverage output.
  (done ~2026-12-15 01:00 ET, 2754e80)
- **Launcher scan hook** (calls the security service before an app starts and blocks on any failure).
  Verified by host tests against a fake broker. (done ~2026-12-15 01:10 ET, cf177fd)
- **Two apps, two separate scopes.** Verified by `phase1.launcher-scopes` PASS
  (`PHASE1-SCOPES: 2 apps, 2 scopes PASS`). (done ~2026-12-15 08:10 ET, a580c9d, 10ea028)
- **Launch scan inside the app's own scope**, so the security service knows which app is asking.
  Stand-in guest run on image 574684c1 passed 13/0 (clean file launched, test sample blocked with exit
  126) in run launch-scan-20261215-164919. (scope ~2026-12-15 10:30 ET, 7baac10; stand-in pass ~16:50 ET, 9725eca)
- **Reproducible test-helper build.** Verified by `compat.wintext-repro`. (done ~2026-12-15 02:10 ET, e156c87, 6170e48)

**Security**
- **D-Bus security service** (`org.wcos.Security1`) with a systemd unit and bus activation. Verified by
  `dbus_broker`, `broker_unit` OK markers in `security.scanner-proto`. (done ~2026-12-15 01:00 ET, 481d7ac, 9e2d8e7)
- **Boot-time firewall defaults**: inbound dropped, outbound allowed, loaded before networking.
  Verified by `phase1.boot-firewall` PASS. (done ~2026-12-15 04:30 ET, 67e5ae6, 8a736cb)
- **The security service identifies the calling app** from its scope. (done ~2026-12-15 09:30 ET, c90219e; guest check ~10:20 ET, 7b47739)
- **The security service answers right away while its engine loads** ("not ready", never a wrong
  verdict). (done ~2026-12-15 10:40 ET, b4bec95)
- **Broker restart limits** of 2 s under KVM and 8 s in emulation. Emulated run 13/0 with a 3870 ms
  restart; KVM 3 of 3 as above. (done ~2026-12-15 10:50 ET, 5f65655; emulated ~11:00 ET, ff3a8a5)

**Testing and tooling**
- **Build artifact hashes recorded per run** for reproducibility. (done ~2026-12-15 00:30 ET, be72546)
- **Compatibility Center list generator skeleton.** (done ~2026-12-15 00:30 ET, 04a3cd3)
- **Full suite green on a clean tree:** `make smoke-all` 32 passed, 0 failed, 0 skipped, with a durable
  run record. (done ~2026-12-15 09:10 ET, 6abd752, 9ce50d8)
- **Fuzz tools available** (hypothesis, atheris) with a Python fuzz smoke entry. (done ~2026-12-15 09:20 ET, b00ce31)

**Docs, design and research**
- **Phased plan and future-structure goals.** (done ~2026-12-15 00:00 ET, bf4d35a; ~00:10 ET, a19fa86)
- **OS UX lessons research.** (done ~2026-12-15 00:00 ET, 8979e6c)
- **Agreed scan-hook interface** between Compat and Security. (done ~2026-12-15 00:10 ET, 6a68177)
- **App Compatibility Center design** (status tiers, graceful alternatives, "Try anyway").
  (done ~2026-12-15 12:00 ET, c233a47)
- **Proposed minimum hardware target** and **GPU support policy** (proposals, still to be validated).
  (done ~2026-12-15 13:50 ET, c72e6d1; ~16:40 ET, 4f9d244)
- **Testing references on Wine and Proton test setups.** (done ~2026-12-15 17:20 ET, 738b610)

**Test PC runs and Phase 1 exits (evening)**
- **Phase 1 exit 1 met under KVM on the test PC.** Kernel boots 10 of 10 and `boot.qemu.wine-7zip`
  3 of 3 at 24/0. (done ~2026-12-15 18:30 ET, 2c1b8db)
- **Smaller Wine image.** Debug info is stripped from Wine's Windows DLLs, which fixes the system disk
  filling up that made 7-Zip fail to start. (done ~2026-12-15 18:10 ET, a451c75)
- **PE loader page-0 fix.** A program asking to load below 64 KiB is moved elsewhere; found by the
  test PC run as the admin user. (done ~2026-12-15 18:30 ET, 8ae14ac)
- **7-Zip through the launch scan as a normal user passes**, in emulation and under KVM on the test
  PC: scanned in its own scope, packed and unpacked a test file, and the EICAR test file was blocked
  (exit 126). First start about 61 s in emulation and 6.1 s under KVM. One run each. (emulated
  ~2026-12-15 18:40 ET, 628a519, 8f20404; KVM ~18:50 ET, 1fc65db, ae35e0e)
- **Compatibility list shows the launcher path**, with separate emulated and KVM columns.
  (done ~2026-12-15 19:00 ET, 056f823, 9394b52)
- **Test PC setup fixes for the full suite**: PE loader, launcher, firewall and scanner tests made
  independent of the host, plus smoke expectations. (done ~2026-12-15 18:30 to 19:20 ET, 8ae14ac,
  973b7b1, ea34187, 3b8f611, 7c4f122)
- **Phase 1 exit 6 met on both machines.** Full `make smoke-all` on the test PC at e155d27:
  35 passed, 0 failed, 3 skipped, rc=0, KVM. (done ~2026-12-15 19:40 ET, 6c5cd26)
- **Public CI fix for the PE loader CLI test**, which had failed on the GitHub Actions runner.
  Not yet rerun on public CI. (done ~2026-12-15 19:10 ET, 6b6fa8d)

**Rust and security**
- **Signing design note**: signed boot images lock in the read-only system files, covering Wine and
  the scanner. Design only. (done ~2026-12-15 17:40 ET, 549386a)
- **Licence allow-list for third-party code.** (done ~2026-12-15 18:50 ET, 8b62a3c, 569d2a2)
- **Rust verifier design note** and a **stricter signed-definition format** in the Python verifier.
  (design ~2026-12-15 18:40 ET, a0bf8fd; format ~18:50 ET, d03c422)
- **Rust gates** (formatting, clippy, tests, cargo-deny licences, stable fuzz checks).
  (done ~2026-12-15 19:00 ET, c4a3e1a)
- **First Rust component: the `wcos-verify` signed definitions-bundle verifier.** Passes the Rust
  gates; parity with the Python verifier 206 of 206 cases, 0 differ. (done ~2026-12-15 19:50 ET, 8c37668)
- **Rust check is a required pass**, with a parity smoke entry and a g++ check in the CI `rust` job.
  (done ~2026-12-15 20:00 ET, 0684dbe)
- **Rust toolchain on the test PC**, verified: `make rust-check` passed there on a clean clone of
  8c37668, and parity agreed on all 206 cases. (done ~2026-12-15 20:00 ET, 210a729)
- **Privacy lint fixed for the vendored Rust sources**: narrow allow-list (dc5e26e), then rule IDs
  pinned and a regression test that plants fake secrets (7ad7180); the CI unit smoke entry no longer
  pins the test count (b4f4c14). (done ~2026-12-15 20:00 to 20:20 ET)

**Docs, design and research**
- **Open-source reference write-ups** from Kernel, Security, Testing and the Coordinator (OSTree,
  Proton, bubblewrap, ClamAV, YARA, KDE Plasma, Wine and Proton test setups).
  (done ~2026-12-15 17:20 ET, 738b610, 5cb9611, be377fd, b4a9eb1)
- **Shared team journal.** (done ~2026-12-15 18:20 ET, bf39029)
- **Differentiators research**: 35 ideas, top 5 picks. (done ~2026-12-15 19:00 ET, f4b3cc5)
- **Owner decisions on the optional local AI add-on**: separate optional package, off by default,
  installable only after a trust notice; installer "Recommended for this PC" step; friendly built-in
  assistant interface. (done ~2026-12-15 19:00 to 19:10 ET, c89745f, 5c9a91e, 834d62b)
- **Research on local AI models, runtimes, install tiers and assistant UI.**
  (done ~2026-12-15 19:30 ET, 1bbb975)
- **CI host recorded**: GitHub Actions on the public mirror. (done ~2026-12-15 19:10 ET, 42b857c, ffb0fc2)

### Phase 2: Core Compatibility Expansion (closed 2026-12-22)

**Kernel, boot and preview**
- **Pre-baked read-only Wine prefix template** in `rootfs-wine.ext4` (cuts per-boot Wine setup from
  ~59 s to ~2 s) and wired into `wcos-systemd-wine.img`. Verified by
  `kernel.boot.wine-prefix-template` and `kernel.systemd-image.wine-prefix-template`.
  (done ~2026-12-17 17:00 ET, 6758e87; systemd image ~19:00 ET, 9b971bc)
- **Zero-`sudo` prebuilt image runs** for A/B rollback and Wine boot tests. Verified by
  `kernel.systemd-image.nonroot-prebuilt`. (done ~2026-12-17 17:00 ET, 72a5cab)
- **Reproducible VM image preview packager, launchers and preflight verifier** (`kernel/preview/`):
  packages `systemd` and `wine` `.tar.zst` archives with non-root Linux and Windows PowerShell
  (`run-wcos-vm.ps1`) launchers; live-booted under Linux KVM and Windows WHPX (`9.2 s` wall time,
  `103.7 MiB` idle RAM) and verified by `verify-preview-release.sh` (24/0) and
  `kernel.preview.package-vm`. (done ~2026-12-17 18:20 to 20:00 ET, 49b60f1, 5c3a35a, 912dba6, 67bcd68, 2955888)
- **Hardware baseline measurement and comparison report** (`kernel/baseline/BASELINE_REPORT.md`):
  measured on box TCG and test PC KVM as non-root `wcos` — `systemd` boots in `2.343 s` with
  `110.9 MiB` idle RAM and `wine` boots in `2.411 s` with `130.9 MiB` idle RAM under KVM, both
  passing the `PHASES.md` gates. (done ~2026-12-17 18:20 to 19:50 ET, f74baba, fcbed56, 1f18105)
- **Zero-`sudo` power-loss crash-recovery test** (`power-loss-test.sh`): hardened against TCG stalls
  and the fast-KVM `bless-clean` race; verified 3/3 consecutive non-root KVM passes on the test PC
  (14/0 each, 9 s) and PASS on box TCG. (done ~2026-12-17 18:50 to 20:50 ET, f09be0c, 095e870, c124154)
- **Zero-`sudo` supervised-service SIGKILL and watchdog hang-recovery test**
  (`service-supervision-test.sh`): verifies `<= 2 s` restart across consecutive `SIGKILL`s and
  `Type=notify` `WatchdogSec=3s` `SIGSTOP` hang recovery; verified live on box TCG (13/0) and wired
  into `suite.toml`. (done ~2026-12-17 20:30 to 20:40 ET, fd15330, 15fe4c3, 178094c)
- **VM image preview release-cut tooling**: added `--strict-release` verification,
  `generate-release-notes.sh`, and `--from-git-ref` clean-worktree packaging to `kernel/preview/`
  (55/0 unit tests in `kernel.preview.package-vm`), and staged a sparse `zstd` transfer archive
  of `wcos-systemd-wine.img` (359 MB, SHA-256 verified) for the test PC.
  (done ~2026-12-18 16:50 to 17:00 ET, 33686cc, 8b3b082)
- **Headless `virtio-gpu`/DRM/evdev QEMU probe and GPU driver packaging design**: verified `DRM`,
  `DRM_VIRTIO_GPU`, and `VIRTIO_INPUT` live on `wcos-systemd.img` (11/0: `/dev/dri/card0`, 26 modes
  starting `1280x800`, 5 `evdev` nodes) with `virtio-gpu-test.sh` and 10 unit tests wired into
  `suite.toml`; authored `docs/kernel/GPU_DRIVER_PACKAGING.md` auditing real-hardware GPU kernel
  config gaps and prebuilt A/B `systemd-sysext` NVIDIA driver packaging.
  (done ~2026-12-18 17:10 to 17:20 ET, a182d96, 99ea713, 5824bae)
- **Hardware preflight and GPU-tier classifier (`wcos-hwcheck.py`)**: maps PCI display adapters to
  the tiers in `docs/kernel/GPU_DRIVER_PACKAGING.md` alongside CPU `x86-64-v2`, RAM, disk,
  UEFI/Secure Boot, TPM2, and `evdev` checks; verified by synthetic unit tests
  (`test_wcos_hwcheck.py`: 9/0) and a live zero-`sudo` QEMU TCG probe on `wcos-systemd.img`
  (`hwcheck-test.sh`: 7/0). (done ~2026-12-19 09:20 ET, e80ee66)
- **Real-hardware GPU Kconfig fragment and ABI-locked `systemd-sysext` scaffold**: added
  merge-ready `kernel/config/gpu-hardware.config` (`simpledrm`/`fbdev` built in,
  `nouveau`/`amdgpu`/`radeon`/`i915`/`xe` as modules; kernel rebuild not yet run) plus clean-room,
  zero-`sudo` packaging and verification tooling (`kernel/sysext/build-gpu-sysext.py`,
  `verify-gpu-sysext.py`, 7/0 unit tests) for optional `nvidia-open` and `nvidia-580` branches with
  A/B lockstep ABI checks and `WCOS Safe Graphics (nouveau)` fallback.
  (done ~2026-12-19 09:20 ET, b5c4c4f)
- **`wcos-hwcheck` guest boot service and opt-in real-hardware kernel/GPU-sysext build wiring**:
  installed `/usr/bin/wcos-hwcheck`, `/usr/libexec/wcos/wcos-hwcheck-boot`, and non-blocking
  `wcos-hwcheck.service` (atomically writes `/run/wcos/hwcheck.json` at boot; `test_wcos_hwcheck.py`
  12/0, `test_units.py` 55/0); added opt-in `--config-fragment`, `--with-modules`, and `--dry-run`
  to `kernel/boot/build-kernel.sh` (5/0 unit tests, `shellcheck` clean); and wired opt-in
  `--with-gpu-sysext` verification and `/var/lib/extensions/` staging into
  `kernel/systemd-image/build-image.sh` (7/0 zero-`sudo` unit tests; fast kernel smoke 16/0/0).
  (done ~2026-12-20 09:10 to 13:10 ET, 042be7c, 274ca09, 07b46d4)

**Compatibility**
- **App Compatibility Center skeleton and staleness test** (`gen_compat_center.py` generates
  `docs/compat/COMPATIBILITY_STATUS.md`, `--check` fails on drift). Verified by
  `compat.compat-center`. (done ~2026-12-17 16:50 ET, 7c6cb63)
- **3/3 consecutive `boot.qemu.wine-7zip` passes on both machines** on rebuilt rootfs `ccb315dc`:
  box TCG (3/3) and test PC non-root KVM (3/3). (done ~2026-12-17 17:20 ET, 909996e; test PC KVM ~18:30 ET, 8fa938c)
- **32-bit GUI and console coverage plus expanded 20-entry corpus (20/20 Works)**: verified 32-bit
  Notepad++ (`notepadpp-x86-8.9.9.1`), KeePassXC 2.7.12, WinDirStat 2.9.3, PeaZip 11.5.0 and
  Syncthing 2.2.0 in QEMU TCG; `7zip-7zr-26.06` covers 32-bit console and `notepadpp-x86-8.9.9.1`
  plus `winscp-portable-6.7.2` cover 32-bit GUI; upgraded `PE_COVERAGE_REPORT.md` (21/21 binaries,
  104 DLLs, 5,850 APIs) and tracked Wine 10.0 known gaps. (done ~2026-12-17 18:50 to 20:50 ET, 98ce9a4, d5ca2d1, 6364804, b268281, 7524219, c495573, ff9e356)
- **Launcher Wine prefix template copy** (`wcos-run-helper` copies the version-matched template with
  `0700` permissions and fallback) and `wcos-launch-scan` HUP-reload fix verified on box TCG.
  (done ~2026-12-17 18:40 ET, 69f753f; ~20:50 ET, 1fa7fd9)
- **Expanded 22-entry corpus (22/22 Works) with explicit per-app checks**: pinned and live-verified
  CPython 3.13.17 x64 embeddable (39/0) and DB Browser for SQLite 3.13.1 x86 Qt5 GUI (41/0, second
  redistributable 32-bit Windows GUI app); added explicit `checks = [...]` arrays to all
  `compat/apps/corpus.toml` entries enforced by `test_corpus.py`; PE coverage is now 23/23
  binaries, 108 DLLs, 8,941 APIs. (done ~2026-12-18 17:00 to 17:20 ET, 8c65a4f, 552d606, ee8069c)
- **Phase 3 Wine Wayland readiness audit and automated checker**
  (`docs/compat/WINE_WAYLAND_READINESS.md`, `compat/apps/wayland_readiness.py`, 27 unit tests):
  confirmed Debian Wine 10.0 in both images ships `winewayland.so/.drv` on `amd64` and `i386`
  with `VK_KHR_wayland_surface` compiled in, and mapped the exact P0/P1/P2 compositor and Mesa/EGL
  package gaps. (done ~2026-12-18 17:30 ET, fc19a09)
- **23rd corpus app — qView 7.1 (first Qt 6 GUI app, 23/23 Works)**: pinned the official 64-bit
  portable archive and 217-file manifest by SHA-256, wired window and clean `WM_CLOSE` checks into
  `wcos-wine-tests.sh`, and live-verified the full guest suite under QEMU TCG on `rootfs-wine.ext4`
  (`ccb315dc`) with 43 passed, 0 failed; PE coverage is now 24/24 binaries, 112 DLLs, 10,539 APIs.
  (done ~2026-12-20 09:10 ET, 4fe8b23)

**Security**
- **Firewall guest check (`boot.qemu.fwcheck`) verified under KVM on the test PC** (53/0 in 25.86 s,
  run `20261217-164353-minipc-kvm-642b`). (done ~2026-12-17 16:50 ET, b235756)
- **Scanner engine seccomp filter converted to a strict allow-list**, plus `broker.json` config fuzz
  target, Python and Rust key-rotation/rollback/expiry lifecycle tests, live seccomp and fail-closed
  fault tests, and bounded/logged exclusions with a fail-closed verdict cache.
  (done ~2026-12-17 17:00 to 19:30 ET, 70ea2e8, 67907f6, 44c3703, 99f3e02, 30d019f)
- **M2 behavioural rules v1, event-producer contract, AMSI D-Bus stub, offline signed definition
  bundle CLI, and Security Center UI v1 local status aggregator**, all verified with unit and
  end-to-end tests in `security.scanner-proto`.
  (done ~2026-12-17 19:40 to 20:50 ET, dae1d49, 76021fc, 92558d2, f1de958, 3bf5aea, fc9b93d, dc570cd, bb542cd)
- **M2 fuzz targets and post-activation crash-loop auto-rollback guard**: added deterministic
  Atheris-compatible fuzz targets for the event consumer, AMSI stub, and offline bundle (verified
  live with Atheris) and implemented `CrashLoopGuard` (`crash_rollback.py`, 4/4 unit/fault tests,
  fast security smoke 3/0/0) for automatic A/B definition rollback within 5 minutes of a
  post-activation crash loop. (done ~2026-12-18 16:50 to 17:20 ET, 027ef6d, 1ef2fbe)
- **Crash-loop auto-rollback wired into `wcos-secd` broker and Security Center status**:
  integrated `CrashLoopGuard` into `wcos_dbus.py` (rolls back `DefinitionStore` to the previous
  known-good A/B slot, clears the verdict cache, emits `DefinitionsChanged`, and restarts the
  engine on post-activation crash loops; clears probation after healthy scans past 300 s) and
  surfaced `crash_guard` status in `security_center_status.py`; verified with end-to-end
  integration tests (3/3 OK) and fast non-root security smoke (3/0/0).
  (done ~2026-12-19 09:20 ET, 9dfbddd)
- **AMSI crash-loop guard, M2 behavioural rules v1 broker wiring, and `wcos-secd` CLI/systemd
  integration**: wired `CrashLoopGuard` into `SecurityService._scan_amsi_fd_sync` for fail-closed
  A/B rollback on repeated AMSI engine crashes, wired `BehaviouralEvaluator` (`WCOS-BEH-001`..
  `003`) into `wcos_dbus.SecurityService` with D-Bus `ReportEvent`/`BehaviouralAlert` and
  symlink-safe JSONL alert logging (`test_behavioural_dbus_integration.py`: 4/0), added
  `CrashLoopGuard`/`BehaviouralEvaluator` config keys and `wcos_dbus.py serve` CLI flags with
  fail-fast validation and systemd unit documentation (`test_crash_rollback_integration.py`: 6/6),
  and hardened `netns_probe.py` on non-`*.slice` container cgroups (fast security smoke: 3/0/0).
  (done ~2026-12-20 09:20 to 13:10 ET, 03cb1c7, d9baba5, 3857ff0, dbb1ae9)

**Testing and tooling**
- **Test PC job queue (`testing/ci/pc_queue.py`) and rootless non-root `ci-local` 6/6 pass** as
  `wcos` (uid 1000) on the test PC (with persistent `vm.mmap_rnd_bits=28` for TSan), plus
  `summary.json` `uid`/`non_root` recording and `--require-non-root`.
  (done ~2026-12-17 16:50 to 20:20 ET, 4f617fd, 75d9b71, e33cd8e, 7e69da2, 781d903)
- **Offline smoke trend/flake report, Phase 2 automated exit check, and suite lint**:
  `make smoke-trend`, `make phase2-check` (8/8 PASS across 400+ runs), `expected_failure`
  (XFAIL/XPASS) support, and all 17 legacy pinned-count expects in `suite.toml` burned down to 0.
  (done ~2026-12-17 18:50 to 20:50 ET, 1d78b56, 0fc35ab, 25b2e23, 781d903, f1e292c, 3f386a5, 19b7ccf, c01f190)
- **Per-app Phase 2 exit checks, fuzz-target drift guard, and windowed flake reporting**: upgraded
  `trend_report.py --phase2-check` / `make phase2-check` to verify exits 2 and 3 per corpus app
  (10/10 PASS live: 15 corpus apps 3/3 on both machines, 32-bit GUI WinSCP and 32-bit console 7zr
  on both); wired Security's 3 new M2 fuzz targets into `python_fuzz.sh` (8/8 Atheris targets OK)
  with a CI drift-guard test (`test_python_fuzz_targets.py`); added `--window N` and
  `--fail-on-active-flaky` to `trend_report.py` separating active vs. resolved flakes; wired the
  `virtio-gpu` unit and QEMU probe into `suite.toml`.
  (done ~2026-12-18 17:00 to 17:20 ET, b329825, 32ddfaf, 4512e5e, 5824bae)
- **Green public GitHub Actions CI run (`50441496362`, 6/6 jobs passing), flake triage with
  `--since` filtering, and `compat.wayland-readiness` wired**: triaged all 7 active flakes (0 live
  regressions on HEAD; 0 active flakes since 2026-12-18 across 21 runs), added `--since YYYY-MM-DD`
  filtering to `trend_report.py` (+ 5 unit tests, 48/48 OK), and wired `compat.wayland-readiness`
  into `suite.toml` (62 suite entries, 0.12 s PASS).
  (done ~2026-12-19 09:20 ET, 66d655b, 4ccd553)
- **Hardware-readiness and kernel build/sysext tests wired into smoke suite (67 entries)**: wired
  `kernel.systemd-image.hwcheck-unit`, `kernel.sysext.gpu-unit`, `boot.qemu.hwcheck` (slow QEMU
  TCG probe, 21.30 s PASS), `kernel.boot.build-kernel-unit`, and
  `kernel.systemd-image.build-image-sysext-unit` into `testing/smoke/suite.toml` (`suite-lint:
  OK`), and updated `MissingCargoDeny` in `test_make_test_rust_optout.py` to tolerate additional
  missing Rust tools on minimal hosts.
  (done ~2026-12-20 09:10 to 13:10 ET, fc2cf6e, 5d36514)

- **Preview readiness tests, image-contents vs. manifest-commit verification, `gitleaks` PATH fix,
  test PC cutoff removal, and smoke suite expanded to 72 entries**: fixed `privacy_lint.py` to
  discover `gitleaks` on `PATH` and support `detect --no-git` (11/11 + 12/12 tests); synced all
  41 Security M2 sub-suite markers into `suite.toml` and added `test_preview_readiness.py` to
  `make test-ci`; removed the 21:15 ET test PC job cutoff (19 queue tests passing); added preview
  disk-image contents vs. manifest-commit verification and broker-install import check; and wired
  `kernel.preview.gpu-sysext-unit`, `kernel.config.check-verity-sig-unit`, and the security broker
  contract test into `suite.toml` (72 entries, `suite-lint: OK`).
  (done ~2026-12-21 16:40 to 22:40 ET, f1fb161, 6ab6903, 3f57f91, 2bed4ca, 6107283, 575814e, 91be065)

**Shell (early Phase 3 groundwork) and research**
- **ADR-0003 desktop toolkit spike rubric, prototypes, and headless harness**: finalized the
  100-point scoring rubric (`shell/spike/RUBRIC.md`) and added minimal taskbar + Start popup
  prototypes for GTK 4, Qt 6/QML, and iced alongside a headless `labwc` measurement harness and
  offline scoring tests (iced prototype not yet built; prototypes not yet measured).
  (done ~2026-12-21 22:40 ET, bf8cdd7, a0f33fa, a0a0dff)
- **First weekly research brief** published (`docs/research/`, 2026-12-21).
  (done ~2026-12-21 09:20 ET, 67b703f)

**Phase 2 close-out and sign-off (2026-12-22)**
- **FLAC 1.5.0 x64 added as the 24th corpus app**, with all 44 app checks passing in 3/3 boots on
  the test PC; DB Browser for SQLite's QEMU TCG crash was traced to an emulated AVX2 instruction
  fault (confirmed by AVX2-off runs and remains an open emulation issue).
  (done ~2026-12-22 00:20 to 05:10 ET, 0d3cb8d, d477434)
- **Clean preview images rebuilt and verified**: both `0.1.0-preview` disk images rebuilt from one
  clean commit (`46f9ecf`), verified on both machines, and guarded so preview packaging refuses any
  test-only desktop image.
  (done ~2026-12-22 03:20 to 04:30 ET)
- **Phase 2 signed off (Coordinator)**: all 10 listed sign-off apps passed 3/3 consecutive runs on
  the same rebuilt preview image on both machines (24/24 corpus apps pass on the test PC; 23/24 on
  the box); Compatibility Center status page shows both machines side by side. See
  [PHASE2_SIGNOFF.md](roadmap/PHASE2_SIGNOFF.md).
  (done ~2026-12-22 07:00 to 08:20 ET, f457565)

### Phase 3: Desktop Shell v1 (closed 2026-12-23)

**Desktop shell, Files, and test-only desktop image**
- **ADR-0003 toolkit spike completed and accepted**: iced prototype built and measured alongside
  GTK 4 and Qt 6/QML across all four screen edges; **GTK 4 from Rust** chosen for the native shell.
  (done ~2026-12-22 03:20 ET, ec04280, 9a08f8e)
- **First real Rust/GTK 4 taskbar (`wcos-shell`) and desktop session (`wcos-desktop-session`)**:
  four-edge taskbar, Start menu launching Windows apps via `wcos-open`, window closing from taskbar,
  theme switching, Security Status panel, graphical Compatibility Center, pinned taskbar app buttons
  (host tests green; release rebuild pending), restart-race fix, and `gtk4-layer-shell` link-order
  fix.
  (done ~2026-12-22 10:40 to 22:30 ET, ee20c78, ab14600, c4b853c, 350b1c5, fab94e0, d585a36)
- **First slices of `wcos-explorer` (Files)**: browsing, copy/move/delete/rename, sorting,
  Properties, in-folder search, clipboard, and drag-and-drop; release handoff binary staged,
  headless `labwc` zero-network smoke test passing, and `Win+E` + `wcos-explorer.desktop` wired
  into `install-desktop.sh` (live guest test pending image rebuild).
  (done ~2026-12-22 15:30 to 22:30 ET, 366a162, b52c7a4, 80e2030, 5f62acb, da9fa9c)
- **Test-only desktop image verified 4/4 in QEMU (`7b5e6e22`)**: `desktop_screenshot` PASS,
  `desktop_window` PASS (Notepad++ launched and driven from the taskbar 4/4), `shell_live` PASS
  (themes and scrolling at 39.6 fps under box software graphics), and `network_quiet` PASS (0
  packets across all quiet phases); hung-app detection (`wcos-hung.exe`) also verified live in a
  desktop guest boot.
  (done ~2026-12-22 19:20 to 22:30 ET, 48ce62f)

**Security, storage, updates, and testing**
- **Scanner and archive hardening**: hash list limit raised to 24 MiB, YARA `include` disabled,
  seven altered-archive bypasses fixed, hidden/SFX archive detection added, honest
  "packed/unscanned" status added, and engine load time benchmarked on synthetic 20k–50k rule sets
  (~3 s / ~10 s, mostly compile time).
  (done ~2026-12-22 00:30 to 08:30 ET, 2ae7b3b, 99bf08d)
- **DN-0005 scan-on-open gate and DN-0006 app-data partition**: `wcos_open_gate.py` (off by
  default) with late-mount marking and quarantine storage guard (128 MiB cap + 200 MiB free-space
  floor), real-installer scan-on-open test fixture, opt-in `WCOS_DATA=1` desktop image booting
  cleanly in QEMU with separate ext4 app-data partition (`8db6773f`), and Phase 4 Exit 5 PARTUUID
  rollback audit + host unit tests.
  (done ~2026-12-22 16:30 to 22:30 ET, 7a6ed0e, 107bdde, 2e04b57)
- **Signed definition updates and first Phase 4 guest harness runs on `7b5e6e22`**: definition
  download/verify/install/rollback flow and update `.path` units wired; Exit 3 passed 3/3 (7/7
  EICAR plain + archives, 4/4 synthetic, 369 shipped files with 0 false positives); Exits 1/2/4
  passed 5/7 (all Exit 1 fail-closed checks, Exit 2 scan hook, and Exit 4 unprivileged/seccomp
  worker proof passed; 2 harness checks failed on D-Bus status fields and CLI exit code); Exit 6
  needs guest `openssl` for test TLS cert generation.
  (done ~2026-12-22 15:20 to 22:30 ET, 4fea0be, 11a9d6b)
- **Fast clean-tree smoke suite expanded to 76/76 PASS**, registering the Phase 4 Exit 3 guest
  harness unit tests and `wcos-explorer` headless smoke test.
  (done ~2026-12-22 21:30 ET, 0d17ebf)

- **Phase 3 formally signed off (5/5 exits PASS on test PC KVM, [PHASE3_SIGNOFF.md](roadmap/PHASE3_SIGNOFF.md))**:
  native GTK 4 Wayland shell (`wcos-shell`), Files (`wcos-explorer`), Compatibility Center, Security
  Status panel, and three original themes (Aurora, Glass Silk, Dusk Ridges) verified under KVM with
  `0` network packets.
  (done ~2026-12-23 17:20 ET, 937250a, 5fae935)

### Phase 4: Security & Updates Hardening (closed 2026-12-23)

- **Phase 4 formally signed off (7/7 exits PASS, [PHASE4_SIGNOFF.md](roadmap/PHASE4_SIGNOFF.md))**:
  fail-closed scanner and quarantine, `wcos-secd` D-Bus broker, per-app nftables firewall,
  unprivileged/seccomp scan worker, verified boot and A/B PARTUUID rollback, DN-0006 app-data
  partition survival (3/3 guest PASS), anonymous signed definition updates, and offline security
  defaults (Exit 7 81/81 PASS) all verified.
  (done ~2026-12-23 09:00 ET, dcd30ec, e8c6fb4)

### Phase 5: Installer & Dual-Boot Excellence (closed 2026-12-23)

- **Phase 5 formally signed off (6/6 exits PASS, [PHASE5_SIGNOFF.md](roadmap/PHASE5_SIGNOFF.md))**:
  rebuilt UEFI hybrid Live ISO (`1d667e69bab20895…`, 65.2 MiB), 3/3 KVM dual-boot + power-loss
  recovery proofs, offline OOBE/install handoff, and Live-ISO security verification all passed.
  (done ~2026-12-23 19:40 ET, 5a1a924, 051e75a)

### Phase 6: Polish & Ecosystem (Exits 1–3 verified, 2026-12-23)

- **Phase 6 Exits 1–3 verified PASS ([PHASE6_SIGNOFF.md](roadmap/PHASE6_SIGNOFF.md))**: Exit 1
  (23/24 pinned corpus apps published in `COMPATIBILITY_LIST.md` with 17 graceful-alternative
  categories and verified PDF reader SumatraPDF), Exit 2 (recorded offline KVM demo boot on the
  refreshed 65.9 MiB UEFI hybrid Live ISO `867c2c0b…` with 7-file `tester-bundle`, booting in
  7.2 s and passing 7/7 demo apps in 11.9 s), and Exit 3 (`CONTRIBUTING.md`, `LICENSES/MPL-2.0.txt`,
  493/493 first-party SPDX = 100%, 125/125 vendored Rust crates passing OSI-permissive licence
  inventory).
  (done ~2026-12-23 20:10 to 22:40 ET, dc92c06, b32812e)
- **Constrained-RAM/older-hardware tuning, safe-mode boot, and recovery diagnostics**: tuned
  `vm.*` sysctls and pre-warmed Wine prefix cut 1 GiB / 4 GiB KVM boot by ~78–80% and Wine init
  by ~98–99%; added safe-mode/basic-graphics boot entry, non-destructive A/B rollback invariant
  tests, and plain-language recovery diagnostics with `0600` redacted USB capture.
  (done ~2026-12-23 21:50 to 22:40 ET, 962a6a5, b86a7cd, ccfbb75)
- **Desktop UX, accessibility, HiDPI, performance, and launcher preflight polish**: verified
  keyboard-only navigation + AT-SPI names, 150%/200% HiDPI across all 3 themes, cold-start/RSS/CPU
  budgets, graceful local state-file recovery banners, expanded Start search synonyms, single-home
  settings inventory, faulty community theme fallback, runtime/installer blocker preflight
  (`GAP-003`..`GAP-007`), and known-gap triage hints in `compat_cli.py`.
  (done ~2026-12-23 21:50 to 22:40 ET, d3a5540, 3e06abc, d2a0682, 9e896e6, 2be9afa)
- **Release security, secret-leak, and CI/AppDB/extension-points parity gates**: added offline
  secret/credential-leak pre-check (`secret_leak_audit.py`), fail-closed recovery & blocked-file
  explanation helpers, third-party redistribution & `privacy_lint.py` parity/unit tests, Phase 6
  CI parity, AppDB/trend parity, and public extension-points gates.
  (done ~2026-12-23 21:50 to 22:40 ET, 5d698ed, be6d9fd, 67d0d58, d7d414f, fba609b, 81a1089, 1d35bbf)

- **Phase 6 refreshed Live ISO & parity/contract coverage**: refreshed the 65.9 MiB UEFI hybrid
  Live ISO (`3e35a5fb…`, 6.99 s KVM boot, 7/7 demo apps in 11.98 s) and expanded host-only
  contract/parity coverage across Shell, Compat, Security, Kernel, Installer, and Testing
  ([PHASE6_SIGNOFF.md](roadmap/PHASE6_SIGNOFF.md)).
  (done ~2026-12-24 12:30 ET, 15c5c538)

### Phase 7: Desktop Polish, Ecosystem & Broad Hardware Compatibility (verified 2026-12-24)

- **Phase 7 5/5 exits verified PASS ([PHASE7_PLAN.md](roadmap/PHASE7_PLAN.md), [PHASE7_SIGNOFF.md](roadmap/PHASE7_SIGNOFF.md))**:
  all 41 features (`P7-01`–`P7-41`) verified across Tier 1 (11/11 everyday desktop polish and
  privacy indicators), Tier 2 (21/21 window management, per-app compatibility/graphics profiles,
  plain-language crash explanations, performance overlay, Files tabs/archives/batch rename,
  opt-in local-LAN nearby drop, archive scan hooks, and power/suspend), and Tier 3 (9/9 snippets,
  tags, controller mode, setup migration, and opt-in LAN-first phone link), with `825/825` strict
  SPDX coverage (`missing=0`).
  (done ~2026-12-24 16:10 ET, edd1e133, c12ebd8c; refreshed ~2026-12-24 22:30 ET, 4741f929, d59c3dbb)
- **Broad bare-metal hardware & driver compatibility track (`P7-DRV`)**: published
  `docs/kernel/HARDWARE_DRIVER_MATRIX.md` and 8 modular hardware Kconfig fragments covering all
  10 bare-metal subsystems (GPUs, Wi-Fi, Bluetooth, Ethernet, Storage/Buses, Audio, Input/Gaming,
  Webcams, driverless IPP/CUPS Printers, and ACPI/Power/Suspend), plus `--with-hardware-modules-dir`
  Live ISO packaging, offline `linux-firmware` staging, udev hotplug/gaming HID rules, and
  `wcos-hwcheck` / `wcos-hw-report` lockstep contract tests without regressing minimal QEMU boot.
  (done ~2026-12-24 18:40 ET, 81af4eeb, 0f94b07f, c0061577, 3d7a3e43)
- **Offline PII-scrubbed `wcos-system-check` diagnostics & Privacy & Trust confirmation popup**:
  added the unified offline `wcos-system-check` runner staged into the Live ISO, Security and
  Compat system-check modules with compressed IPv6/serial/home PII redaction and verifier, a
  fail-closed pre-run Privacy & Trust confirmation popup in the shell, and E2E integration
  contract tests.
  (done ~2026-12-24 21:50 ET, 145c9b02, c3d01528, 34a8a2a8, 1c22448c, 54cfac7f, 57e873c3)
- **Cross-team boundary-hardening & contract-test sweep**: hardened path, symlink,
  `/dev|/proc|/sys` traversal, and schema boundaries across Kernel, Installer, Compat, Security,
  Shell, and Testing (recovery, live-USB, dual-boot, demo proof, sharing, guest-session, sandbox,
  definitions, offline bundle, launch/search/OOBE/fsops, CLI/profiles, and Phase 6/7 CI gates),
  all registered in `testing/smoke/suite.toml`.
  (done ~2026-12-24 22:30 ET, b51dd7a3, 4741f929)
- **Repo-wide strict v2 bare-metal parity & fail-closed hardening sweep**: audited and hardened
  all five codebases for clean non-`.git` archive execution, `HOME=/nonexistent`, read-only Live
  USB (`ST_RDONLY`), FAT32/exFAT `ENOSYS`-tolerant permissions, repeated leading-slash virtual-fs
  normalization (`///proc`, `//dev`, `///sys`), symlink/traversal refusal, and unified
  POSIX+Windows user-profile PII scrubbing — reaching 100% strict v2 coverage across `compat/apps/`,
  `testing/`, and `kernel/systemd-image/` plus all 8 modular hardware Kconfig fragments (zero
  merge conflicts, MPL-2.0 SPDX headers added to `wcos.config` and `gpu-hardware.config`),
  `security/scanner-proto/`, and `shell/native/src/` (685/685 Rust tests, 619/619 shell contract
  tests, `791` suites in `testing/smoke/suite.toml`, and `1162/1162` strict SPDX `missing=0`).
  (done ~2026-12-25 22:30 ET, 48b08102, b6608470, 13df15de, b3bd12e8, 560d3b78)
- **Repo-wide fail-closed negative tests & user-path privacy scrubbing sweep**: every team added
  offline negative contract tests that check its scripts and tools refuse unsafe paths and fail
  closed, and widened privacy scrubbing so admin home paths (bare `/root`, including when followed
  by punctuation or a space, plus `file://localhost/root` and `file://localhost/home` links) are
  redacted in logs and reports while real paths such as `/rootfs` are kept. Shell also removed
  every direct array index and narrowing integer cast across its 60 Rust modules. Registered
  contract suites in `testing/smoke/suite.toml` grew from 791 to 1040, and the Phase 7 sign-off
  was refreshed (5/5 PASS, strict SPDX `1406/1406`, `missing=0`).
  (done ~2026-12-26 22:40 ET, 3bb842c2, fbb728ba, 2c9a134b, 219bcfc9)

- **Encoded-path privacy scrubbing and clean-checkout test fixes**: Kernel, Compat, Security and
  Shell extended their scrubbers to redact percent-encoded, double-encoded and backslash forms of
  admin and user home paths, and Compat, Security and Shell fixed their host-only smoke failures on
  a clean checkout so failures now propagate instead of being hidden. Kernel also made A/B updates
  require a verified NVIDIA driver for the new kernel before arming the inactive slot (synthetic
  host tests only; no guest boot). (done ~2026-12-27 06:10 ET, a5cfba00)
- **Release Gate #2 tooling (licence source offers)**: Security added an offline GPL/LGPL
  source-offer and dynamic-linking audit, a corresponding-source bundle manifest generator, and
  optional source bundle verification in the release preflight. The human source review is still
  open (see Now). (done ~2026-12-27 18:40 ET, 330779d3)
- **System Check hardware diagnostics and saved-report comparison**: Kernel added read-only,
  informational driver checks for USB, audio, webcams, input, display connectors, Bluetooth,
  network, storage, HID and other PCI devices, plus firmware inventory and kernel-log status
  (unavailable, disabled or truncated logs now give an overall warning), and comparison of these
  between saved reports. Shell shows them in System Check, including what changed between two
  reports. Verified with host-only contract and integration tests; not yet run on real hardware.
  (done ~2026-12-27 22:20 ET, d00cafc4, 5c340e7c, 0f6b29e8)
- **In-memory archive scanning for tar and compressed tar**: Security added bounded in-memory
  scanning of POSIX and GNU tar, gzip, xz and bzip2 files and archives, a strict read-only listing
  of compressed tar archives and scan-before-open extraction from them; Shell's Files can now
  browse and open compressed tar archives through the scan hook. Verified by host contract and
  integration tests. (done ~2026-12-27 22:30 ET, 9cbc48cf, 34534706, 0fadd9b6, 7c0d26c4)
- **PE loader: more Windows functions**: Compat added clean-room, fail-closed shims for parts of
  `shlwapi`, `msimg32`, `wininet`, `oleaut32`, GDI+, `uxtheme`, `dwmapi`, `imm32` and the
  remaining WinSCP and 7za imports, and replaced shims with working MSVCRT memory, string and
  allocation functions and KERNEL32 file time functions. Verified by host C tests in the diagnostic
  loader, not yet by running the apps. Registered contract suites in `testing/smoke/suite.toml`
  grew from 1040 to 1240, and the Phase 7 sign-off was refreshed (5/5 PASS, strict SPDX
  `1623/1623`). (done ~2026-12-27 22:30 ET, 6cbab1ac, 6458f88a, 9477afd2, b3198cd5)

### Recent work: 2026-12-27 evening to 2026-12-29

- **Files scans more archive types before opening or saving**: Security added scan-before-open
  listing and extraction for 7z and CAB archives and all-or-nothing extraction of several files;
  cancelled archive scans now stop promptly and leave nothing to open. Shell's Files browses,
  opens and saves copies from bzip2 tar, 7z and CAB archives, saves several selected files at once,
  and opens zip and tar archives in the extraction preview. Disposable guest runs opened clean files
  and blocked a test detection file, and a host check confirmed the zip and tar routing.
  (done ~2026-12-28 14:40 ET, 07bf665a, 616986d4, 22857e84, bc5e8890, b68b64a9, d37a2602, 5b4b4056)
- **Optional write-event monitoring with recovery**: Security added write-event output, limited log
  rotation, recovery after an interruption without duplicate alerts, and optional mapping of events
  to Wine apps; Shell's Security Center shows monitoring health. The first guest run found that lost
  events were not reported; after a fix, a guest run passed all 15 recovery checks. Off by default.
  (done ~2026-12-28 04:20 ET, f066dfe3, 45f2fc77, 5a98162a, 9dcfe7bd, b785be8b)
- **Optional hardware security and firewall diagnostics in System Check and Security Center**:
  Kernel, Security and Shell added read-only hardware security checks, a separate optional firewall
  collector, and views for both, plus temperature, power supply, firmware and additional PCI
  information in System Check. Unreadable boot information is shown as unknown instead of failing
  the whole check. Runs as the desktop user in disposable guests passed, as did the firewall guest
  checks. (done ~2026-12-28 11:00 ET, 2c0791da, 20f7cd9b, 53ad55b2, 80764637, 9194e09c)
- **Precompiled YARA rules verified in a guest**: Security implemented optional signed precompiled
  rule packs. A guest run passed all 10 checks, including falling back safely when a pack is
  tampered with or does not match. Off by default; full-size load time is still to be measured
  (see Next). (done ~2026-12-28 10:10 ET, 3ffff802, 42aa7ade)
- **Weekly research brief for 2026-12-28**: Wine 12 release candidates, Wayland fixes and graphics
  driver fixes ([weekly-2026-12-28.md](research/weekly-2026-12-28.md)).
  (done ~2026-12-28 09:30 ET, bcec1c2a)
- **Security Center reads combined status reliably**: Shell accepts the compiled rule pack status;
  Security changed crash-guard times to whole seconds and Kernel changed hardware-check sizes to
  whole MiB, so the shell's strict reader accepts them. Desktop images now include the optional pack
  helpers. Testing's combined check passes with no expected failures, and a host trace of Security
  Center and the zip preview showed only local connections.
  (done ~2026-12-29 19:30 ET, 49f6bd48, 30467f36, d437dadf, 40d5f1ed, 7822de0b, 467386b6)
- **7-Zip runs under our own PE loader**: Compat added the Windows functions 7-Zip needs, then
  fixed a crash and intermittent `.7z` corruption by correcting the loader's per-thread stack
  information. 7-Zip creates, lists, tests and extracts `.zip` and `.7z` files and the extracted
  files match. After the fix, Testing recorded 30/30 host decodes and 30/30 encodes, and a guest
  passed all 12 steps; this was the second guest run and the first with the fix. Two guest boots are
  a smoke result, not a stability run
  ([evidence](../testing/regression/RUN_20261229-7za-peloader-host-and-guest.md)).
  (done ~2026-12-29 21:40 ET, 90c5e532, 5e3b6cb5, 98c1dd0b, 52e2422e, 11a13f0a, e3647a4d)
- **Scan before running with our own PE loader**: Security added a check by SHA-256 and YARA that
  blocks a program when it finds a threat or cannot scan it, including data attached to the program
  and, with `--with-imports`, its neighbouring DLLs. Compat connected it to `wcos-peload --run` for
  builds configured with the scanner, with no switch to skip it. Host contracts passed, and CI is
  set up to fail if these tests skip; the new CI image step has not been confirmed by a CI run.
  Developer builds do not scan yet.
  (done ~2026-12-29 22:30 ET, a79447ce, 46c13231, ba19bc90, ad9590a9, 66d639b2)
- **Local scan service for DLLs loaded later**: Security added a service on a private local socket
  that blocks the DLL if the service is unavailable or gives a bad reply. Host contract passed; the
  loader does not call it yet. (done ~2026-12-29 22:20 ET, 8f0d0239)
- **Pinned Wine and a desktop image with graphics**: Kernel pinned Debian Wine `10.0~repack-6` and
  requires its Wayland driver, added the graphics packages to the desktop image build, and rebuilt
  the testing-only desktop image; one boot had no failed units.
  (done ~2026-12-29 21:30 ET, 1abbf0b8, 9e4452c5, 2b3c6ad5)
- **Notepad2 on the build host under Wine's Wayland driver**: Compat pinned Notepad2 as the first
  candidate for GUI apps; on the build host under headless labwc it opens, and a typed line saves
  exactly. The window buttons show letters because a symbol font is missing. Not yet run in a guest.
  (done ~2026-12-29 22:20 ET, 896aa17b, c7921433)
- **One-boot guest smoke runner**: Testing added an optional runner that boots one image once and
  runs every registered optional guest smoke check. Its contract tests and a dry run passed; it has
  not done a real guest boot yet. (done ~2026-12-29 22:30 ET, 5075ea84, 49b0d125)
- **Wine notepad in a guest under Wine's Wayland driver**: Kernel's optional guest smoke opened
  Wine's built-in notepad under headless labwc, typed a line, saved it and returned a screenshot.
  One run passed; this is a smoke result, not a stability run.
  (done ~2026-12-29 22:40 ET, 8bb3cb9c)

### Tried, not passing yet
- Nothing open. The earlier item, 7-Zip through the launch scan as a normal user, timed out in
  emulation at 16:58 ET and later passed in emulation and under KVM (see Completed).

---

## 🔨 Now / in progress *(estimates are rough)*
- **Windows GUI apps inside the guest under Wine's Wayland driver**: Wine's built-in notepad passed
  one guest run, and Notepad2 opens, types and saves on the build host. The remaining work is adding
  Notepad2 to the guest tests with window, text, save, Save As and close checks, repeating the runs,
  and fixing the missing symbol font for window buttons
  ([GUI_EDITOR_WINDOW_PATH.md](compat/GUI_EDITOR_WINDOW_PATH.md)).
  Owners: Compat, Kernel, Testing. (est. ~Jan 2, 2027)
- **Finish connecting the scan gate to our own PE loader**: scan DLLs that load while a program is
  running through the local scan service (they are not scanned until then), and test the pre-run
  scan in a guest. Enabling it in the guest image is still being decided.
  Owners: Compat, Security, Kernel. (est. ~Jan 1, 2027)
- **Phase 6 Polish & Ecosystem (3/4 exits verified; Exit 4 pending outside-tester feedback)**:
  Exits 1–3 are verified PASS ([PHASE6_SIGNOFF.md](roadmap/PHASE6_SIGNOFF.md), refreshed 2026-12-24)
  — 23/24 corpus apps published in `COMPATIBILITY_LIST.md`, recorded KVM public demo boot on the
  refreshed 65.9 MiB UEFI hybrid Live ISO (`3e35a5fb…`) + 7/7 demo apps in 11.98 s, and
  `CONTRIBUTING.md` + `LICENSES/MPL-2.0.txt` + 825/825 first-party SPDX coverage (100%) + 125/125
  vendored Rust crates checked. Active work is collecting recorded install-to-desktop feedback from
  real outside testers to close Exit 4; no outside feedback has been recorded yet.
  Owners: All teams. (est. ~Jan 2 to Jan 6, 2027)
- **Bare-metal hardware validation (`P7-DRV` & `wcos-system-check`)**: exercise the verified
  10-subsystem hardware/driver matrix, offline `linux-firmware` staging, and PII-scrubbed
  `wcos-system-check` diagnostics on real test hardware alongside outside-tester USB trials. System
  Check now covers most device classes and can compare saved reports. It runs as a normal desktop
  user in a guest; the next step is running it on the test PC.
  Owners: Kernel, Shell, Testing. (est. ~Jan 6, 2027)
- **Public release gates (tracked separately from preview USB testing)**: offline secret-leak
  pre-check (`secret_leak_audit.py`), 125-crate OSI-permissive licence inventory, and
  `privacy_lint.py` unit/parity gates are in place, and the Gate #2 offline GPL/LGPL source-offer
  audit and corresponding-source bundle tooling landed 2026-12-27. Security wrote a Secure Boot key
  runbook (no keys generated) and a packet for the human licence review (nothing approved), and
  scanned the full git history with its own offline tool: no real secrets found, only synthetic test
  data. Secure Boot release key provisioning, human
  GPL/LGPL corresponding-source review ([PHASE6_RELEASE_SECURITY_CHECKLIST.md](security/PHASE6_RELEASE_SECURITY_CHECKLIST.md)),
  and a full `gitleaks` git-history pass remain.
  Owners: Security, Coordinator. (est. ~Jan 5 to Jan 8, 2027)
- **Weekly research brief**, every Monday (first issue published 2026-12-21), with the two or three
  best opportunities or risks for WCOS. Owner: Coordinator. Next issue (est. ~Jan 4, 2027).

## ⏭️ Next *(estimates are rough)*
- **Run all guest smoke checks in one real boot**: run Testing's one-boot runner under QEMU, add
  the Wine notepad check to it, and repeat the 7-Zip and GUI checks several times.
  Owners: Testing, Kernel. (est. ~Dec 31, 2026)
- **Team workflow safeguards**: decisions notes, one-page design notes for cross-team work,
  versioned interface contracts (first draft `security-broker.md` 1.0 landed), automatic checks
  (lint before commit, right-commit guard, contradicting-docs check), small always-green changes,
  tried-and-dropped log, weekly review.
  (est. ~Jan 3, 2027)
- **Validate the minimum hardware target and GPU policy**: initial KVM and TCG boot, idle RAM, and
  disk baselines (`kernel/baseline/BASELINE_REPORT.md`) pass the `PHASES.md` gates; hardware
  preflight/GPU-tier classifier (`wcos-hwcheck.py`), real-hardware GPU Kconfig fragment
  (`kernel/config/gpu-hardware.config`), `wcos-hwcheck.service` guest unit, and opt-in
  `--config-fragment`/`--with-gpu-sysext` build flags are in place; kernel rebuild with
  real-hardware modules and real-hardware testing remain.
  Owners: Kernel, Testing, Compat. (est. ~Jan 8, 2027)
- **Full-size scan engine load time**: earlier synthetic benchmarks showed 20,000 rules
  + 180,000 hashes load in ~3 s and 50,000 rules in ~10 s (nearly all compile time). The guest check
  of precompiled YARA rules used only three rules; measure a full-size pack before considering
  turning precompiled packs on by default.
  Owner: Security. (est. ~Jan 7, 2027)
- **Try newer Wine and graphics drivers**: test the Wine 12.0 release candidate against the app list,
  check which Mesa version the images use, and add compositor tests for the Wayland problems noted in
  the [2026-12-28 research brief](research/weekly-2026-12-28.md). Keep the pinned Wine 10.0 for
  testers until a newer version passes the full app list.
  Owners: Compat, Testing, Kernel. (est. ~Jan 15, 2027)

## 🗓️ Later
- **Optional local AI add-on** *(design ready as research)*. A separate optional package, never in
  the base install, off by default, and installable only after the user acknowledges a trust notice.
  The installer offers a "Recommended for this PC" step with nothing pre-selected, and the assistant
  gets a built-in side panel. Code starts after the undo and per-app activity log picks, once the
  installer and shell work begins; an early version is targeted around beta. Includes a live USB
  trial where the AI model is off by default at boot. Research:
  [LOCAL_MODELS.md](research/LOCAL_MODELS.md). Open questions are listed under
  "Still being decided". (est. around beta)

- **Installer support for the new desktop graphics packages**: add the desktop graphics packages to
  the installer's package allow-list when installer work resumes.
  Owner: Kernel. (est. when installer work resumes)

---

## 🔭 Future: Phase 2 to Phase 6 and beyond

All time ranges below are **rough estimates**. Detailed exit criteria are in
[PHASES.md](roadmap/PHASES.md).

### Phase 2: Core Compatibility Expansion *(est. mid-Dec 2026 to early Jan 2027)*
- **Goal:** the everyday Windows apps in the decided order run reliably, 32-bit apps are confirmed,
  and users can see each app's status.
- **Deliverables:** the app list in order (Notepad++, 7-Zip, PuTTY, WinSCP, then a browser or PDF
  reader; SumatraPDF already passes in emulation); 32-bit support; a corpus of about 10
  redistributable apps pinned by SHA-256; PE loader API coverage; the App Compatibility Center
  skeleton (status tiers: works, works with issues, unstable, not working, not tested yet; and
  **Try anyway**, which always goes through the normal launch path and its security scan).
- **Exit criteria in plain words:** the full guest suite passes with no skips; 5 to 10 apps pass 3
  runs in a row on both machines; a 32-bit GUI app and a 32-bit console app pass; the
  compatibility list is generated from real results and a test fails if it is stale.
- **Depends on:** Phase 1 (repeat runs under KVM, non-root apps).
- **Main risks:** Wine first-run setup is slow without KVM; apps that need .NET or newer graphics
  APIs; app licences that do not allow redistribution in tests.

### Phase 3: Desktop Shell v1 *(est. Jan to Mar 2027)*
- **Goal:** a usable daily desktop that feels familiar and polished.
- **Deliverables:** taskbar on any screen edge with labelled buttons; Start menu with search at the
  top and no ads or "Recommended" clutter; window move, resize, minimize, maximize and snap; theme
  system with live previews of **Aurora, Glass Silk and Dusk Ridges**; basic file manager; 60 fps
  momentum scrolling; the Compatibility Center in the desktop (status labels in Start search, a
  quiet prompt after repeated crashes, the first graphical view).
- **Exit criteria in plain words:** the VM boots to a desktop with taskbar and Start menu; Notepad++
  opens, moves, minimizes and closes from the taskbar in a scripted run; themes switch without a
  restart; scrolling measures at or near 60 fps; the shell shows no ads and makes no network
  requests.
- **Depends on:** Phase 1; Phase 2 apps to launch; the shell-owner decision.
- **Main risks:** the shell has no dedicated team yet; GPU and compositor behaviour in VMs; keeping
  the desktop light on older hardware.
- **Tester milestone:** **desktop preview** VM image (est. ~Mar 2027).

### Phase 4: Security & Updates Hardening *(est. Feb to Apr 2027, overlapping Phase 3)*
- **Goal:** a quiet, trustworthy security model and safe updates.
- **Deliverables:** security service over D-Bus for the scanner, command line and UI; fail-closed
  scanning everywhere, including the Wine-side hook; YARA plus SHA-256 signatures (ClamAV stays a
  future option); an unprivileged, seccomp-sandboxed engine worker; real-time file protection; A/B
  updates with automatic rollback and signed definition updates; anonymous update checks that are
  on by default with an easy opt-out; a Security Center in Settings.
- **Exit criteria in plain words:** a scanner crash, broken rules or a lost connection always leave
  the file blocked; EICAR and all synthetic samples are detected with no false positives on the
  image's own files; the engine worker runs unprivileged; a corrupted update slot boots the good
  one automatically; update checks carry no personal data and stop after opt-out.
- **Depends on:** Phase 1 (systemd image, boot firewall, A/B groundwork).
- **Main risks:** engine start-up time once a full-size rule set is loaded (about 0.1 s with today's
  test rules); real-time scanning cost on older PCs;
  secure signing keys. Only EICAR and synthetic samples are used; a real malware lab needs explicit
  owner approval.

### Phase 5: Installer & Dual-Boot Excellence *(est. Apr to Jun 2027)*
- **Goal:** anyone can try WCOS live and install it next to Windows quickly and safely.
- **Deliverables:** live USB session; "Alongside Windows" install that leaves Windows bootable with
  an easy way back; first-boot setup with a local account by default, theme choice with live
  previews, every privacy option off and a neutral search choice; an A/B-ready disk layout.
- **Exit criteria in plain words:** a side-by-side install finishes in under 15 minutes; Windows
  still boots in every dual-boot test; install works with no network and no account; no search
  engine is preselected; power loss at any install step leaves the PC bootable; the default path
  takes at most 6 clicks and 5 screens.
- **Depends on:** Phase 3 (desktop, first-boot screens) and Phase 4 (signing, safe updates).
- **Main risks:** real-hardware variety (firmware, disks, BitLocker on the Windows side); Secure Boot
  signing.
- **Tester milestone:** **USB installer for outside testers** (est. ~mid 2027).

### Phase 6: Polish & Ecosystem *(est. Jun to Sep 2027)*
- **Goal:** ready for broader testing and feedback.
- **Deliverables:** at least 10 common apps green with a published compatibility list; performance
  tuning on older hardware; user and tester documentation; contribution paths for testers,
  reporters and theme makers; public demos; opt-in one-click compatibility reports that show
  exactly what is sent.
- **Exit criteria in plain words:** 10 or more apps green and published; a public demo build runs the
  demo apps in a recorded run; contribution guidelines with SPDX headers are in place; outside
  testers reach the desktop from the install guide without help.
- **Depends on:** Phases 2 to 5.
- **Main risks:** support load from outside testers; keeping the published list honest.

### Beyond Phase 6 *(late 2027 and later, not scheduled)*
- Structural polish from [FUTURE_STRUCTURE.md](roadmap/FUTURE_STRUCTURE.md): findability, recovery,
  consistency, progressive disclosure, contextual help, maintainability.
- Gaming and graphics: DirectX through Vulkan (DXVK and VKD3D-style translation), HDR, low latency.
- Broader apps: .NET and complex apps, hundreds of apps tested on every change, a public
  compatibility database from opt-in reports.
- One-click Windows-like or Clean layout, smart first-boot setup by intent, one app store for native
  and Windows apps, custom wallpapers and community themes.
- Stronger protection: ransomware-protected folders and exploit protection.
- Rust microkernel: research only. WCOS ships on Linux unless research proves a clear benefit.

---

## Cross-cutting plans

### Minimum hardware target *(proposal, still to be validated)*
64-bit x86 CPU from about 2012 or newer; 4 GB RAM minimum, 8 GB recommended; 64 GB storage; UEFI or
legacy BIOS. Secure Boot and TPM stay hardening features, not entry requirements. Kernel, Testing and
Compat will measure boot time, idle RAM and disk use before this is final.
Details: [PHASES.md](roadmap/PHASES.md#proposed-minimum-hardware-target).

### GPU policy *(proposal, still to be validated)*
- Every NVIDIA GPU boots to a usable desktop with the built-in open nouveau driver.
- NVIDIA's own driver is an optional package for supported generations (580.xx for Maxwell, Pascal
  and Volta; open kernel modules for Turing and newer), always the user's choice.
- A published, tested GPU list in tiers: **Full** (Vulkan and DXVK), **Desktop-only** (OpenGL desktop,
  Windows 3D apps use the slower WineD3D route) and **Unsupported**.
- The legacy 340.xx driver is not supported; those GPUs are Desktop-only.
Details: [PHASES.md](roadmap/PHASES.md#gpu-support-policy-proposal-2026-12-15-updated-2026-12-15-1640-et).

### App Compatibility Center
Users always know how well an app works before relying on it: five status tiers, a graceful
alternative when an app does not work, **Try anyway** through the normal scanned launch path, and
later opt-in one-click reporting. Skeleton in Phase 2, desktop UI in Phase 3, reporting loop in
Phase 6. Design: [COMPATIBILITY_CENTER.md](compat/COMPATIBILITY_CENTER.md).

### Themes
Three original themes ship: **Aurora**, **Glass Silk** and **Dusk Ridges**, switchable instantly with
live previews. Design: [DESKTOP_THEMES.md](design/DESKTOP_THEMES.md).

### App list
In order: **Notepad++, 7-Zip, PuTTY, WinSCP**, then **a browser or PDF reader** if feasible.
As of 2026-12-22 (Phase 2 sign-off), all 24 corpus entries pass on the test PC under KVM and 23/24
pass under QEMU emulation on the box (DB Browser for SQLite crashes under emulation), with all 10
listed sign-off apps passing 3 of 3 consecutively on the same rebuilt preview image on both
machines.

---

## Decisions (2026-12-14)
The project owner settled these on 2026-12-14. Details are in
[PRODUCT_DIRECTION.md](PRODUCT_DIRECTION.md#decisions-2026-12-14) and
[ADR-0006](adr/0006-owner-decisions-2026-12-14.md).

- **Scanner fail mode:** closed. If a scan fails, the file is blocked. Applies from M1 onward.
- **Security IPC:** D-Bus.
- **Scanning engine:** YARA for custom rules plus SHA-256 signatures. Full ClamAV integration is a
  future option.
- **Firewall defaults:** inbound denied, outbound allowed. A simple per-app prompt or rule screen
  comes later. Quiet when healthy.
- **Product name:** "WCOS" stays the working name; revisited before any major public marketing.
- **Next apps:** Notepad++, 7-Zip, PuTTY, WinSCP, then a simple browser or PDF reader if feasible.
  All five (with SumatraPDF as the PDF reader) pass in emulated tests as of 2026-12-15.
- **Malware testing:** no malware-lab budget for now. Only EICAR (generated at test time) and
  synthetic tests; a real malware lab needs explicit future approval.
- **Search provider:** neutral choice screen on first boot, no default engine forced.
- **Update checks:** anonymous, on by default, easy opt-out, no personal data.
- **A/B updates:** stay on the current timeline (not moved to M14 yet); revisited after installer
  basics are solid.
- **Funding:** open source and community, with optional future donations or sponsorships. No
  commercial plans at this stage.
- **Licence:** already decided earlier on 2026-12-14: MPL-2.0 with DCO sign-off.

## Still being decided
- **Optional local AI add-on: data partition location.**
- **Optional local AI add-on: top-tier model choice.**
- **Optional local AI add-on: how add-on files get onto a trial stick.**

- **Our own PE loader: whether to turn the pre-run scan on in the guest image.** It is connected
  for builds configured with the scanner; developer builds do not scan yet.

## Changelog
- **2026-12-29 22:48 ET:**
  - **7-Zip works under our own loader**: Compat added the Windows functions 7-Zip needs and fixed the crash and intermittent corruption when reading .7z files. Testing then recorded 30 clean host runs out of 30, and a second guest run passed.
  - **Scanning before running**: Security added checks that block unsafe or unscannable Windows programs, and Compat connected them to builds of our loader that are configured to use the scanner. DLLs loaded while a program is running are not scanned yet.
  - **First Windows GUI apps under Wine's Wayland driver**: Kernel added pinned Wine and graphics to a rebuilt test desktop image. Notepad2 opens, types and saves on the build host, and Wine's notepad passed one guest run.
  - **More archive and security features**: Files now scans 7z and CAB archives before opening or saving files, and optional monitoring, firewall, hardware and scan-rule status checks were added. Phase 6 is still waiting for outside-tester feedback.
- **2026-12-27 22:42 ET:**
  - **System Check sees much more hardware**: Kernel and Shell added read-only driver checks for most device classes (USB, audio, webcams, input, displays, Bluetooth, network, storage, HID, other PCI), firmware and kernel-log status, and side-by-side comparison of saved reports. These pass host tests but have not run on real hardware yet.
  - **Safer archives**: Security now scans tar, gzip, xz and bzip2 archives in memory, and Shell's Files can browse and open compressed tar archives only through that scan.
  - **PE loader and release gates**: Compat added many fail-closed Windows function shims and its first working MSVCRT and KERNEL32 file time functions; Security added offline Gate #2 licence source-offer tooling (human review still open).
  - **More checks**: registered contract suites grew from 1040 to 1240 and Phase 7 stays 5/5 PASS. Phase 6 Exit 4 still waits on real outside-tester feedback, so the preview estimate moved to ~Dec 29 to Jan 2.
- **2026-12-26 22:49 ET:**
  - **Fail-closed negative tests everywhere**: Kernel, Compat, Security, Shell, and Testing added offline negative contract tests so scripts and tools refuse unsafe paths instead of carrying on; Shell also reached zero direct array indexes and zero narrowing casts in its Rust code.
  - **Tighter privacy scrubbing**: admin home paths (`/root` followed by punctuation or a space, and `file://localhost/root` / `file://localhost/home` links) are now redacted across all teams' scrubbers, while `/rootfs` is kept as is.
  - **More checks**: registered contract suites grew from 791 to 1040 and the Phase 7 sign-off was refreshed (still 5/5 PASS). Phase 6 Exit 4 still waits on real outside-tester feedback, and the preview release estimate moved to ~Dec 28 to 31.
- **2026-12-25 22:48 ET:**
  - **Repo-wide strict v2 bare-metal parity sweep**: Kernel, Compat, Security, Shell, and Testing hardened scripts, Python tools, C helpers, and native Rust shell modules for clean non-`.git` archive runs, read-only Live USBs (`ST_RDONLY`), FAT32/exFAT `ENOSYS` permissions, repeated leading-slash virtual-fs normalization, traversal/symlink refusal, and unified POSIX+Windows user-profile PII scrubbing — reaching 100% strict v2 coverage across `compat/apps/`, `testing/`, and `kernel/systemd-image/`.
  - **Kconfig integrity & SPDX parity**: audited `wcos.config`, `gpu-hardware.config`, and all 8 `kernel/config/hardware/*.config` fragments with zero Kconfig merge conflicts, added missing MPL-2.0 SPDX headers to `wcos.config` and `gpu-hardware.config`, and verified Phase 7 exits 5/5 PASS with `1162/1162` strict SPDX coverage (`missing=0`).
  - **Test suite expansion & Phase 6 Exit 4 readiness**: grew `testing/smoke/suite.toml` to `791` registered contract suites (with 685/685 Rust tests and 619/619 shell contract tests passing) and hardened Phase 6 Exit 4 offline tester-feedback, demo plan, and corpus coverage tooling; Phase 6 Exit 4 stays open pending recorded feedback from real outside testers.
- **2026-12-24 22:45 ET:**
  - **Phase 7 verified PASS (5/5 exits)**: completed and verified all 41 features (`P7-01`–`P7-41` across Tiers 1–3) plus the `P7-DRV` 10-subsystem bare-metal hardware/driver track (8 modular Kconfig fragments, `HARDWARE_DRIVER_MATRIX.md`, offline `linux-firmware` staging, and Live ISO hardware-module packaging) with `825/825` strict SPDX coverage (`missing=0`; [PHASE7_SIGNOFF.md](roadmap/PHASE7_SIGNOFF.md)).
  - **Offline `wcos-system-check` diagnostics & Privacy & Trust popup**: landed the unified offline PII-scrubbed diagnostic runner staged into the Live ISO, Security and Compat check modules, a fail-closed pre-run Privacy & Trust confirmation popup in the shell, and E2E integration tests.
  - **Cross-team boundary-hardening sweep**: hardened path, symlink, traversal, and schema boundaries across Kernel, Installer, Compat, Security, Shell, and Testing and registered the contract suites in `testing/smoke/suite.toml`.
  - **Phase 6 refreshed**: updated `PHASE6_SIGNOFF.md` against the refreshed 65.9 MiB UEFI hybrid Live ISO (`3e35a5fb…`, 6.99 s KVM boot, 7/7 demo apps in 11.98 s); Exit 4 stays open pending recorded feedback from real outside testers.
- **2026-12-23 22:45 ET:**
  - Closed and signed off Phases 3, 4, and 5 ([PHASE3_SIGNOFF.md](roadmap/PHASE3_SIGNOFF.md),
    [PHASE4_SIGNOFF.md](roadmap/PHASE4_SIGNOFF.md), [PHASE5_SIGNOFF.md](roadmap/PHASE5_SIGNOFF.md)):
    native GTK 4 Wayland desktop shell, full security/scanner/firewall/verified-boot/A/B-rollback
    hardening, and the UEFI hybrid Live ISO with 3/3 KVM dual-boot and power-loss proofs.
  - Verified Phase 6 Exits 1–3 PASS ([PHASE6_SIGNOFF.md](roadmap/PHASE6_SIGNOFF.md)): 23/24 corpus
    apps published, recorded offline KVM demo boot on the refreshed 65.9 MiB Live ISO (`867c2c0b…`,
    7/7 demo apps in 11.9 s, 7-file `tester-bundle`), and 493/493 first-party SPDX coverage (100%)
    plus 125/125 vendored Rust crates checked; Exit 4 stays fail-closed pending real outside-tester
    feedback.
  - Landed Phase 6 polish and resilience across all teams: constrained-RAM/older-hardware tuning
    (1 GiB and 4 GiB KVM boot and Wine init cut ~78–99%), safe-mode/basic-graphics boot &
    non-destructive A/B rollback invariant tests, plain-language recovery diagnostics, shell
    HiDPI/keyboard-a11y/perf-budget/state-recovery/search-synonym/theme-fallback tests, and
    runtime-blocker preflight (`GAP-003`..`GAP-007`).
  - Added release and CI verification gates: offline secret/credential-leak pre-check
    (`secret_leak_audit.py`), fail-closed recovery & blocked-file explanation helpers, third-party
    redistribution & `privacy_lint.py` parity/unit tests, Phase 6 CI parity, AppDB/trend parity,
    and public extension-points gates.
- **2026-12-22 22:45 ET:**
  - Closed and signed off Phase 2: added FLAC 1.5.0 as the 24th corpus app, rebuilt both
    `0.1.0-preview` images cleanly from one commit, and passed 3/3 consecutive sign-off runs for all
    10 listed apps on both machines (24/24 pass on the test PC; 23/24 on the box with DB Browser
    traced to an emulated AVX2 fault).
  - Completed and accepted ADR-0003 selecting GTK 4 from Rust for the native shell, built the first
    real taskbar (`wcos-shell`), `wcos-explorer` (Files), graphical Compatibility Center, and
    Security Status panel, and passed 4/4 Phase 3 desktop checks in QEMU on image `7b5e6e22`
    (including Notepad++ from the taskbar and 0-packet `network_quiet`).
  - Hardened the scanner and storage layer (24 MiB hash limit, 7 altered-archive fixes, hidden/SFX
    detection, DN-0005 scan-on-open gate + quarantine cap, opt-in DN-0006 `WCOS_DATA=1` ext4
    app-data partition image, signed definition updates, and Exit 5 PARTUUID rollback audit).
  - Ran the first Phase 4 guest harnesses on `7b5e6e22` (Exit 3 passed 3/3 with 0 false positives on
    369 shipped files; Exits 1/2/4 passed 5/7; Exit 6 needs guest `openssl` for test cert) and
    expanded the fast clean-tree smoke suite to 76/76 PASS.
- **2026-12-21 22:45 ET:**
  - Hardened the `0.1.0-preview` release pipeline: added GPU `systemd-sysext` manifest and ABI
    lockstep checks, forced dm-verity signature build guards, host-tool and root-folder preflight
    checks, image-contents vs. manifest-commit verification, and a fix for five missing security
    broker modules in the guest installer; clean image rebuild is next before cutting the release.
  - Hardened the scanner sandbox to fail closed when multi-threaded, documented `TSYNC`/`io_uring`
    rules, published the draft `org.wcos.Security1` interface contract with automated tests, listed
    two low-severity Debian `systemd` bugs in preview release notes, and corrected the misread 15 s
    engine load time figure.
  - Kicked off the ADR-0003 desktop toolkit spike with a finalized 100-point rubric, GTK 4,
    Qt 6/QML, and iced prototypes, and a headless `labwc` measurement harness (measurements pending).
  - Expanded the smoke suite to 72 entries (`suite-lint: OK`), fixed `gitleaks` PATH discovery,
    removed the 21:15 ET test PC job cutoff, published the first weekly research brief, and rolled
    remaining Dec 21–23 estimates to Dec 22–24.
- **2026-12-20 22:45 ET:**
  - Expanded the verified Windows app corpus to 23/23 Works with qView 7.1 (first Qt 6 GUI app on
    Wine 10.0, 43/0 guest checks passing under QEMU TCG; PE coverage 24/24 binaries, 112 DLLs,
    10,539 APIs).
  - Wired `wcos-hwcheck.service` into the guest image and added opt-in `--config-fragment`,
    `--with-modules`, and `--with-gpu-sysext` flags to `build-kernel.sh` and `build-image.sh`,
    all backed by offline unit tests and wired into `suite.toml` (now 67 entries, `suite-lint: OK`).
  - Wired `CrashLoopGuard` into AMSI scans, integrated M2 behavioural rules v1
    (`BehaviouralEvaluator`) into the `wcos-secd` D-Bus broker with symlink-safe JSONL alert logs,
    and added CLI/config/systemd wiring (6/6 rollback integration tests, 4/0 behavioural tests,
    fast non-root security smoke 3/0/0).
  - Rolled remaining Dec 20–22 estimates forward to Dec 21–23 while the test PC rerun is pending.
- **2026-12-19 22:45 ET:**
  - Recorded the green public GitHub Actions CI run (`50441496362`, 6/6 jobs passing), triaged all
    7 active flakes (0 live regressions on HEAD), added `--since YYYY-MM-DD` filtering to
    `trend_report.py`, and wired `compat.wayland-readiness` into `suite.toml` (62 entries).
  - Landed Phase 3 hardware groundwork: `wcos-hwcheck.py` hardware preflight and GPU-tier
    classifier (verified in QEMU TCG), merge-ready `kernel/config/gpu-hardware.config`, and the
    zero-`sudo` ABI-locked `systemd-sysext` scaffold for optional NVIDIA driver extensions.
  - Wired `CrashLoopGuard` into the `wcos-secd` D-Bus broker and Security Center status summary
    for automatic A/B definition rollback on post-activation crash loops (3/3 integration tests).
  - Moved the public CI run item out of Now into Completed and rolled remaining Dec 19 estimates
    forward to Dec 20–22.
- **2026-12-18 22:48 ET:**
  - Expanded the verified Windows app corpus to 22/22 Works with CPython 3.13.17 (x64) and DB
    Browser for SQLite 3.13.1 (x86 Qt5 GUI), added explicit `checks = [...]` arrays to every corpus
    entry, and upgraded `make phase2-check` to verify Phase 2 exits 2 and 3 per app (10/10 PASS
    live).
  - Completed VM image preview release-cut tooling (`--strict-release`, release-notes generator,
    `--from-git-ref` clean-worktree packaging) and staged `wcos-systemd-wine.img` for the test PC.
  - Landed early Phase 3 groundwork: headless `virtio-gpu`/DRM/evdev QEMU probe wired into
    `suite.toml` (11/0 live), GPU driver packaging design and real-hardware kernel config audit,
    and Wine Wayland readiness audit with automated checker.
  - Added Security M2 fuzz targets (wired into `python_fuzz.sh` with a CI drift guard), added the
    post-activation crash-loop auto-rollback guard, and added windowed active-vs-resolved flake
    reporting to `trend_report.py`.
- **2026-12-17 22:45 ET:**
  - Added major Phase 2 completions from Dec 17: 20/20 corpus entries Works (including 32-bit GUI
    and console apps), 3/3 consecutive runs on both machines, App Compatibility Center staleness
    check, pre-baked Wine prefix template (59 s -> 2 s), and `make phase2-check` (8/8 PASS).
  - Recorded the reproducible VM image preview packager, Linux and Windows WHPX launchers, hardware
    baseline report (KVM boot ~2.3–2.4 s, idle RAM ~111–131 MiB), zero-`sudo` power-loss and
    service-supervision tests, and test PC job queue with rootless `ci-local` 6/6 pass.
  - Recorded Security M2 milestones: KVM `fwcheck` pass, strict seccomp allow-list, config fuzzer,
    key-rotation tests, behavioural rules v1, AMSI D-Bus stub, offline definition bundle CLI, and
    Security Center local status aggregator.
  - Updated Now to focus on the full non-root KVM smoke rerun for Phase 2 close-out and publishing
    the tester VM image preview.
- **2026-12-16 20:45 EST:** Phase 1 closed with the Coordinator's sign-off (decision note D-0038);
  action 0.1 signed off; Phase 2 marked as the current phase; tester VM image preview path notes
  the close.
- **2026-12-15 21:00 ET:**
  - Phase 1: exit 1 recorded as met under KVM on the test PC (kernel 10/10, wine-7zip 3/3 at 24/0)
    and exit 6 as met on both machines (test PC `smoke-all` 35 passed, 0 failed, 3 skipped at
    e155d27). All six exits are met; formal close still to be confirmed.
  - Added the evening's finished work to Completed: the 7-Zip launch-scan passes, the PE loader and
    test PC fixes, the first Rust component with its gates, parity check and test PC toolchain, the
    privacy lint fixes, and the research and owner decisions on the optional local AI add-on.
  - Fixed the outdated "no remote yet" line: CI runs on GitHub Actions on the public mirror.
  - Next adds the test PC as the main build-and-test machine with a job queue, and the team workflow
    safeguards. New Later section with the optional local AI add-on, and new "Still being decided"
    section with its three open questions.
- **2026-12-15 17:30 ET:** detailed rewrite: Phase 1 exit-by-exit status (exits 2 to 5 met; exit 6
  met on the build machine; exit 1 partly recorded, with the missing runs listed); a full Completed
  list by phase and area with verification, times and commit hashes; owners and rough estimates in
  Now and Next; a detailed Future section for Phases 2 to 6 and beyond; tester preview path,
  hardware target, GPU policy, Compatibility Center, themes and app list.
- **2026-12-15 10:15 ET:** Phase 1 exit 5 (update rollback) now passes; only exit 1 remains open.
- **2026-12-15 09:26 ET:** added the first app list (7-Zip, PuTTY, WinSCP, SumatraPDF, Notepad++) and
  normal-user apps, boot-time firewall and separate app containers to Completed, all from
  emulated tests; Now focuses on real-PC repeat runs, update rollback and per-app identity;
  noted which Phase 1 exits are still open.
- **2026-12-15 00:02 ET:** added the Phases section near the top, pointing to the new
  [phased plan](roadmap/PHASES.md); current phase is Phase 1.
- **2026-12-14 23:42 ET:** recorded the project owner's 11 decisions; replaced "Still being
  decided" with a Decisions list; added Notepad++ end to end to Completed; set the app order in
  Now / in progress.
- **2026-12-14:** roadmap published as a living document.

## Our promises
- No ads, no bundled apps, no forced online account.
- No telemetry unless you opt in.
- Original design and code, built clean-room; no Microsoft code or assets.
