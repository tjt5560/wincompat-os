# WCOS roadmap

> **This is a living document.** It is updated regularly as work lands and plans change.
> **Last updated: 2026-12-15 17:30 ET.**
> Every date in the "Now", "Next" and "Future" sections is a **rough estimate, not a promise**.
> Small teams move fast on some items and get stuck on others; estimates are revised in each update.
> For what the teams did day to day, in their own words, see the [team journal](JOURNAL.md).

WCOS (working name) is a new operating system that runs your Windows apps, respects your privacy,
and stays fast and quiet. It is built on a Linux kernel with a Wine-based compatibility layer, its
own original desktop and a built-in security suite. Our guiding principles are in
[PRODUCT_DIRECTION.md](PRODUCT_DIRECTION.md). The detailed phase plan, with every exit criterion, is
in [roadmap/PHASES.md](roadmap/PHASES.md).

## At a glance

| Phase | Name | Status (2026-12-15 17:30 ET) | Rough time range *(estimate)* |
|---|---|---|---|
| 0 | Foundations | **Done** (2026-12-14) | done |
| 1 | Reliable Guest Environment | **Nearly done**: exits 2 to 5 met; exit 6 met on the build machine; exit 1 partly recorded (see below) | finishing, est. ~Dec 16 to 17, 2026 |
| 2 | Core Compatibility Expansion | Started early: the 5-app list passes in emulated tests | est. mid-Dec 2026 to early Jan 2027 |
| 3 | Desktop Shell v1 | Mockup only; design and research in progress | est. Jan to Mar 2027 |
| 4 | Security & Updates Hardening | Prototypes exist and run in the test image | est. Feb to Apr 2027 (overlaps 3) |
| 5 | Installer & Dual-Boot Excellence | Spec only | est. Apr to Jun 2027 |
| 6 | Polish & Ecosystem | Not started | est. Jun to Sep 2027 |
| 7+ | Research horizon | Not scheduled | late 2027 and beyond |

**Tester preview path** *(estimates)*:
1. **VM image preview** (a QEMU virtual machine image for technical testers) becomes possible once
   Phase 1 is fully closed. Est. late Dec 2026.
2. **Desktop preview** (a VM image that boots to the WCOS desktop) after Phase 3. Est. ~Mar 2027.
3. **USB installer for outside testers** (try live, then install next to Windows) after Phase 5.
   Est. ~mid 2027.

How to read this page: an item is listed as **Completed** only when a commit and a recorded run (a
smoke result, a guest summary or a timed run) back it. "Emulated" means QEMU software emulation
(TCG) on the shared build machine; "KVM" means hardware virtualization on the test PC. Times are
America/Toronto (ET). Completion times come from the commit time, rounded to 10 minutes.

---

## Phase 1 status in detail (2026-12-15 17:30 ET)

Phase 1 goal: a guest that boots the same way every time, on the test PC under KVM and in
emulation, runs apps as a normal user, keeps apps apart and starts with the firewall defaults in
place. Exit criteria are in [PHASES.md](roadmap/PHASES.md#phase-1-reliable-guest-environment-current).

| Exit | What it asks | Status | Evidence |
|---|---|---|---|
| 1 | Test PC under KVM: `boot.qemu.wcos-kernel` 10 of 10 consecutive boots, and `boot.qemu.wine-7zip` 3 of 3 runs with the current expected summary | **Partly recorded.** Today's KVM repeat runs passed, but they used the security test image, not the two tests this exit names. | `boot.qemu.slot3-security.kvm` 3 of 3 PASS (13 passed, 0 failed each), boots ~25.7 s, broker restarts 932, 936 and 928 ms against a 2000 ms limit, image 574684c1 (Testing a6fc4eb, Security f6dfb69). Older KVM runs (2026-12-14 22:08 to 22:18): kernel boot 8 of 10 (both failures were stale module messages, fixed since in a455784, 4e24c86 and 0ccb0ff) and wine-7zip 3 of 3 at the older 15/0 summary. |
| 2 | Wine checks run as a non-root user | **Met** (emulated) | `PHASE1-NONROOT: uid 1001 PASS` in run 20261215-081157-box-0217 (Kernel e06ceb0) |
| 3 | Boot-time firewall: inbound dropped, outbound works, rules loaded before networking | **Met** (emulated) | `phase1.boot-firewall` PASS in the same run (Security 67e5ae6, Testing 8a736cb) |
| 4 | Two Windows apps run in separate scopes | **Met** (emulated) | `PHASE1-SCOPES: 2 apps, 2 scopes PASS` in the same run (Compat a580c9d, Testing 10ea028) |
| 5 | A healthy boot is marked good; a bad boot rolls back | **Met** (emulated) | A/B rollback test bootcheck mode 10/0 and watchdog mode 9/0 (Kernel fd20ab9, cd1cd29) |
| 6 | `make smoke` 0 failed on a clean tree, on the build machine and the test PC | **Met on the build machine; test PC not recorded** | `make smoke-all` 32 passed, 0 failed, 0 skipped at 10ea028 (run 20261215-081157-box-0217, Testing 6abd752). Fast smoke has stayed green since (26 passed, 0 failed at f6dfb69). No smoke run on the test PC is recorded. |

**What is still missing to call Phase 1 complete:**
- A recorded KVM run on the test PC of `boot.qemu.wcos-kernel`, 10 of 10 consecutive boots with the
  current kernel and initramfs (after the stale-module fix).
- A recorded KVM run of `boot.qemu.wine-7zip`, 3 of 3, with the current expected summary
  (`WCOS-WINE: summary 24 passed, 0 failed`).
- A recorded `make smoke` run on the test PC (exit 6, second half).

These are repeat runs of tests that already pass in emulation, so the risk is low. Owners: Kernel
and Testing. Est. ~Dec 16 to 17, 2026. The KVM speed-up is real: today's security image booted
in about 26 s under KVM against about 87 s in emulation, and on 2026-12-14 the 7-Zip suite ran
about 5.4 times faster under KVM.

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

**Testing and tooling**
- **Smoke harness and CI scripts** (TOML suite, JUnit and JSON results; the CI workflow is a draft that
  has not run on a remote yet). (done ~2026-12-14 20:20 ET, 43083a9)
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
  rerun in the 32/0 smoke-all run at 08:11 ET. Not yet rerun under KVM. (WinSCP and psftp checks
  ~2026-12-14 23:50 ET, ad31ba8; WinSCP close fix ~2026-12-15 02:00 ET, 1c08ea2; SumatraPDF 24/0 ~03:40 ET, c6e9306)
- **PE loader coverage report**: export directory, delay imports and TLS parsing, plus coverage output.
  (done ~2026-12-15 01:00 ET, 2754e80)
- **Launcher scan hook** (calls the security service before an app starts and blocks on any failure).
  Verified by host tests against a fake broker. (done ~2026-12-15 01:10 ET, cf177fd)
- **Two apps, two separate scopes.** Verified by `phase1.launcher-scopes` PASS
  (`PHASE1-SCOPES: 2 apps, 2 scopes PASS`). (done ~2026-12-15 08:10 ET, a580c9d, 10ea028)
- **Launch scan inside the app's own scope**, so the security service knows which app is asking.
  Stand-in guest run on image 574684c1 passed 13/0 (clean file launched, test sample blocked with exit
  126) in run launch-scan-20261215-164919; that run is in the local results only, not yet in a tracked
  run record. (scope ~2026-12-15 10:30 ET, 7baac10; stand-in pass ~16:50 ET, 9725eca)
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

### Tried, not passing yet
- **7-Zip launched through the launch scan as the normal user `wcos-user`** timed out during Wine's
  first-run prefix setup under emulation (600 s budget, run launch-scan-20261215-165804, image
  3be4c3d0). This is **not a pass and not a Wine failure**; a KVM rerun is planned, and the test now
  dumps diagnostics on a first-launch timeout (fa969af).

---

## 🔨 Now / in progress *(estimates are rough)*
- **Close Phase 1 exit 1 on the test PC**: 10 of 10 KVM kernel boots and 3 of 3 KVM wine-7zip runs at
  24/0, plus a smoke run there. Owners: Kernel, Testing. (est. ~Dec 16 to 17)
- **7-Zip through the launch scan as a normal user, under KVM.** Owner: Compat, with Security. (est. ~Dec 17)
- **Open-source reference write-ups** (what to learn from Wine, Proton, OSTree, bubblewrap, ClamAV,
  YARA and KDE Plasma; ideas and licences only, no copied code) in `docs/research/`. Owners: all teams.
  (est. ~Dec 16)
- **Weekly research brief**, every Monday from Dec 21, with the two or three best opportunities or
  risks for WCOS. Owner: Coordinator.

## ⏭️ Next *(estimates are rough)*
- **VM image preview for technical testers** (QEMU image plus a short how-to), once Phase 1 is fully
  closed. Owners: Kernel, Testing, Coordinator. (est. ~Dec 20 to 23)
- **Phase 2 exits**: 5 to 10 apps green 3 runs in a row on the build machine and the test PC, a 32-bit
  GUI app and a 32-bit console app, and a Compatibility Center list that fails its test when stale.
  Owners: Compat, Testing. (est. late Dec 2026 to early Jan 2027)
- **Validate the minimum hardware target and GPU policy** with measured boot time, idle RAM and disk
  use. Owners: Kernel, Testing, Compat. (est. early Jan 2027)
- **Desktop groundwork**: owner decision on who builds the shell, then the native toolkit spike on a
  Wayland compositor. Owner: Coordinator. (est. start ~early Jan 2027)
- **Engine load time** (about 15 s to become ready even under KVM) as a separate Security item.
  (est. Jan 2027)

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
- **Main risks:** engine start-up time (about 15 s today); real-time scanning cost on older PCs;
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
All five (with SumatraPDF as the PDF reader) pass in emulated tests; KVM reruns are pending.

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

## Changelog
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
