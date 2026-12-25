# WCOS phased plan

> **Living document.** It shows which phase WCOS is in, what each phase delivers, and how each
> phase is measured as finished. It sits under the public [roadmap](../ROADMAP.md) and the ordered
> actions in [NEXT_ACTIONS.md](../NEXT_ACTIONS.md). Owner decisions are in
> [ADR-0006](../adr/0006-owner-decisions-2026-12-14.md). Created 2026-12-15 00:02 ET.

## Proposed minimum hardware target *(Updated 2026-12-15 13:46 ET)*

**Status: proposal from the owner (2026-12-15), still to be validated by the teams. Not a
commitment.**

| Component | Proposed target |
|---|---|
| CPU | 64-bit x86, about 2012 or newer |
| Memory | 4 GB RAM minimum, 8 GB recommended |
| Storage | 64 GB |
| Firmware | UEFI or legacy BIOS boot |

**Rationale:** this target is meant to cover most Windows 10-era PCs. It follows the existing
principle in [OS UX lessons](../research/OS_UX_LESSONS.md): keep modest hardware requirements,
stay light enough for older PCs (one of the target user groups), and publish tested hardware
honestly. Secure Boot and TPM stay 1.0 hardening features (see M36 in
[PROJECT_PLAN.md](../PROJECT_PLAN.md)), not entry requirements.

**Validation:** Kernel, Testing and Compat should confirm the target by measuring boot time,
idle RAM use and disk footprint on the test images, and report the results here before the
target is treated as final.

---

## GPU support policy (proposal, 2026-12-15) *(Updated 2026-12-15 16:40 ET)*

**Status: proposal from the tester discussion (2026-12-15), still to be validated by the teams.
Not a commitment.** It extends the
[proposed minimum hardware target](#proposed-minimum-hardware-target) above, which does not set a
GPU requirement.

**Why this matters:** many potential users have NVIDIA GPUs, so how WCOS handles them affects
adoption directly.

**Background (checked against public sources, 2026-12-15):**
- **Tesla-era NVIDIA GPUs** (GeForce 8, 9, 200 and 300 series, for example the GeForce 9400M in
  some laptops from around 2009) only ever had NVIDIA's proprietary legacy 340.xx driver.
  NVIDIA says 340.108 added support for Linux kernels up to 5.4 and that no further 340.xx
  releases are planned. It does not build on modern kernels, such as the WCOS kernel
  (7.3.9-wcos), without unofficial community patches. The in-kernel open nouveau driver still
  supports these GPUs for modesetting, the desktop and basic OpenGL. Mesa's NVK Vulkan driver
  starts at Kepler (GeForce 600/700), so Tesla-era GPUs have no Vulkan. That means Wine's DXVK
  route (DirectX to Vulkan) is not available, and only the slower WineD3D route (DirectX to
  OpenGL) remains.
- **Maxwell, Pascal and Volta** (for example the GTX 10 series, Pascal): NVIDIA states that its
  Linux 580.xx legacy branch is the last to support these GPUs. The 580 branch still gets
  support for new Linux kernels and critical fixes. Newer NVIDIA branches do not support them.
- **Custom kernel:** because WCOS ships its own kernel, any NVIDIA proprietary or open kernel
  driver has to be built and packaged by WCOS (DKMS or prebuilt modules), and later signed for
  Secure Boot if Secure Boot is enabled.
- **nouveau performance on newer cards:** nouveau's power-management table still lists engine
  and memory reclocking as TODO for Pascal. GPUs then run at low boot clocks, so nouveau is slow
  on these cards. Mesa's NVK does provide Vulkan from Kepler onward, but performance depends on
  clock speed and is generally below the proprietary driver.
- **Turing and newer** cards can use NVIDIA's open kernel modules.

**Proposed policy:**
1. **nouveau built in as the fallback.** Every NVIDIA GPU boots to a usable desktop with
   nouveau, with no extra driver needed.
2. **Optional packaged NVIDIA driver.** NVIDIA's proprietary driver (580.xx for Maxwell, Pascal
   and Volta) or open kernel modules (Turing and newer) are offered as an optional package for
   supported generations, through a first-boot or driver prompt. They are built against the WCOS
   kernel. Installing it is always the user's choice.
3. **Published list of tested GPUs, in tiers**, following the Compatibility Center's honesty
   principle (say what is known and how it is known; never claim something works unless it was
   tested; see [COMPATIBILITY_CENTER.md](../compat/COMPATIBILITY_CENTER.md)):
   - **Full:** Vulkan/DXVK capable. The exact DXVK version and driver requirement are confirmed
     during validation.
   - **Desktop-only:** OpenGL desktop, no DXVK. Windows 3D apps fall back to WineD3D. For
     example, Tesla-era NVIDIA GPUs.
   - **Unsupported:** does not reach a usable desktop in testing.
4. **Legacy 340.xx is not supported.** WCOS will not package or patch the 340.xx driver. Users
   with Tesla-era NVIDIA GPUs still get a working nouveau desktop and are listed as
   Desktop-only.
5. **Validation:**
   - Kernel owns the driver packaging design (DKMS or prebuilt modules, rebuild on kernel
     updates, and later Secure Boot signing).
   - Testing adds GPU tiers to the hardware test plan.
   - Compat notes the DXVK vs WineD3D impact for Windows apps.
   - NVIDIA cards need real-hardware testing by human testers (USB boot). Older Apple hardware
     booting from USB is also worth testing.

Tracked as a next action in [NEXT_ACTIONS.md](../NEXT_ACTIONS.md) (after the team resumes).

---

## Current Status (as of 2026-12-23 22:45 ET)

**WCOS is in Phase 6 (Polish & Ecosystem) with 3/4 exits verified** ([PHASE6_SIGNOFF.md](PHASE6_SIGNOFF.md);
Exit 4 pending recorded feedback from real outside testers). **Phases 3, 4, and 5 were closed on
2026-12-23** with the Coordinator's sign-off ([PHASE3_SIGNOFF.md](PHASE3_SIGNOFF.md),
[PHASE4_SIGNOFF.md](PHASE4_SIGNOFF.md), [PHASE5_SIGNOFF.md](PHASE5_SIGNOFF.md)). **Phase 2 was
closed on 2026-12-22** ([PHASE2_SIGNOFF.md](PHASE2_SIGNOFF.md)).

### Status as of 2026-12-16 20:45 EST (kept for history)

**WCOS is in Phase 2 (Core Compatibility Expansion). Phase 1 (Reliable Guest Environment) was
closed on 2026-12-16** with the Coordinator's sign-off ([decision note D-0038](../decisions/D-0038-phase1-closed.md)).
All six Phase 1 exits are met: exits 2 to 5 in emulated QEMU, exit 1 under KVM on the test PC, and
exit 6 on both machines. On 2026-12-16, exit 5 was also rerun on a clean tree under KVM on the test
PC (bootcheck 10/0, watchdog 9/0) and signed off, and the slot-B rollback checks were added to
`make smoke-all`. *(Updated 2026-12-16 20:45 EST)*

The Phase 1 exit table below is kept from 2026-12-15 21:00 ET.

| Exit | Status | Evidence |
|---|---|---|
| 1. KVM on the test PC: 10/10 kernel boots, 3/3 wine-7zip at the current summary | **Met** (KVM) | `boot.qemu.wcos-kernel` 10/10 PASS on the rerun, 17:53 to 17:54 ET (the first 0/10 attempt failed before any boot ran); `boot.qemu.wine-7zip` 3/3 PASS at 24/0 with `PHASE1-NONROOT: uid 1001 PASS`, 18:02 to 18:04 ET (Testing 2c1b8db). The coordinator ruled exit 1 met. |
| 2. Non-root guest apps | **Met** (emulated) | `PHASE1-NONROOT: uid 1001 PASS`, run 20261215-081157-box-0217 (Kernel e06ceb0) |
| 3. Boot-time firewall | **Met** (emulated) | `phase1.boot-firewall` PASS, same run (Security 67e5ae6, Testing 8a736cb) |
| 4. Two apps in separate scopes | **Met** (emulated) | `PHASE1-SCOPES: 2 apps, 2 scopes PASS`, same run (Compat a580c9d) |
| 5. Bless-boot and rollback | **Met** (emulated) | A/B rollback test bootcheck 10/0 and watchdog 9/0 (Kernel fd20ab9) |
| 6. `make smoke` 0 failed on both machines | **Met** (both machines) | Test PC under KVM: `make smoke-all` 35 passed, 0 failed, 3 skipped, rc=0, clean tree at e155d27, 19:31 to 19:39 ET (Testing 6c5cd26). Box: clean worktree `make smoke` 24 passed, 0 failed, 2 skipped at e155d27 |

All six exits have recorded runs. Phase 1 was formally closed by the Coordinator on 2026-12-16
(see [kernel/PHASE1_CLOSEOUT.md](../../kernel/PHASE1_CLOSEOUT.md)). *(Updated 2026-12-16 20:45 EST)*

**Action 0.1 sign-off (2026-12-16):** action 0.1 (systemd-based UEFI guest image with `-smp 4` and
a supervised-service kill/restart within 2 s) is signed off. `boot.qemu.systemd-image` passed 13/0
in three emulated runs on the build machine, with heartbeat restarts of 1319, 1136 and 1162 ms
against the 2000 ms limit, and in a KVM rerun on the test PC (13/0, restart 1086 ms). Details:
`kernel/systemd-image/README.md`, section "0.1 status". *(Updated 2026-12-16 20:45 EST)*

Earlier today, 7-Zip through the launch scan as `wcos-user` timed out in Wine's first-run prefix
setup under emulation (600 s budget, image 3be4c3d0). It later passed on the rebuilt image 8e5d43ab,
in emulation (18:24 ET, Testing 8f20404) and under KVM on the test PC (18:51 ET, first start 6.1 s,
Testing ae35e0e).

## Earlier status (as of 2026-12-14, late evening ET, kept for history)

**WCOS is in Phase 1 (Reliable Guest Environment).** Phase 0 (Foundations) has met its exit
criteria, and some Phase 2 work has started early.

Why Phase 0 is done:
- The repository is public, and the privacy scrub of its content and history is done.
  `repo.privacy-lint` is part of the fast smoke suite.
- The WCOS kernel (7.3.9-wcos) boots in QEMU (`boot.qemu.wcos-kernel` PASS). A systemd UEFI
  guest image with supervised-service restart and pstore crash capture also exists
  (`boot.qemu.systemd-image`, `boot.qemu.pstore`).
- The Wine layer runs real Windows apps on the WCOS kernel.
  `boot.qemu.wine-7zip` PASS with `WCOS-WINE: summary 19 passed, 0 failed`, including the four
  Notepad++ checks (window, text read-back, Save As, close). Notepad++ is the first real Windows
  GUI app verified end to end.
- All of these results are from emulated (TCG) QEMU on the shared build machine.

What Phase 1 still needs:
- **Test PC / KVM rerun of the current image.** Earlier KVM runs on the test PC (2026-12-14
  evening) passed the boot test and an older Wine suite (15/0), but repeated boots passed only
  8 of 10 because of stale console messages. That fix has landed since. A newer transfer bundle
  is built but has not been copied to the test PC yet, so the current Notepad++ 19/0 image has
  not been rerun under KVM.
- **Non-root guest apps.** The guest Wine tests still run as root (the guest uses
  `HOME=/root`, and Notepad++ shows Wine's elevated "[Administrator]" title). Kernel has this queued.
- **Firewall defaults at boot.** The per-app firewall guest probe passes
  (`boot.qemu.fwcheck`, 53 passed, 0 failed, box TCG), but there is no boot-time systemd unit yet
  that applies deny inbound / allow outbound before networking comes up. Kernel and Security have
  this queued.
- **A/B groundwork.** Boot counting is in the systemd image, but `systemd-bless-boot` and the
  second slot are not exercised yet. Kernel has bless-boot queued. A/B updates stay on the
  current timeline (ADR-0006 #10).
- **Smoke green on a clean tree.** `make smoke` is 20 passed, 0 failed, 0 skipped when green
  (last run 20261214-235725). A stray untracked `.pyc` made `security.scanner-proto` fail briefly
  tonight; Security fixed it so the scan reads only tracked files.

Started early (Phase 2 work):
- The psftp and WinSCP guest checks are committed (ad31ba8): `psftp-version`,
  `winscp-console-help`, `winscp-window`, `winscp-close`. **None of them has run in a guest yet.**
  They wait for the next rootfs rebuild, which should pick up psftp, the WinSCP folder and
  wine32. The expected summary after that rebuild is `WCOS-WINE: summary 23 passed, 0 failed`.
- wine32 is already installed in the rootfs, so 32-bit apps have a base to run on. This is not
  yet verified with a 32-bit app in the guest.

## How to read the phases

- Phases are sequential, but a team may start work from a later phase early when it does not
  depend on the current phase's exit. Early work counts only when its own checks pass.
- A phase is finished only when every exit criterion has a recorded run (smoke result, guest
  summary or timed run). Nothing is marked done from a plan or a commit alone.
- Milestone names (M1, M2, ...) refer to the team specs: [Kernel M1](../../kernel/M1_SPEC.md),
  [Compat M1](../../compat/M1_SPEC.md), [Security M1](../../security/M1_SPEC.md),
  [Testing M1](../../testing/M1_SPEC.md), [Installer M1](../../installer/M1_SPEC.md) and
  [Shell M1](../../shell/M1_SPEC.md). Action IDs (0.1, S1, C1, U1, ...) refer to
  [NEXT_ACTIONS.md](../NEXT_ACTIONS.md).
- Team names: Kernel, Compat, Security, Testing, Coordinator (which also holds `shell/` and
  `installer/`).

## Overview

| Phase | Name | Status (2026-12-24 22:45 ET) | Rough time range *(estimate)* |
|---|---|---|---|
| 0 | Foundations | Done (exit criteria met, 2026-12-14) | done |
| 1 | Reliable Guest Environment | **Closed** 2026-12-16: all six exits met, Coordinator sign-off recorded | closed 2026-12-16 |
| 2 | Core Compatibility Expansion | **Closed 2026-12-22**: ten listed apps passed 3 of 3 runs on the same image on both machines; all 24 on the test PC, 23 of 24 on the box (DB Browser crashes under emulation). See [PHASE2_SIGNOFF.md](PHASE2_SIGNOFF.md) | mid-Dec 2026 to 2026-12-22 |
| 3 | Desktop Shell v1 | **Closed 2026-12-23**: all five exits met and signed off ([PHASE3_SIGNOFF.md](PHASE3_SIGNOFF.md)); native Wayland GTK 4 shell (`wcos-shell`), Files, Compatibility Center, Security Status panel, and three themes verified under KVM (`0` network packets) | closed 2026-12-23 |
| 4 | Security & Updates Hardening | **Closed 2026-12-23**: all seven exits met and signed off ([PHASE4_SIGNOFF.md](PHASE4_SIGNOFF.md)); scanner, quarantine, nftables firewall, verified boot/A/B rollback, and offline defaults verified | closed 2026-12-23 |
| 5 | Installer & Dual-Boot Excellence | **Closed 2026-12-23**: all six exits met and signed off ([PHASE5_SIGNOFF.md](PHASE5_SIGNOFF.md)); rebuilt UEFI hybrid Live ISO (`1d667e69bab20895…`), 3/3 KVM dual-boot + power-loss proofs, offline OOBE/install handoff, and Live-ISO security verification PASS | closed 2026-12-23 |
| 6 | Polish & Ecosystem | **Current** (3/4 exits verified, [PHASE6_SIGNOFF.md](PHASE6_SIGNOFF.md), refreshed 2026-12-24): Exit 1 PASS (23/24 corpus apps published), Exit 2 PASS (recorded KVM public demo boot on refreshed 65.9 MiB Live ISO `3e35a5fb…` + 7/7 demo apps in 11.98 s), Exit 3 PASS (`CONTRIBUTING.md`, `LICENSES/MPL-2.0.txt`, 825/825 first-party SPDX = 100%, 125/125 vendored Rust crates checked); Exit 4 pending real outside-tester feedback | active (Dec 2026) |
| 7 | Desktop Polish, Ecosystem & Broad Hardware Compatibility | **Verified (5/5 exits PASS, 2026-12-24)** ([PHASE7_PLAN.md](PHASE7_PLAN.md), [PHASE7_SIGNOFF.md](PHASE7_SIGNOFF.md)): 41/41 features (`P7-01`–`P7-41` across Tiers 1–3) + `P7-DRV` (10/10 bare-metal hardware/driver subsystems, 8 modular Kconfig fragments, `HARDWARE_DRIVER_MATRIX.md`) verified with `825/825` strict SPDX (`missing=0`), offline PII-scrubbed `wcos-system-check` diagnostics, and cross-team boundary-hardening suites | verified 2026-12-24 |

Time ranges are rough estimates, not commitments; they are revised with each roadmap update.
Status for 2026-12-14 (late evening ET) was: Phase 0 done, Phase 1 in progress, Phase 2 started
early with checks committed but not run, Phases 3 to 6 not started.

---

## Phase 0: Foundations (done)

**Goal:** a public, privacy-clean repository and a reproducible QEMU boot that runs at least one
real Windows GUI app.

**Primary teams:** Kernel, Compat, Testing, Coordinator.

**Key deliverables:**
- Public repository under MPL-2.0 with DCO sign-off, privacy-scrubbed content and history, and
  the `repo.privacy-lint` check in fast smoke.
- WCOS kernel build and config check (`kernel.config.fragment`), initramfs boot in QEMU
  (Kernel M1 criteria 1, 2 and 6).
- Wine integration skeleton: binfmt_misc to Wine, Wine rootfs, guest test script
  (`kernel/boot/guest/wcos-wine-tests.sh`).
- First real Windows GUI app: Notepad++ (app order C1, first item).
- Smoke suite and CI scripts (Testing M1).

**Exit criteria:**
1. The repository is public, and `repo.privacy-lint` passes with 0 hits.
2. `boot.qemu.wcos-kernel` passes from a clean checkout.
3. `boot.qemu.wine-7zip` passes with at least one real Windows GUI app fully checked.
   Reached: `WCOS-WINE: summary 19 passed, 0 failed`, including all four Notepad++ checks.

**Dependencies:** none.

---

## Phase 1: Reliable Guest Environment (closed)

**Goal:** a guest that boots the same way every time, on the test PC under KVM and in TCG,
runs apps as a normal user, isolates apps from each other, and starts with the firewall
defaults in place.

**Primary teams:** Kernel, Testing, Security; Compat for the guest app checks.

**Key deliverables:**
- Copy the test bundle to the test PC and rerun the boot and Wine tests under KVM
  ([MINI_PC_TESTING.md](../MINI_PC_TESTING.md); Testing M1 "KVM rerun pending").
- Rebuild the Wine rootfs with psftp, the WinSCP folder and wine32 checked (this also serves
  Phase 2).
- Non-root guest: Windows apps and their Wine prefixes run as an unprivileged user.
- Reproducible builds: every smoke and KVM run records the git SHA and image hashes
  (Testing M1 criterion 7).
- Basic process isolation: each Windows app starts through one launcher in its own scope, as the
  base for per-app firewall rules (ROADMAP "Safe app launcher").
- Firewall defaults live at boot: deny inbound, allow outbound, applied before networking comes
  up; if the rules fail to load, inbound stays denied (ADR-0006 #4, S12, Kernel M1 "Firewall boot
  unit").
- A/B groundwork on the current timeline: second slot and `systemd-bless-boot` marking on the
  systemd image (Kernel M1 "Settled decisions"; NEXT_ACTIONS Wave 3).

**Exit criteria:**
1. On the test PC under KVM, `boot.qemu.wcos-kernel` passes 10 of 10 consecutive boots, and
   `boot.qemu.wine-7zip` passes 3 of 3 runs with the current expected summary.
2. The guest Wine checks run as a non-root user, shown by `id -u` not equal to 0 in the guest
   log, and the full expected summary still passes.
3. A boot-time firewall check passes in the guest: an unsolicited inbound connection is dropped,
   an outbound connection succeeds, and the rules are loaded before networking is up
   (Testing M1 section 3a, firewall row).
4. A launcher isolation check shows two Windows apps running in separate scopes.
5. `systemd-bless-boot` marks a healthy boot good on the systemd image, recorded in a guest run.
6. `make smoke` passes with 0 failed on a clean tree, on both the box (TCG) and the test PC.

**Dependencies:** Phase 0 exit (met).

**Status (2026-12-15 21:00 ET):** all six exits met. Exits 2, 3, 4 and 5 met in emulated QEMU; exit 1
met under KVM on the test PC (kernel 10/10, wine-7zip 3/3 at 24/0, Testing 2c1b8db); exit 6 met on
the box and on the test PC (test PC `smoke-all` 35 passed, 0 failed, 3 skipped at e155d27, Testing
6c5cd26). Formal close still to be confirmed. See
[Current Status](#current-status-as-of-2026-12-16-2045-est).

**Closed 2026-12-16:** the Coordinator signed off Phase 1 ("Coordinator, 2026-12-16, Phase 1
closed"). *(Updated 2026-12-16 20:45 EST)*

**Tester preview path** *(rough estimates)*: a QEMU VM image preview becomes possible once Phase 1
is closed (est. late Dec 2026); a desktop preview after Phase 3 (est. ~Mar 2027); a USB installer
for outside testers after Phase 5 (est. ~mid 2027).

---

## Phase 2: Core Compatibility Expansion (closed 2026-12-22)

**Goal:** the everyday Windows apps in the decided order run reliably, 32-bit support is
confirmed, and users can see compatibility status.

**Primary teams:** Compat, Testing; Kernel for rootfs rebuilds.

**Key deliverables:**
- App order (ADR-0006 #6, C1): Notepad++ (done), 7-Zip, PuTTY, WinSCP, then a simple browser or
  PDF reader if feasible.
- psftp and WinSCP guest checks (committed, not yet run) pass after the rebuild.
- 32-bit support: 32-bit apps run in the guest (wine32 is in the rootfs; WinSCP portable and
  7zr are 32-bit). Compat M1 criterion 4.
- Grow the corpus toward 10 redistributable apps (NEXT_ACTIONS 0.2 and "Top recommended next steps" item 5), each pinned
  by SHA-256.
- PE loader and API coverage: `wcos-peload --coverage` with JSON output and Wine `.spec`
  reading, export directory, delay imports and TLS directory parsing (Compat M1 criterion 7).
- App Compatibility Center skeleton: a generated list of each app's status from the corpus
  results (Testing M1 section 3a, "App corpus order" row).
- Graceful-alternative skeleton ([Compatibility Center: graceful alternatives](../compat/COMPATIBILITY_CENTER.md)): the status and mapping data model, the user-facing status
  tiers (works, works with issues, unstable, not working, not tested yet), the prompt when an
  installer is launched or an app runs for the first time, and **Try anyway**, which always goes
  through the normal launch path and its security scan. Design only so far.
  *(Updated 2026-12-15 12:02 ET.)*

**Exit criteria:**
1. `boot.qemu.wine-7zip` passes with `WCOS-WINE: summary 23 passed, 0 failed` or better, with
   0 SKIP among the psftp and WinSCP checks.
2. 5 to 10 common Windows apps are green in the corpus (each app's scripted checks pass) in
   3 consecutive runs on the same image, on the box and on the test PC.
3. At least one 32-bit GUI app (WinSCP) and one 32-bit console app pass in the guest.
4. The App Compatibility Center skeleton lists every corpus app with its latest status, and the
   list is regenerated by a test that fails if the list is stale.
5. `compat.corpus` and `compat.launcher-unit` pass in `make smoke`.

**Dependencies:** Phase 1 exit for "reliable" (repeat runs under KVM, non-root). Individual app
checks may run earlier in the root guest.

---

## Phase 3: Desktop Shell v1 (current)

**Goal:** a usable daily desktop that feels Windows-like and polished.

**Primary teams:** Coordinator (shell/), Compat (Windows app windows under the compositor),
Kernel (graphics boot), Testing.

**Key deliverables:**
- Taskbar on any screen edge, Start menu with search at the top, labelled taskbar buttons, no
  ads and no "Recommended" clutter ([Shell M1](../../shell/M1_SPEC.md) P1–P12).
- Basic window management: move, resize, minimize, maximize, snap.
- Theme system with live previews for the three original themes (Aurora, Glass Silk, Dusk
  Ridges).
- File manager basics.
- Smooth scrolling foundation: 60 fps momentum scrolling.
- Compatibility Center UI in the desktop ([Compatibility Center: graceful alternatives](../compat/COMPATIBILITY_CENTER.md)): status labels and one alternative line in
  Start search results, a quiet notification after repeated crashes or failures (default: 2
  within 10 minutes, dismissible and mutable per app), and the first graphical Compatibility
  Center view. Owned by the Shell team; not started. *(Updated 2026-12-15 12:02 ET.)*
- Native toolkit spike (ADR-0003) against a wlroots compositor; GUI Windows apps under a real
  compositor (NEXT_ACTIONS 0.5 and top step 1.6). Shell work started on Dec 21, 2026 with the
  Shell team as owner; installer work stays on hold.
- UX lessons to apply: [OS UX lessons](../research/OS_UX_LESSONS.md).

**Exit criteria:**
1. In QEMU with virtio-gpu, the session boots to a desktop showing the taskbar and Start menu,
   captured in a screenshot test.
2. A Windows GUI app (Notepad++) opens, is moved, minimized and closed from the taskbar in a
   scripted guest run.
3. Theme switching between the three themes works without a restart, checked by screenshot
   comparison.
4. Scrolling is measured at or near 60 fps on the reference session (frame timing recorded).
5. Shell M1 checks for no ads (P11) and no network requests by the shell (P12) pass.

**Dependencies:** Phase 1 exit (reliable guest); Phase 2 apps available to launch from the
desktop.

---

## Phase 4: Security & Updates Hardening

**Goal:** a quiet, trustworthy security model and safe updates.

**Primary teams:** Security, Kernel, Compat (scan hook), Testing, Coordinator (installer/updates).

**Key deliverables:**
- Security IPC over D-Bus for the broker, CLI and UI (ADR-0006 #2, S5).
- Scanner fails closed everywhere, including the Wine-side scan hook: a file whose scan fails,
  cannot be reached or times out is blocked (ADR-0006 #1, S11).
- Scanning engine: YARA plus SHA-256 signatures; ClamAV stays deferred (ADR-0006 #3, S1).
- seccomp-sandboxed, unprivileged engine worker (Security M1 criterion 16).
- Boot-time firewall carried over from Phase 1, quiet when healthy; per-app rule UI later
  (ADR-0006 #4).
- A/B or other safe update path with automatic rollback, on the current timeline: revisited
  after the installer basics are solid, not pushed later (ADR-0006 #10). Signed definition
  updates with A/B slots (S6).
- Anonymous update checks, on by default with an easy opt-out, carrying no personal data
  (ADR-0006 #9, U1). Any telemetry is opt-in only.
- Testing uses only EICAR generated at test time and synthetic samples (ADR-0006 #7, S8).

**Exit criteria:**
1. The fail-closed smoke check passes: scanner crash, rules that fail to load and IPC loss each
   leave the file blocked (Testing M1 section 3a).
2. D-Bus smoke checks pass for broker, CLI and scan-hook calls.
3. EICAR (plain, in zip/7z/cab) and 100% of the synthetic detection samples are detected, with
   zero false positives on files shipped in the image.
4. The engine worker runs unprivileged under seccomp, shown in the guest.
5. The A/B rollback test passes: a corrupted slot B boots slot A automatically.
6. The update-check test shows no personal data in the request, and no request at all after
   opt-out.
7. `make smoke` passes with 0 failed.

**Dependencies:** Phase 1 exit (systemd image, boot firewall, A/B groundwork). A/B updates stay
on the current timeline and are not moved to a later phase; per ADR-0006 #10 their timing is
revisited once the installer basics are solid.

---

## Phase 5: Installer & Dual-Boot Excellence

**Goal:** someone can install WCOS alongside Windows quickly, safely and with clear guidance.

**Primary teams:** Coordinator (installer/), Kernel, Security (signing), Testing.

**Key deliverables:**
- Live environment to try WCOS without installing.
- Clean dual-boot: "Alongside Windows" leaves Windows bootable, with an easy way back.
- First-boot experience: local account by default, theme choice with previews, privacy screen
  with every sharing option off, and a neutral search choice screen with no engine
  pre-selected (ADR-0006 #8, U2). Update checks shown as on by default with an easy opt-out
  (ADR-0006 #9).
- A/B-ready disk layout (Installer M1 criterion 16).
- UX lessons to apply: [OS UX lessons](../research/OS_UX_LESSONS.md).

**Exit criteria:**
1. A timed run of a side-by-side install next to Windows, from installer start to first
   desktop, finishes in under 15 minutes, with the steps written down.
2. In 100% of dual-boot test runs, Windows still boots afterwards (Installer M1 criterion 5).
3. Install and first boot complete with no network and no online account prompt
   (Installer M1 criterion 11).
4. The first-boot search screen shows no preselected engine (Installer M1 criterion 13).
5. Power-loss injection at each install phase leaves the disk unchanged or the previous system
   bootable (Installer M1 criterion 15).
6. The default path takes at most 6 clicks and 5 screens (Installer M1 criterion 1).

**Dependencies:** Phase 3 (desktop and first-boot screens) and Phase 4 (signing, safe updates
groundwork).

---

## Phase 6: Polish & Ecosystem

**Goal:** ready for broader testing and feedback.

**Primary teams:** all teams; Coordinator for documentation and public material.

**Key deliverables:**
- More apps beyond the first set, including a browser or PDF reader if feasible.
- Performance tuning on older hardware.
- Documentation for users and testers.
- Community contribution guidelines and paths for testers, reporters and theme makers.
- Public demos. The working name stays WCOS until it is revisited before marketing
  (ADR-0006 #5). Funding stays community-based with optional donations (ADR-0006 #11).
- A regularly updated public roadmap with timestamps.
- UX lessons to apply: [OS UX lessons](../research/OS_UX_LESSONS.md).
- Compatibility Center polish ([Compatibility Center: graceful alternatives](../compat/COMPATIBILITY_CENTER.md)): opt-in one-click
  reporting loop to the public compatibility database (shows exactly what is sent), more
  alternative mappings, copy review and UI polish. *(Updated 2026-12-15 12:02 ET.)*
- Structural polish: findability, recovery, consistency, progressive disclosure, contextual
  help and maintainability, as research and design targets in
  [FUTURE_STRUCTURE.md](FUTURE_STRUCTURE.md).

**Exit criteria:**
1. At least 10 common Windows apps green in the corpus, with results published in the
   compatibility list.
2. A public demo build boots and runs the demo apps in a recorded run.
3. Contribution guidelines are published, with SPDX headers and a `LICENSES/` folder in place.
4. Outside testers can follow the install guide and reach the desktop without help, recorded in
   test feedback.

**Dependencies:** Phases 2 to 5 exits.

---

## Phase 7: Desktop Polish, Ecosystem & Broad Hardware Compatibility (verified 2026-12-24)

**Goal:** deliver everyday desktop polish, gaming/productivity ergonomics, opt-in LAN-first ecosystem
features, broad bare-metal hardware and driver compatibility (`P7-DRV`), and offline PII-scrubbed
diagnostics without regressing minimal QEMU boot or zero-telemetry defaults.

**Plan & sign-off:** [PHASE7_PLAN.md](PHASE7_PLAN.md) and [PHASE7_SIGNOFF.md](PHASE7_SIGNOFF.md).

**Status (2026-12-24 22:45 ET):** **VERIFIED (5/5 exits PASS, strict SPDX, live mode)** — 41/41
features (`P7-01`–`P7-41` across Tiers 1–3: 11/11, 21/21, 9/9) + `P7-DRV` (10/10 bare-metal
subsystems, 8 modular Kconfig fragments, `HARDWARE_DRIVER_MATRIX.md`, `825/825` strict SPDX,
`missing=0`), plus offline `wcos-system-check` diagnostics and cross-team boundary-hardening suites.

---

## Phase 8+: Research horizon (not scheduled)

**Goal:** keep refining the structure of the system after WCOS is ready for broader testing:
seamless navigation, strong recovery, consistency and long-term maintainability.

**Primary teams:** Coordinator (shell/, installer/); Kernel for recovery and boot slots;
Security, Compat and Testing as supporting teams.

**Key deliverables:** the six areas in [FUTURE_STRUCTURE.md](FUTURE_STRUCTURE.md), each turned
into tests when it is scheduled. Early phases stay focused on reliability and core features;
these structural qualities are applied during polishing and refinement.

**Exit criteria:** none scheduled yet. The measurable signals in FUTURE_STRUCTURE.md are the
starting point.

**Dependencies:** Phase 6.

---

## Changelog
- **2026-12-24 22:45 ET:** Phase 7 verified PASS (5/5 exits, 41/41 features + `P7-DRV` 10/10 bare-metal subsystems, 825/825 strict SPDX; see [PHASE7_SIGNOFF.md](PHASE7_SIGNOFF.md)); Phase 6 overview refreshed against Live ISO `3e35a5fb…` (Exit 4 still pending outside-tester feedback); research horizon moved to Phase 8+.
- **2026-12-16 20:45 EST:** Phase 1 closed with the Coordinator's sign-off (decision note D-0038);
  action 0.1 sign-off recorded; Phase 2 marked as the current phase; Current Status and overview
  table updated.
- **2026-12-15 00:02 ET:** phased plan created; current phase recorded as Phase 1.
- **2026-12-15 00:05 ET:** linked FUTURE_STRUCTURE.md from Phase 6; added a brief Phase 7+
  research horizon.
- **2026-12-15 12:02 ET:** added the graceful-alternative flow of the App Compatibility Center
  (docs/compat/COMPATIBILITY_CENTER.md) to Phase 2 (skeleton), Phase 3 (search and crash prompts,
  UI) and Phase 6 (reporting loop, polish).
- **2026-12-15 13:46 ET:** added the proposed minimum hardware target (owner proposal,
  2026-12-15; pending validation by Kernel, Testing and Compat).
- **2026-12-15 16:40 ET:** added the GPU support policy proposal (2026-12-15; pending
  validation by Kernel, Testing and Compat), cross-referenced with the proposed minimum
  hardware target.
- **2026-12-15 17:30 ET:** overview table updated with current status and rough time ranges (the
  2026-12-14 status is kept in a note); new Current Status section with Phase 1 exit-by-exit
  evidence (exits 2 to 5 met, exit 6 met on the box only, exit 1 partly recorded); the earlier status
  section is kept as history; Phase 1 status line and tester preview path added.
- **2026-12-15 21:00 ET:** Phase 1 exit 1 recorded as met under KVM on the test PC and exit 6 as met
  on both machines; all six Phase 1 exits now have recorded runs, with the formal close still to be
  confirmed. Status tables and Phase 1 status line updated.
- **2026-12-22 08:24 ET:** Phase 2 closed; Phase 3 marked as the current phase.
