# Next actions and blockers (as of Dec 14, 2026)
<!-- SPDX-License-Identifier: MPL-2.0 -->

## Phase 2 plan for Thu Dec 17, 2026 (late afternoon and evening) *(Updated 2026-12-16 20:45 EST)*

Phase 1 was closed on 2026-12-16 (Coordinator sign-off; decision note
[D-0038](decisions/D-0038-phase1-closed.md)), and **Phase 2 is now the current phase**. Plan for
Thu Dec 17, late afternoon and evening:

| Team | Plan for Thu Dec 17 |
|---|---|
| Compat | App list in order: Notepad++, 7-Zip, PuTTY, WinSCP, 3 consecutive passes each, plus one 32-bit GUI app and one 32-bit console app |
| Testing | Make the test PC the primary build-and-test machine with a job queue, and run the full suite as a non-admin (normal) user |
| Kernel | A/B rollback under KVM, the ab-rollback smoke entries, and cutting the ~56 s Wine setup |
| Security | fwcheck under KVM on the test PC |
| Coordinator | Push leftover cleanup, keep CI green, and plan the tester VM image preview for Dec 20 to 23 |

Carry-overs from Phase 1 are listed in D-0038. The older lists below are kept as they are.

## Ordered next steps (re-sequenced order of [PROJECT_PLAN.md](PROJECT_PLAN.md), b2d872f; added Dec 14, 2026, 21:15)

The lists further down are kept as they are; this section only puts the current work in the
plan's wave order. Wave 3's A/B pull-forward (M20 → M14) was **not approved** (owner decision, Dec 14,
2026): A/B updates stay on the current timeline and are revisited after the installer basics are solid.

### Wave 0: foundations (now – M2)

| # | Next action | Owner | Depends on |
|---|---|---|---|
| 0.1 | After the current kernel rebuild is released: build a **systemd-based UEFI (OVMF) QEMU guest image, `-smp 4`**, then one **supervised-service kill/restart test** (SIGKILL a supervised service, it is restarted within 2 s; testing M1 criterion 13). Shared prerequisite for the supervision, update/rollback, power-loss and egress tests | Kernel (test entry via Testing) | kernel rebuild released |
| 0.2 | Wine follow-ups, in the order listed under "Top recommended next steps" item 1 below: per-app checks (64-bit 7z.exe, 7za.exe, Notepad), guest disk-space check, binfmt_misc → Wine, grow `compat/apps/corpus.toml` to 10 apps, ntsync check, Wine built from source, GUI apps under a compositor | Compat | — (hold QEMU runs during an announced rebuild) |
| 0.3 | Security suite: finish **S1 bounded archive scanning** (committed in 654f379; Security review in progress), then **S2 privilege-separated engine worker + broker skeleton**; after that, libFuzzer targets for `archive_scan.py` and the broker IPC | Security | fuzz tools (0.4) for libFuzzer runs |
| 0.4 | CI: implement the **"every change ships a test" gate** and a **TSan job** (CONTRIBUTING, testing M1 criterion 8); make the **fuzz tools** available (clang/libFuzzer, atheris; hypothesis) so `make fuzz-libfuzzer` stops printing SKIP | Testing | — |
| 0.5 | Shell mockup: **150%/200% scaling, keyboard-only and performance checks**; then the **ADR-0003 native spike**, which should first prove layer-shell edge anchoring for the taskbar on all four edges (P1–P12) | the Shell team (**started** Dec 21, 2026; spike finished Dec 22, 2026: four-edge anchoring works in all three prototypes, iced fails the AT-SPI gate, and [ADR-0003](adr/0003-shell-on-wayland.md) is accepted with GTK 4; next: check the Rust bindings against the same gates, prove listing other apps' windows, then the real taskbar and Start menu) | none |

### Wave 1: core that must not break (M1 – M9)

- Testing M1 farm incl. fuzz and QEMU gates (M4): fuzz and `-smp` gates per testing M1 criteria 9 and 11 (Testing).
- Kernel M1 (M6), Compat M1 (M6).
- Shell M1 with the personalization items first (M9); Security M1 privacy defaults designed in ([ADR-0005](adr/0005-privacy-defaults.md)).

### Wave 2: daily-use trust (M10 – M14)

- Security M1 scanner, quarantine and firewall as supervised services (M10): needs 0.1 and 0.3.
- Installer M1 (M12). After 0.1 exists, Testing adds the **installer power-loss** test (installer criterion 15) and the **QEMU no-egress-by-default** test (installer criterion 12, shell P12).
- **Settings schema** shared by shell and installer (validated `settings.toml`, [ARCHITECTURE.md](ARCHITECTURE.md) "Component boundaries and interfaces"); fuzz target for it.

### Wave 3: updates you can trust (current timeline; the M20 → M14 pull-forward was not approved, Dec 14, 2026)

- A/B updates with automatic rollback and boot-health check. The rollback test ("corrupt slot B ⇒ boots slot A") needs the systemd guest image (0.1), systemd-boot automatic boot assessment, and Security M1 signing. Testing adds the A/B rollback test once those exist.

## Top recommended next steps
1. **Wine bring-up: DONE as a harness (Dec 14, 21:08).** Debian's Wine 10.0 runs real apps on the
   7.3.9-wcos kernel in QEMU: 7-Zip 26.06 7zr.exe (32-bit) compress/extract with matching SHA-256,
   the 7-Zip x64 installer (silent), installed 64-bit 7z.exe, cmd, reg, and notepad/winemine under
   Xvfb ([compat/WINE_BRINGUP.md](compat/WINE_BRINGUP.md)). Next, in order (Compat):
   1. Testing adds the proposed `boot.qemu.wine-7zip` smoke entry (text in WINE_BRINGUP.md).
   2. Grow `compat/apps/corpus.toml` to 10 redistributable apps (console + GUI + 3 installers), each
      with a scripted check in `kernel/boot/guest/wcos-wine-tests.sh` (or one script per app).
   3. Check and enable ntsync use in Wine and record a wait-latency benchmark.
   4. Build Wine from source as `compat/wine` (WoW64 mode, no i386 multiarch) and swap it into the
      rootfs; compare results with the Debian package.
   5. Point binfmt_misc at Wine in the guest so `./app.exe` works directly.
   6. Run GUI apps under a real compositor (labwc + Wine Wayland driver) with input automation.
   7. Optionally pre-create the Wine prefix at image build time to cut the 56 s wineboot from
      every TCG run (keep one test that creates it from scratch).
2. **Get KVM-capable compute, and set up CI with a remote** (CI host: resolved 2026-12-15,
   Coordinator). CI is GitHub Actions on the public GitHub mirror; the nightly public sync pushes
   `.github/workflows/ci.yml`, so each push runs CI there. It has run there: runs 49462928740 and
   49664281901 both failed on `build-test`, which is Compat's peloader CLI test and is being fixed.
   Only the new `rust` job hasn't run yet; its first run comes after tonight's push (2026-12-15).
   Public repos get GitHub Actions for free. The private repo stays
   local with no remote. Without KVM, VM tests run under TCG; acceptable for tiny initramfs boots
   (≈4 s) but not for a full desktop image or stress tests.
3. **Licenses, DCO and name: decided** ([OPEN_SOURCE.md](OPEN_SOURCE.md) section 6: MPL-2.0 + DCO, and
   "WCOS" stays the working name). Still to do: add SPDX headers and a
   `LICENSES/` folder before any outside contribution.
4. **Shell toolkit spike (ADR-0003)** against an existing wlroots compositor (labwc) in a QEMU
   image with virtio-gpu: render a real taskbar + Start menu as layer-shell clients.
5. **Seed the M1 app corpus (Testing):** `testing/corpus/m1.toml` with 10 redistributable apps
   (URL + SHA-256), and extend `wcos-peload --coverage` to output JSON and to read Wine `.spec`
   files so coverage reflects Wine rather than the prototype shim.

## Further actions (by team)
| Team | Next action |
|---|---|
| Kernel | systemd-based disk image booted via OVMF/UEFI in QEMU; pstore; ntsync selftests in smoke |
| Compat | PE loader: JSON output, export directory, delay imports, TLS directory parsing (for the AppDB scanner) |
| Graphics | evaluate wlroots compositor base; virtio-gpu boot to a Wayland session in QEMU |
| Shell | turn the mockup into a click-through prototype for a first 5-user hallway test |
| Testing | add UEFI boot test; nightly kernel rebuild; flaky tracking in summary.json |
| Security | secret scanning + SBOM in CI; Secure Boot plan with MOK enrolment |
| Installer | paper prototype of the ≤ 6-click flow; systemd-repart layout with A/B slots |
| DevEx | clang-format/shellcheck/ruff configs; DCO check; ccache for kernel |
| Legal | counsel review of LEGAL_CLEANROOM.md; trademark search |

## Built-in security suite (added Dec 14, 2026)

Done: architecture ([security/SECURITY_SUITE_ARCHITECTURE.md](security/SECURITY_SUITE_ARCHITECTURE.md)),
full M1 spec and M2–M4 roadmap ([../security/M1_SPEC.md](../security/M1_SPEC.md),
[../security/M2_M4_ROADMAP.md](../security/M2_M4_ROADMAP.md)), kernel config proposal
([security/KERNEL_CONFIG_PROPOSAL.md](security/KERNEL_CONFIG_PROPOSAL.md)), on-demand scanner
prototype with EICAR detection and quarantine ([../security/scanner-proto/](../security/scanner-proto/)).

| # | Next action (suite) | Owner | Depends on |
|---|---|---|---|
| S1 | **Decided (owner, Dec 14, 2026):** YARA with custom rules plus a lightweight SHA-256 signature list. Full ClamAV integration is deferred (future option) | Security | — |
| S2 | Kernel team reviews `security-suite.proposed.config` and merges it after the Wine bring-up kernel work settles; rebuild and boot-test | Kernel | Wine bring-up |
| S3 | Extend the prototype: bounded zip/7z/cab unpacking so EICAR inside archives is detected; JSON verdict format frozen | Security | — |
| S4 | nftables firewall baseline prototype in a QEMU guest (inbound default deny, per-app cgroup rules) | Security | nftables in kernel config (S2) |
| S5 | Privilege-separated skeleton: unprivileged seccomp-sandboxed engine worker + minimal broker over a Unix socket; UI API is **D-Bus** (owner decision, Dec 14, 2026) | Security | — |
| S6 | Signed definition format (manifest + signature), A/B slots and rollback prototype | Security, Installer/Updates | signing decision |
| S7 | Assemble a licence-checked clean corpus (≥ 10,000 files) for false-positive measurement | Security, Testing | — |
| S8 | Malware-sample lab: **on hold** (owner decision, Dec 14, 2026: no budget). Use only EICAR generated at test time and synthetic tests; a real lab needs explicit future approval | Testing, Security | future owner approval |
| S9 | Security Center UI mockup in the shell mockup style, original icons and layout | Shell, Security | — |
| S10 | Counsel review of signature licensing and of section 13 of the clean-room guidelines | Legal | counsel engagement |

Added from the owner's decisions of Dec 14, 2026 ([ADR-0006](adr/0006-owner-decisions-2026-12-14.md)):

| # | Next action (from owner decisions) | Owner | Depends on |
|---|---|---|---|
| S11 | Scanner fail mode is **closed** for M1 and beyond: a file whose scan fails is blocked. Make sure the M2 real-time design follows this, and drop the fail-open recommendation | Security | — |
| S12 | Firewall defaults: **deny inbound, allow outbound**; quiet when healthy. A simple per-app prompt or rule UI comes later | Security | S4 |
| C1 | App order: Notepad++ (**done**, 19/19 guest checks under Wine on the WCOS kernel, TCG QEMU), then 7-Zip (in progress), PuTTY, WinSCP, and a simple browser or PDF reader if feasible | Compat | — |
| U1 | Update checks: anonymous, **on by default**, easy opt-out, no personal data | Installer, Security | — |
| U2 | First boot: **neutral search choice screen**, no default engine pre-selected; the user picks | Installer, Shell | — |

## GPU driver packaging design (proposal, 2026-12-15; added 2026-12-15 16:40 ET)

**After the team resumes.** Owner: **Kernel**. Supporting: **Testing**, **Compat**.

Design how WCOS builds and packages NVIDIA's proprietary driver (580.xx for Maxwell, Pascal and
Volta) and open kernel modules (Turing and newer) against the WCOS kernel (DKMS or prebuilt
modules, rebuild on kernel updates, later Secure Boot signing), with nouveau kept as the built-in
fallback. Legacy 340.xx is not supported. Testing adds GPU tiers (Full, Desktop-only,
Unsupported) to the hardware test plan; Compat notes the DXVK vs WineD3D impact. Policy:
[roadmap/PHASES.md](roadmap/PHASES.md#gpu-support-policy-proposal-2026-12-15).

## Near-term testing improvement: mini PC runner (added Dec 14, 2026)

From Dec 15 a test bot on the project owner's mini PC will run WCOS tests in hardware-accelerated VMs, much faster than TCG QEMU on the box, and optionally boot WCOS on real hardware from USB with tjt5560's OK. Plan, expected gains and the ordered test list: [MINI_PC_TESTING.md](MINI_PC_TESTING.md).

## Blockers and constraints (honest)
| Blocker | Impact | Unblock by |
|---|---|---|
| **One shared box, no team.** The charter assumes ~60 engineers; today there is one AI assistant working on a shared Linux box that also runs the project owner's other projects. | M1 dates (M4–M12) are not achievable at this staffing; work is limited to foundations, prototypes and specs | hiring/contracting plan, or re-baselining the milestones around a small team |
| **No real hardware.** Everything ran in QEMU on a VM. | Drivers M1, Graphics on real GPUs, Secure Boot, installer tests impossible | 2 reference PCs + remote-management kit (the project owner's mini PC could be a test machine only if he agrees; it's currently dedicated to AI work) |
| **No KVM** on the box (`/dev/kvm` absent). | slow emulation for anything bigger than an initramfs | KVM-capable runner or cloud bare-metal |
| **Compute limits:** 8 vCPU, 15 GB RAM, ~70 GB free disk shared with other work. | kernel build 4 min is fine; Wine + Mesa + full images will strain disk and time; parallel farm impossible | dedicated build machine |
| **No git remote / CI host**: resolved 2026-12-15 (Coordinator). CI is GitHub Actions on the public GitHub mirror, run by the nightly public sync; the private repo stays local with no remote. | The workflow has run on GitHub Actions, but runs 49462928740 and 49664281901 both failed on `build-test` (Compat's peloader CLI test, being fixed); only the new `rust` job is still unproven there; no code review on the private repo | Resolved: GitHub Actions on the public mirror, free for public repos |
| **Legal review not done.** | no external contributions should be accepted yet | counsel engagement |
| **SPDX headers missing.** Licence decided (MPL-2.0 + DCO, Dec 14); M0 files still lack SPDX headers | Every file is unlabelled until done | add headers and a `LICENSES/` folder |
