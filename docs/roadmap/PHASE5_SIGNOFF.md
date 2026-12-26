# Phase 5 sign-off record — SIGNED OFF (2026-12-23)
<!-- SPDX-License-Identifier: MPL-2.0 -->

**Status:** **SIGNED OFF — Coordinator, 2026-12-23 19:44 EST, Phase 5 closed.** All 6/6 Phase 5 exit criteria independently verified PASS on the rebuilt UEFI hybrid Live ISO (`1d667e69bab20895…`, pinning `wcos-shell-18c2d2d` + 5-file standalone `tester-bundle`) and real OVMF+KVM dual-boot & power-loss evidence (`580f8e2`).

All six Phase 5 exit criteria were verified by `testing/phase5/check_phase5_exits.py --live-evidence` (`PHASE5-LIVE-EVIDENCE: PASS (6/6 exits)`) combining real QEMU UEFI (`OVMF_CODE_4M.fd` + `/dev/kvm`, `-nic none`) dual-boot, power-loss, and Live-ISO `-cdrom`/USB boot proofs on the test PC with headless Wayland (`labwc`) OOBE/installer-handoff tests and offline Live-ISO security verification on the box.

The criteria are copied in short form from [PHASES.md](PHASES.md), section "Phase 5", which stays the authority.

## What is being signed off

- **Rebuilt UEFI hybrid Live ISO (sign-off candidate):**
  - Path on box (git-ignored): `<box>/wcos-efi-build/live-iso/wcos-live-x86_64.iso` (`68,372,480` bytes, `65.2 MiB`)
  - **SHA-256:** `1d667e69bab2089551a41375462e60934ae886178de056c3082b56df9cc29da9` (`sha256sum -c`: **OK**)
  - **Pinned payload contents:**
    - `/live/filesystem.squashfs`: `/usr/bin/wcos-shell` pinned to `wcos-shell-18c2d2d` (`2,233,016` bytes, SHA-256 `e68eb68cc3494198c1eb81c03bde8d48e8f14c24207bc6428a8da24ec587aeff`) + `/usr/bin/wcos-shell.sha256`
    - `/live/tester-bundle/`: 5 standalone offline files (`TESTER_COMPAT_GUIDE.md`, `compat_center.json`, `compat_cli.py`, `compat_report.py`, `installer_preflight.py`) + `MANIFEST.sha256` (`tester_bundle.py verify`: **PASS**)
  - **Hybrid UEFI layout (`xorriso`):** El Torito UEFI boot image (`/EFI/wcos/efiboot.img`) + protective MBR GPT partition 2 (`EFI boot partition`), Volume ID `WCOS_LIVE`.
  - **OVMF + KVM boot logs:** `ovmf-kvm-boot.log` (`-cdrom`, `RC=0`, `7 s`, `WCOS-BOOT-OK`) and `ovmf-kvm-usb-boot.log` (`-drive if=virtio,format=raw,readonly=on`, `RC=0`, `7 s`, `WCOS-BOOT-OK`).
  - **Security ISO verification (`security/scanner-proto/phase5_security_verify.py verify-iso`):** **`PHASE5-LIVE-ISO-SECURITY: PASS`** (`sha256=1d667e69bab20895…`, `efi=2`, `authenticode=False`, `sig=False`, receipt `3203ce21a81260c9…` at `<box>/wcos-efi-build/live-iso/live-iso-security-receipt.json`).
- **Prior pre-repack ISO SHA-256 (comparison only):** `b099f4d207818420a160b2f71bdfa2ab1c13e65016004cf0d0bac9f9ad51f2de` (`67,547,136` bytes, `64.4 MiB`, pre-`wcos-shell-18c2d2d` / pre-5-file `tester-bundle`).

## Exit criteria

| # | Criterion | Verification evidence (`1d667e69bab20895…` + `580f8e2` KVM + `8344df1`/`18c2d2d` Shell + `542046a` Security) | Status |
|---|---|---|---|
| 1 | Side-by-side install reaches desktop in `<= 15 min` (`<= 900 s`) with plain-language steps and bootable UEFI hybrid Live ISO | **PASS** — Real OVMF + `/dev/kvm` (`-nic none`) timed `alongside` installs on the test PC: Run 1 `4.943 s`, Run 2 `4.797 s`, Run 3 `4.866 s` (`<= 900 s`, 6 steps, reaching `WCOS-BOOT-OK`); rebuilt UEFI hybrid Live ISO (`1d667e69bab20895…`) booted cleanly in both `-cdrom` (`7 s`) and raw USB (`7 s`) modes | **PASS** |
| 2 | Dual-boot with Windows leaves Windows bootable in 100% of test runs and fails closed on BitLocker | **PASS** — Real OVMF + `/dev/kvm` dual-boot proof (`installer/kvm_dualboot_proof.py`): **3/3 runs (100%)** booted Windows cleanly after WCOS install (`3.842 s`, `3.667 s`, `3.655 s`, `RC=0`), with Windows partition, `EFI/Microsoft/Boot/bootmgfw.efi`, and `BCD` byte-for-byte SHA-256 intact (`bitlocker_unsafe_overwrites: 0`) | **PASS** |
| 3 | Offline install and first boot complete with zero network traffic, no online account prompt, and ADR-0005 privacy defaults | **PASS** — Real OVMF + `/dev/kvm` runs with `-nic none` (`network_packets: 0`, `online_account_prompt: false`, `telemetry_enabled: false`); `installer/answer_file.py` + `security/scanner-proto/phase5_security_verify.py` (`PHASE5-SECURITY-CHAIN: PASS`, `PHASE5-LIVE-ISO-SECURITY: PASS`) + `shell/native/tests/test_install_handoff_live.py` (`INSTALL-HANDOFF-LIVE: PASS`, 0 `AF_INET`/`AF_INET6`) | **PASS** |
| 4 | Neutral search-engine selector has no preselected engine, alphabetical order, and explicit "None" and "Decide later" choices | **PASS** — `shell/native/tests/test_oobe_live.py` (`OOBE-LIVE: PASS`) and `shell/native/tests/test_settings_privacy_about_live.py` (`SETTINGS-PRIVACY-ABOUT-LIVE: PASS`) confirm `SearchSelection::Unselected` at startup over alphabetical `BUILTIN_PROVIDERS` with both `None` and `Decide later` | **PASS** |
| 5 | Power-loss injection across install boundaries leaves the prior system unchanged or bootable with one clear recovery step and A/B rollback | **PASS** — Real OVMF + `/dev/kvm` power-loss injection across all 3 phases: `before_partition_commit` (`disk_unchanged=true`, Windows boot `3.665 s`, `RC=0`), `mid_slot_a_write` (Windows intact, boot `3.769 s`, `RC=0`), `pre_esp_entry_switch` (Windows intact, boot `3.821 s`, `RC=0`); A/B anti-downgrade & rollback verified by `phase5_security_verify.py` (`epoch=10->11`, `rollback=slot-a`) | **PASS** |
| 6 | OOBE and Live-Session Install handoff stay within `<= 6` clicks and `<= 5` screens on the default path | **PASS** — Both first-boot OOBE (`test_oobe_live.py`, `8344df1`) and Live-Session Install WCOS wizard (`test_install_handoff_live.py`, `18c2d2d`) complete their default local-account path in **4 clicks / 4 screens** (`<= 6` clicks, `<= 5` screens, `0` online-account screens) | **PASS** |

## Verification runs

### Test PC (KVM UEFI proof, `OVMF_CODE_4M.fd` + `/dev/kvm`, `-nic none`)

- Harness commit: `580f8e2` (`installer/kvm_dualboot_proof.py`)
- Evidence bundle on box (git-ignored): `<box>/wcos-efi-build/live-iso/kvm-dualboot-evidence/live_evidence.json`
- Summary verdict: `KVM-DUALBOOT-PROOF (kvm-uefi): PASS (max_install=4.943s, dual_boot=3/3, power_loss=3/3 ok=True, net_pkts=0)` (9/9 real UEFI KVM boots `RC=0`)
- Consolidated checker (`python3 testing/phase5/check_phase5_exits.py --live-evidence <box>/wcos-efi-build/live-iso/kvm-dualboot-evidence/live_evidence.json --iso <box>/wcos-efi-build/live-iso/wcos-live-x86_64.iso`):
  - `Exit 1 (timed_side_by_side_install): PASS - alongside install reached desktop in 4.9s <= 900s (6 steps); KVM OVMF cdrom+usb OK; ISO verified (68372480 bytes, sha256 1d667e69bab2 matches sidecar)`
  - `Exit 2 (dual_boot_windows_preserved): PASS - Windows bootable in 3/3 dual-boot runs (100%)`
  - `Exit 3 (offline_no_online_account): PASS - offline install + first boot complete (0 network packets, no online account prompt)`
  - `Exit 4 (neutral_search_no_preselection): PASS - no preselected search engine, alphabetical providers, None and Decide later present`
  - `Exit 5 (power_loss_recovery): PASS - all 3 power-loss phases recoverable with prior system intact`
  - `Exit 6 (oobe_click_screen_budget): PASS - default path completes in 4 clicks / 4 screens (<= 6 / <= 5)`
  - **`PHASE5-LIVE-EVIDENCE: PASS (6/6 exits)`**

### Box (host-only fast Phase 5 smoke subset, zero QEMU)

- **26/26 Phase 5 host-only smoke tests + `testing.smoke.suite-lint`: PASS** (`smoke.py --require-non-root`):
  - Installer (7): `installer.repart-layout-unit`, `installer.answer-file-unit`, `installer.install-plan-unit`, `installer.recovery-verify-unit`, `installer.live-usb-builder-unit`, `installer.make-live-iso-unit`, `installer.kvm-dualboot-proof-unit`
  - Security (5): `security.installer-image-verify`, `security.ab-rollback-policy`, `security.live-usb-trust`, `security.installer-security-gate`, `security.phase5-security-verify`
  - Compat (9): `compat.center-integrity`, `compat.installer-preflight`, `compat.report-privacy`, `compat.launcher.live-compat-check`, `compat.launcher.firstboot-migrate`, `compat.tester-bundle-unit`, `compat.compat-cli-unit`, `compat.launcher.phase5-compat-preflight`, `compat.feedback-triage-unit`
  - Shell (3): `shell.native.oobe-live`, `shell.native.settings-privacy-about-live`, `shell.native.install-handoff-live`
  - Testing (2): `testing.smoke.suite-lint`, `testing.phase5.exits-unit`
- `testing/privacy/privacy_lint.py --no-gitleaks`: **0 hits** (`gitleaks` binary absent on box); `docs-consistency`: **0 findings**.

## Known limits

- The sign-off Live ISO (`1d667e69bab20895…`) is a testing build with unsigned dev `systemd-bootx64.efi` (`authenticode=False`); real hardware Secure Boot signing remains gated on release key provisioning.
- Phase 5 closed by Coordinator on 2026-12-23 19:44 EST (`PHASE5-LIVE-EVIDENCE: PASS (6/6 exits)` and `PHASE5-LIVE-ISO-SECURITY: PASS` independently re-verified). Phase 6 (Polish & Ecosystem) is now active.
