# Phase 5 sign-off record — PENDING COORDINATOR SIGN-OFF (2026-12-23)

**Status:** **PENDING COORDINATOR SIGN-OFF (2026-12-23, America/Toronto) — 6/6 Phase 5 exit criteria PASS on current KVM evidence (`580f8e2`, `8344df1`, `18c2d2d`, `542046a`), awaiting rebuilt Live-ISO SHA-256 (`wcos-shell-18c2d2d` + 5-file `tester-bundle`) and formal Coordinator sign-off.**

All six Phase 5 exit criteria were verified by `testing/phase5/check_phase5_exits.py --live-evidence` (`PHASE5-LIVE-EVIDENCE: PASS (6/6 exits)`) combining real QEMU UEFI (`OVMF_CODE_4M.fd` + `/dev/kvm`, `-nic none`) dual-boot and power-loss proofs on the test PC with headless Wayland (`labwc`) OOBE/installer-handoff tests and offline security verification on the box.

The criteria are copied in short form from [PHASES.md](PHASES.md), section "Phase 5", which stays the authority.

## What is being verified

- **Current verified UEFI hybrid Live ISO (testing build, pre-repack):**
  - Path on box (git-ignored): `<box>/wcos-efi-build/live-iso/wcos-live-x86_64.iso` (`67,547,136` bytes, `64.4 MiB`)
  - **SHA-256:** `b099f4d207818420a160b2f71bdfa2ab1c13e65016004cf0d0bac9f9ad51f2de` (matches `.sha256` sidecar)
  - Hybrid layout (`xorriso`): El Torito UEFI boot image (`/EFI/wcos/efiboot.img`) + protective MBR GPT ESP partition for CD-ROM and raw USB flashing.
  - OVMF + KVM boot logs: `ovmf-kvm-boot.log` (`-cdrom`, `RC=0`, `3 s`, `WCOS-BOOT-OK`) and `ovmf-kvm-usb-boot.log` (`-drive if=virtio,format=raw`, `RC=0`, `4 s`, `WCOS-BOOT-OK`).
  - Security ISO verification (`security/scanner-proto/phase5_security_verify.py verify-iso`): **`PHASE5-LIVE-ISO-SECURITY: PASS`** (`efi=2`, `authenticode=False`, `sig=False`, `receipt=7ca1c16374e64a08…`; `--require-authenticode` fails closed with `efi_authenticode_missing` on unsigned dev `systemd-bootx64.efi`).
- **Pending final sign-off Live ISO repack (slot to update once rebuilt):**
  - Target payload: `wcos-shell-18c2d2d` (`2,233,016` bytes, SHA-256 `e68eb68cc3494198c1eb81c03bde8d48e8f14c24207bc6428a8da24ec587aeff`) + 5-file standalone offline `tester-bundle` (`b718ea9`, including `compat_cli.py`).
  - Final rebuilt ISO SHA-256: *pending Kernel team rebuild & OVMF+KVM re-verification*
  - Final `verify-iso` receipt: *pending*
  - Final Coordinator sign-off: *pending*

## Exit criteria

| # | Criterion | Verification evidence (`580f8e2` KVM + `8344df1`/`18c2d2d` Shell + `542046a` Security) | Status |
|---|---|---|---|
| 1 | Side-by-side install reaches desktop in `<= 15 min` (`<= 900 s`) with plain-language steps and bootable UEFI hybrid Live ISO | **PASS** — Real OVMF + `/dev/kvm` (`-nic none`) timed `alongside` installs on the test PC: Run 1 `4.943 s`, Run 2 `4.797 s`, Run 3 `4.866 s` (`<= 900 s`, 6 steps, reaching `WCOS-BOOT-OK`); UEFI hybrid Live ISO (`b099f4d20781…`) booted cleanly in both `-cdrom` (`3 s`) and raw USB (`4 s`) modes | **PASS** (pending repack ISO hash) |
| 2 | Dual-boot with Windows leaves Windows bootable in 100% of test runs and fails closed on BitLocker | **PASS** — Real OVMF + `/dev/kvm` dual-boot proof (`installer/kvm_dualboot_proof.py`): **3/3 runs (100%)** booted Windows cleanly after WCOS install (`3.842 s`, `3.667 s`, `3.655 s`, `RC=0`), with Windows partition, `EFI/Microsoft/Boot/bootmgfw.efi`, and `BCD` byte-for-byte SHA-256 intact (`bitlocker_unsafe_overwrites: 0`) | **PASS** |
| 3 | Offline install and first boot complete with zero network traffic, no online account prompt, and ADR-0005 privacy defaults | **PASS** — Real OVMF + `/dev/kvm` runs with `-nic none` (`network_packets: 0`, `online_account_prompt: false`, `telemetry_enabled: false`); `installer/answer_file.py` + `security/scanner-proto/phase5_security_verify.py` (`PHASE5-SECURITY-CHAIN: PASS`) + `shell/native/tests/test_install_handoff_live.py` (`INSTALL-HANDOFF-LIVE: PASS`, 0 `AF_INET`/`AF_INET6`) | **PASS** |
| 4 | Neutral search-engine selector has no preselected engine, alphabetical order, and explicit "None" and "Decide later" choices | **PASS** — `shell/native/tests/test_oobe_live.py` (`OOBE-LIVE: PASS`) and `shell/native/tests/test_settings_privacy_about_live.py` (`SETTINGS-PRIVACY-ABOUT-LIVE: PASS`) confirm `SearchSelection::Unselected` at startup over alphabetical `BUILTIN_PROVIDERS` with both `None` and `Decide later` | **PASS** |
| 5 | Power-loss injection across install boundaries leaves the prior system unchanged or bootable with one clear recovery step and A/B rollback | **PASS** — Real OVMF + `/dev/kvm` power-loss injection across all 3 phases: `before_partition_commit` (`disk_unchanged=true`, Windows boot `3.665 s`, `RC=0`), `mid_slot_a_write` (Windows intact, boot `3.769 s`, `RC=0`), `pre_esp_entry_switch` (Windows intact, boot `3.821 s`, `RC=0`); A/B anti-downgrade & rollback verified by `phase5_security_verify.py` (`epoch=10->11`, `rollback=slot-a`) | **PASS** |
| 6 | OOBE and Live-Session Install handoff stay within `<= 6` clicks and `<= 5` screens on the default path | **PASS** — Both first-boot OOBE (`test_oobe_live.py`, `8344df1`) and Live-Session Install WCOS wizard (`test_install_handoff_live.py`, `18c2d2d`) complete their default local-account path in **4 clicks / 4 screens** (`<= 6` clicks, `<= 5` screens, `0` online-account screens) | **PASS** |

## Verification runs

### Test PC (KVM UEFI proof, `OVMF_CODE_4M.fd` + `/dev/kvm`, `-nic none`)

- Harness commit: `580f8e2` (`installer/kvm_dualboot_proof.py`)
- Evidence bundle on box (git-ignored): `<box>/wcos-efi-build/live-iso/kvm-dualboot-evidence/live_evidence.json`
- Summary verdict: `KVM-DUALBOOT-PROOF (kvm-uefi): PASS (max_install=4.943s, dual_boot=3/3, power_loss=3/3 ok=True, net_pkts=0)` (9/9 real UEFI KVM boots `RC=0`)
- Consolidated checker (`python3 testing/phase5/check_phase5_exits.py --live-evidence <box>/wcos-efi-build/live-iso/kvm-dualboot-evidence/live_evidence.json --iso <box>/wcos-efi-build/live-iso/wcos-live-x86_64.iso`):
  - `Exit 1 (timed_side_by_side_install): PASS`
  - `Exit 2 (dual_boot_windows_preserved): PASS`
  - `Exit 3 (offline_no_online_account): PASS`
  - `Exit 4 (neutral_search_no_preselection): PASS`
  - `Exit 5 (power_loss_recovery): PASS`
  - `Exit 6 (oobe_click_screen_budget): PASS`
  - **`PHASE5-LIVE-EVIDENCE: PASS (6/6 exits)`**

### Box (host-only fast Phase 5 smoke subset, zero QEMU)

- **26/26 Phase 5 host-only smoke tests + `testing.smoke.suite-lint`: PASS** (`smoke.py --require-non-root`):
  - Installer (7): `installer.repart-layout-unit`, `installer.answer-file-unit`, `installer.install-plan-unit`, `installer.recovery-verify-unit`, `installer.live-usb-builder-unit`, `installer.make-live-iso-unit`, `installer.kvm-dualboot-proof-unit`
  - Security (5): `security.installer-image-verify`, `security.ab-rollback-policy`, `security.live-usb-trust`, `security.installer-security-gate`, `security.phase5-security-verify`
  - Compat (9): `compat.center-integrity`, `compat.installer-preflight`, `compat.report-privacy`, `compat.launcher.live-compat-check`, `compat.launcher.firstboot-migrate`, `compat.tester-bundle-unit`, `compat.compat-cli-unit`, `compat.launcher.phase5-compat-preflight`, `compat.feedback-triage-unit`
  - Shell (3): `shell.native.oobe-live`, `shell.native.settings-privacy-about-live`, `shell.native.install-handoff-live`
  - Testing (2): `testing.smoke.suite-lint`, `testing.phase5.exits-unit`
- `testing/phase5/check_phase5_exits.py --dry-run --iso <box>/wcos-efi-build/live-iso/wcos-live-x86_64.iso`: **`PHASE5-EXITS-1-6-DRYRUN: PASS (6/6 exits)`**
- `testing/privacy/privacy_lint.py --no-gitleaks`: **0 hits** (`gitleaks` binary absent on box); `docs-consistency`: **0 findings**.

## Known limits

- The current Live ISO (`b099f4d20781…`) is a testing build with unsigned dev `systemd-bootx64.efi` (`authenticode=False`); real hardware Secure Boot signing remains gated on release key provisioning.
- Final Phase 5 sign-off waits for the rebuilt Live ISO pinning `wcos-shell-18c2d2d` and the 5-file standalone `tester-bundle`, its updated OVMF+KVM boot + `verify-iso` receipt, and formal Coordinator sign-off.
