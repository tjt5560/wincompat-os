# Phase 6 sign-off record — PENDING (2026-12-23)

**Status:** **PENDING — 3/4 Phase 6 exit criteria verified PASS (`Exits 1–3`); Exit 4 stays fail-closed pending recorded feedback from real outside testers.** *(Refreshed 2026-12-23 21:22 ET.)*

Phase 6 exit criteria are evaluated by `testing/phase6/check_phase6_exits.py --demo-evidence <path> --strict-spdx` (and `--feedback-evidence <path>` once real outside-tester feedback is collected). Dry-run schema checks pass **4/4** (`PHASE6-EXITS-1-4-DRYRUN: PASS (4/4 exits)`); live strict mode currently passes **3/4** (`Exits 1, 2, 3 PASS`; `Exit 4 FAIL — missing --feedback-evidence`).

The criteria are copied in short form from [PHASES.md](PHASES.md), section "Phase 6", which stays the authority.

## Exit criteria

| # | Criterion | Verification evidence (`2026-12-23`) | Status |
|---|---|---|---|
| 1 | At least 10 common Windows apps green in the corpus, with results published in the compatibility list | **PASS** — **23/24** pinned corpus apps green (`Works`, `>= 10` required; 1 `Unstable`: `sqlitebrowser-3.13.1-x86` with documented workaround and tested `sqlite-tools-3.55.0` alternative), **17** verified graceful-alternative categories, published in [COMPATIBILITY_LIST.md](../compat/COMPATIBILITY_LIST.md) (exact sync across `corpus.toml`, `compat_center.json`, `COMPATIBILITY_LIST.md`, and verified `Works` alternatives enforced by `compat.compat-list-sync-unit`), including a verified Windows PDF reader (`sumatrapdf-3.6.1-x64`) and browser/PDF feasibility note ([BROWSER_AND_PDF_FEASIBILITY.md](../compat/BROWSER_AND_PDF_FEASIBILITY.md)) | **PASS** |
| 2 | A public demo build boots and runs the demo apps in a recorded run | **PASS** — Recorded offline QEMU KVM (`-M q35,accel=kvm`, `-nic none`) run on the test PC (`installer/phase6_demo_proof.py`: `PHASE6-DEMO-EVIDENCE: PASS (accel=kvm, iso_ms=7206, wine_ms=13204, apps=7/7)`): UEFI hybrid Live ISO (`1d667e69bab2089551a41375462e60934ae886178de056c3082b56df9cc29da9`) booted in `7.206 s` (`WCOS-BOOT-OK`), and WCOS `7.3.9-wcos` + `wine-10.0` (non-root `uid=1001`, loopback-only) passed **7/7** demo apps (`0` failures) in `13.204 s`: `7zip-7zr-26.06`, `sqlite-tools-3.55.0`, `jq-1.8.2`, `ripgrep-16.0.0`, `plink-0.85`, `putty-0.85`, and `sumatrapdf-3.6.1-x64`. Latest refreshed UEFI hybrid Live ISO (`09fbef47c18f3a7810b85f49f1b53b13a807d7f7f7b9b757a0f8a759a36c2e3c`, pinning `wcos-shell-635d0c1`, `wcos-explorer-635d0c1`, constrained-RAM tuning, and the 7-file `tester-bundle`) also booted cleanly under OVMF+KVM (`-cdrom` `7.182 s`, raw USB `7.193 s`) and passed `phase5_security_verify.py verify-iso` (`PHASE5-LIVE-ISO-SECURITY: PASS`) and `release_security_audit.py --iso` (`PHASE6-RELEASE-SECURITY-AUDIT: PASS`) | **PASS** |
| 3 | Contribution guidelines are published, with SPDX headers and a `LICENSES/` folder in place | **PASS** — [CONTRIBUTING.md](../../CONTRIBUTING.md) and [LICENSES/MPL-2.0.txt](../../LICENSES/MPL-2.0.txt) (identical to root `LICENSE`) are in place, repo-wide first-party source SPDX coverage is **477/477 (100%, 0 missing)** under `--strict-spdx` (excluding third-party vendored crates in `security/rust-verifier/vendor/` and `shell/native/vendor/`), all **125/125** vendored Rust crates pass the offline OSI-permissive licence inventory (`security/scanner-proto/license_inventory.py`, `security.license-inventory-unit`), plus [THEME_AUTHORING.md](../shell/THEME_AUTHORING.md) for theme makers | **PASS** |
| 4 | Outside testers can follow the install guide and reach the desktop without help, recorded in test feedback | **PENDING** — Offline tester guides ([installer/README.md](../../installer/README.md), [LIVE_ISO_VERIFICATION.md](../security/LIVE_ISO_VERIFICATION.md), [HOW_TO_REPORT_APP_COMPAT.md](../compat/HOW_TO_REPORT_APP_COMPAT.md), and the 7-file `tester-bundle` with `QUICKSTART.md`), hardened feedback intake (`compat.feedback-intake-hardening-unit`), and the end-to-end offline dry-run pipeline (`compat.reporting-pipeline-e2e-unit`) are ready, but `check_phase6_exits.py` intentionally stays fail-closed until recorded feedback from real outside testers is supplied via `--feedback-evidence` | **PENDING** |

## Supporting Phase 6 polish verified (host-only & KVM)

- **Older-hardware & constrained-RAM KVM baseline (`kernel/baseline/PHASE6_OLDER_HW_REPORT.md`):** Measured offline under QEMU KVM (`-cpu SandyBridge -smp 2`, `-nic none`, Linux `7.3.9-wcos` + `wine-10.0`, 4/4 pinned `.exe` apps `rc=0`) with `quiet loglevel=3`, tuned `vm.*` sysctls, and pre-warmed Wine prefix template + persistent `wineserver -p30`:
  - `1024 MiB` RAM: kernel boot `3.46 s -> 0.76 s` (`-78.0%`), Wine prefix init `10,308 ms -> 192 ms` (`-98.1%`), end-to-end wall `23,386 ms -> 4,929 ms` (`-78.9%`), `810 MiB` still available after 4 apps.
  - `4096 MiB` RAM: kernel boot `3.90 s -> 0.77 s` (`-80.3%`), Wine prefix init `10,351 ms -> 139 ms` (`-98.7%`), end-to-end wall `23,540 ms -> 3,980 ms` (`-83.1%`), `3,728 MiB` still available after 4 apps.
  - Regression unit suite: `kernel.baseline.phase6-constrained-tuning-unit` (**PASS**).
- **Desktop shell UX, accessibility, HiDPI & structural polish (`shell/native/`):** Graceful-alternative cards, per-app opt-in offline `wcos-compat-report-v1` export (`0600`, live PII redaction, exact JSON preview), contextual Keyboard Shortcuts overlay (`F1`), unified Start search/jump, Settings contextual help/recovery quick-links, plain-language empty/error states in Compatibility Center and Files, full keyboard-only navigation + AT-SPI accessible names, and 150%/200% HiDPI scaling across all 3 themes (Aurora, Glass Silk, Dusk Ridges) — verified under headless `labwc` (`0` warnings, `0` `AF_INET`/`AF_INET6`, `0` orphans) by `shell.native.compat-center-ux-live`, `shell.native.start-findability-live`, `shell.native.phase6-structural-polish-live`, `shell.native.keyboard-a11y-live`, and `shell.native.hidpi-themes-live` (**PASS**).
- **Theme-maker validation (`shell/native/tests/test_theme_pack_validation.py`):** All three built-in themes (Aurora, Glass Silk, Dusk Ridges) verified for 7-token completeness, WCAG AA contrast, and offline/clean-room authoring rules (`shell.native.theme-pack-validation-unit`: **PASS**).
- **Offline security, licence inventory & release-readiness audit (`security/scanner-proto/release_security_audit.py`, `security/scanner-proto/license_inventory.py`, [PHASE6_RELEASE_SECURITY_CHECKLIST.md](../security/PHASE6_RELEASE_SECURITY_CHECKLIST.md)):** Verifies `LICENSES/MPL-2.0.txt` parity, 100% `security/` SPDX coverage, 125/125 vendored Rust crate OSI-permissive licence checks (`security.license-inventory-unit`: **PASS**, `0.38 s`), standing security/privacy defaults, zero-PII/zero-network opt-in report exports, `tester-bundle` manifest integrity, and optional Live-ISO verification (`security.release-security-audit-unit`: **PASS**); plus offline Ed25519 `sign-iso` / `verify-iso --require-signature` and [LIVE_ISO_VERIFICATION.md](../security/LIVE_ISO_VERIFICATION.md).
- **Compatibility, tester-reporting & Phase 6 exit suites (`testing/smoke/suite.toml`):**
  - `testing.phase6.exits-unit`: **PASS**
  - `testing.phase6.signoff-sync-unit`: **PASS**
  - `compat.demo-smoke-plan-unit`: **PASS**
  - `compat.tester-guide-links-unit`: **PASS**
  - `compat.reporting-pipeline-e2e-unit`: **PASS**
  - `compat.error-messages-unit`: **PASS**
  - `compat.feedback-intake-hardening-unit`: **PASS** (`0.19 s`)
  - `compat.compat-list-sync-unit`: **PASS** (`0.09 s`)
  - `installer.phase6-demo-proof-unit`: **PASS**
  - `shell.native.spdx-headers-unit`: **PASS**
  - `testing/phase6/check_phase6_exits.py --demo-evidence <box>/wcos-efi-build/phase6-demo/phase6_demo_evidence.json --strict-spdx`: **Exits 1, 2, 3 PASS (`spdx=477/477`, `0` missing); Exit 4 PENDING** (awaiting real outside-tester feedback).

## Remaining items before Phase 6 sign-off

1. **Exit 4 (required):** Collect recorded install-to-desktop test feedback from outside testers following the published guides and re-run `testing/phase6/check_phase6_exits.py --demo-evidence <path> --feedback-evidence <path> --strict-spdx` until all **4/4** exits report **PASS**.
2. **Public release gates (tracked separately, do not block preview USB testing):** Secure Boot release key provisioning, human legal/corresponding-source review for GPL/LGPL bundled components (Linux kernel, Wine, GTK 4) before broad binary redistribution, and a full `gitleaks` pass alongside `privacy_lint.py`.
3. **Final sign-off:** Coordinator reviews the 4/4 live pass and updates this record's status from **PENDING** to **SIGNED OFF**.
