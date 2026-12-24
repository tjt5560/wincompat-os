# Phase 6 sign-off record — PENDING (2026-12-23)

**Status:** **PENDING — 3/4 Phase 6 exit criteria verified PASS (`Exits 1–3`); Exit 4 stays fail-closed pending recorded feedback from real outside testers.** *(Refreshed 2026-12-23 20:32 ET.)*

Phase 6 exit criteria are evaluated by `testing/phase6/check_phase6_exits.py --demo-evidence <path> --strict-spdx` (and `--feedback-evidence <path>` once real outside-tester feedback is collected). Dry-run schema checks pass **4/4** (`PHASE6-EXITS-1-4-DRYRUN: PASS (4/4 exits)`); live strict mode currently passes **3/4** (`Exits 1, 2, 3 PASS`; `Exit 4 FAIL — missing --feedback-evidence`).

The criteria are copied in short form from [PHASES.md](PHASES.md), section "Phase 6", which stays the authority.

## Exit criteria

| # | Criterion | Verification evidence (`2026-12-23`) | Status |
|---|---|---|---|
| 1 | At least 10 common Windows apps green in the corpus, with results published in the compatibility list | **PASS** — **23/24** pinned corpus apps green (`Works`, `>= 10` required; 1 `Unstable`: `sqlitebrowser-3.13.1-x86` with documented workaround and tested `sqlite-tools-3.55.0` alternative), **17** verified graceful-alternative categories, published in [COMPATIBILITY_LIST.md](../compat/COMPATIBILITY_LIST.md) (byte-for-byte parity enforced against `compat/apps/compat_center.json` by `test_compatibility_list_doc_parity`), including a verified Windows PDF reader (`sumatrapdf-3.6.1-x64`) and browser/PDF feasibility note ([BROWSER_AND_PDF_FEASIBILITY.md](../compat/BROWSER_AND_PDF_FEASIBILITY.md)) | **PASS** |
| 2 | A public demo build boots and runs the demo apps in a recorded run | **PASS** — Recorded offline QEMU KVM (`-M q35,accel=kvm`, `-nic none`) run on the test PC (`installer/phase6_demo_proof.py`: `PHASE6-DEMO-EVIDENCE: PASS (accel=kvm, iso_ms=7206, wine_ms=13204, apps=7/7)`): UEFI hybrid Live ISO (`1d667e69bab2089551a41375462e60934ae886178de056c3082b56df9cc29da9`) booted in `7.206 s` (`WCOS-BOOT-OK`), and WCOS `7.3.9-wcos` + `wine-10.0` (non-root `uid=1001`, loopback-only) passed **7/7** demo apps (`0` failures) in `13.204 s`: `7zip-7zr-26.06`, `sqlite-tools-3.55.0`, `jq-1.8.2`, `ripgrep-16.0.0`, `plink-0.85`, `putty-0.85`, and `sumatrapdf-3.6.1-x64`. Refreshed UEFI hybrid Live ISO (`7803d08e027d5a68c5eedc64ebc8bea7a8c2490f04e20ccaba1612845eab2548`, pinning `wcos-shell-390c15e` + 6-file `tester-bundle`) also booted cleanly under OVMF+KVM (`-cdrom` `7.201 s`, raw USB `6.962 s`) and passed `phase5_security_verify.py verify-iso` (`PHASE5-LIVE-ISO-SECURITY: PASS`) | **PASS** |
| 3 | Contribution guidelines are published, with SPDX headers and a `LICENSES/` folder in place | **PASS** — [CONTRIBUTING.md](../../CONTRIBUTING.md) and [LICENSES/MPL-2.0.txt](../../LICENSES/MPL-2.0.txt) (identical to root `LICENSE`) are in place, and repo-wide first-party source SPDX coverage is **468/468 (100%, 0 missing)** under `--strict-spdx` (excluding third-party vendored crates in `security/rust-verifier/vendor/` and `shell/native/vendor/`), plus [THEME_AUTHORING.md](../shell/THEME_AUTHORING.md) for theme makers | **PASS** |
| 4 | Outside testers can follow the install guide and reach the desktop without help, recorded in test feedback | **PENDING** — Offline tester guides ([installer/README.md](../../installer/README.md), [LIVE_ISO_VERIFICATION.md](../security/LIVE_ISO_VERIFICATION.md), [HOW_TO_REPORT_APP_COMPAT.md](../compat/HOW_TO_REPORT_APP_COMPAT.md), and bundled `QUICKSTART.md` in the 6-file `tester-bundle`) plus the synthetic dry-run triage fixture (`compat/apps/fixtures/phase6_feedback_triage_dryrun.json`) are ready, but `check_phase6_exits.py` intentionally stays fail-closed until recorded feedback from real outside testers is supplied via `--feedback-evidence` | **PENDING** |

## Supporting Phase 6 polish verified (host-only & KVM)

- **Older-hardware & constrained-RAM KVM baseline (`kernel/baseline/PHASE6_OLDER_HW_REPORT.md`):** Measured offline under QEMU KVM (`-cpu SandyBridge -smp 2`, `-nic none`, Linux `7.3.9-wcos` + `wine-10.0`, 4/4 pinned `.exe` apps `rc=0`) with `quiet loglevel=3`, tuned `vm.*` sysctls, and pre-warmed Wine prefix template + persistent `wineserver -p30`:
  - `1024 MiB` RAM: kernel boot `3.46 s -> 0.76 s` (`-78.0%`), Wine prefix init `10,308 ms -> 192 ms` (`-98.1%`), end-to-end wall `23,386 ms -> 4,929 ms` (`-78.9%`), `810 MiB` still available after 4 apps.
  - `4096 MiB` RAM: kernel boot `3.90 s -> 0.77 s` (`-80.3%`), Wine prefix init `10,351 ms -> 139 ms` (`-98.7%`), end-to-end wall `23,540 ms -> 3,980 ms` (`-83.1%`), `3,728 MiB` still available after 4 apps.
  - Regression unit suite: `kernel.baseline.phase6-constrained-tuning-unit` (**PASS**, `0.06 s`).
- **Desktop shell UX, findability & structural polish (`shell/native/`):** Graceful-alternative cards, per-app opt-in offline `wcos-compat-report-v1` export (`0600`, live PII redaction, exact JSON preview), contextual Keyboard Shortcuts overlay (`F1`), unified Start search/jump, Settings contextual help/recovery quick-links, and plain-language empty/error states in Compatibility Center and Files — verified under headless `labwc` (`0` warnings, `0` `AF_INET`/`AF_INET6`, `0` orphans) by `shell.native.compat-center-ux-live` (**PASS**, `6.14 s`), `shell.native.start-findability-live` (**PASS**, `10.84 s`), and `shell.native.phase6-structural-polish-live` (**PASS**, `14.71 s`).
- **Theme-maker validation (`shell/native/tests/test_theme_pack_validation.py`):** All three built-in themes (Aurora, Glass Silk, Dusk Ridges) verified for 7-token completeness, WCAG AA contrast, and offline/clean-room authoring rules (`shell.native.theme-pack-validation-unit`: **PASS**, `0.05 s`).
- **Offline security & release-readiness audit (`security/scanner-proto/release_security_audit.py`, [PHASE6_RELEASE_SECURITY_CHECKLIST.md](../security/PHASE6_RELEASE_SECURITY_CHECKLIST.md)):** Verifies `LICENSES/MPL-2.0.txt` parity, 100% `security/` SPDX coverage, standing security/privacy defaults, zero-PII/zero-network opt-in report exports, `tester-bundle` manifest integrity, and optional Live-ISO verification (`security.release-security-audit-unit`: **PASS**, `0.29 s`); plus offline Ed25519 `sign-iso` / `verify-iso --require-signature` and [LIVE_ISO_VERIFICATION.md](../security/LIVE_ISO_VERIFICATION.md).
- **Tester guide & Phase 6 exit suites (`testing/smoke/suite.toml`):**
  - `testing.phase6.exits-unit`: **PASS** (`7/7` unit tests)
  - `compat.demo-smoke-plan-unit`: **PASS** (`8/8` unit tests)
  - `compat.tester-guide-links-unit`: **PASS** (`3/3` unit tests)
  - `installer.phase6-demo-proof-unit`: **PASS** (`5/5` unit tests)
  - `shell.native.spdx-headers-unit`: **PASS** (`73/73` `shell/` files covered)
  - `testing/phase6/check_phase6_exits.py --demo-evidence <box>/wcos-efi-build/phase6-demo/phase6_demo_evidence.json --strict-spdx`: **Exits 1, 2, 3 PASS (`spdx=468/468`); Exit 4 PENDING** (awaiting real outside-tester feedback).

## Remaining items before Phase 6 sign-off

1. **Exit 4 (required):** Collect recorded install-to-desktop test feedback from outside testers following the published guides and re-run `testing/phase6/check_phase6_exits.py --demo-evidence <path> --feedback-evidence <path> --strict-spdx` until all **4/4** exits report **PASS**.
2. **Public release gates (tracked separately, do not block preview USB testing):** Secure Boot release key provisioning, GTK licence review for public redistribution, and a full `gitleaks` pass alongside `privacy_lint.py`.
3. **Final sign-off:** Coordinator reviews the 4/4 live pass and updates this record's status from **PENDING** to **SIGNED OFF**.
