# Phase 6 sign-off record — PENDING (2026-12-23)

**Status:** **PENDING — 3/4 Phase 6 exit criteria verified PASS (`Exits 1–3`); Exit 4 stays fail-closed pending recorded feedback from real outside testers.**

Phase 6 exit criteria are evaluated by `testing/phase6/check_phase6_exits.py --demo-evidence <path> --strict-spdx` (and `--feedback-evidence <path>` once real outside-tester feedback is collected). Dry-run schema checks pass **4/4** (`PHASE6-EXITS-1-4-DRYRUN: PASS (4/4 exits)`); live strict mode currently passes **3/4** (`Exits 1, 2, 3 PASS`; `Exit 4 FAIL — missing --feedback-evidence`).

The criteria are copied in short form from [PHASES.md](PHASES.md), section "Phase 6", which stays the authority.

## Exit criteria

| # | Criterion | Verification evidence (`2026-12-23`) | Status |
|---|---|---|---|
| 1 | At least 10 common Windows apps green in the corpus, with results published in the compatibility list | **PASS** — **23/24** pinned corpus apps green (`Works`, `>= 10` required; 1 `Unstable`: `sqlitebrowser-3.13.1-x86`), published in [COMPATIBILITY_LIST.md](../compat/COMPATIBILITY_LIST.md) (byte-for-byte parity enforced against `compat/apps/compat_center.json` by `test_compatibility_list_doc_parity`), including a verified Windows PDF reader (`sumatrapdf-3.6.1-x64`) and browser/PDF feasibility note ([BROWSER_AND_PDF_FEASIBILITY.md](../compat/BROWSER_AND_PDF_FEASIBILITY.md)) | **PASS** |
| 2 | A public demo build boots and runs the demo apps in a recorded run | **PASS** — Recorded offline QEMU KVM (`-M q35,accel=kvm`, `-nic none`) run on the test PC (`installer/phase6_demo_proof.py`: `PHASE6-DEMO-EVIDENCE: PASS (accel=kvm, iso_ms=7206, wine_ms=13204, apps=7/7)`): UEFI hybrid Live ISO (`1d667e69bab2089551a41375462e60934ae886178de056c3082b56df9cc29da9`) booted in `7.206 s` (`WCOS-BOOT-OK`), and WCOS `7.3.9-wcos` + `wine-10.0` (non-root `uid=1001`, loopback-only) passed **7/7** demo apps (`0` failures) in `13.204 s`: `7zip-7zr-26.06`, `sqlite-tools-3.55.0`, `jq-1.8.2`, `ripgrep-16.0.0`, `plink-0.85`, `putty-0.85`, and `sumatrapdf-3.6.1-x64` | **PASS** |
| 3 | Contribution guidelines are published, with SPDX headers and a `LICENSES/` folder in place | **PASS** — [CONTRIBUTING.md](../../CONTRIBUTING.md) and [LICENSES/MPL-2.0.txt](../../LICENSES/MPL-2.0.txt) (identical to root `LICENSE`) are in place, and repo-wide first-party source SPDX coverage is **462/462 (100%, 0 missing)** under `--strict-spdx` (excluding third-party vendored crates in `security/rust-verifier/vendor/` and `shell/native/vendor/`), plus [THEME_AUTHORING.md](../shell/THEME_AUTHORING.md) for theme makers | **PASS** |
| 4 | Outside testers can follow the install guide and reach the desktop without help, recorded in test feedback | **PENDING** — Offline tester guides ([installer/README.md](../../installer/README.md), [LIVE_ISO_VERIFICATION.md](../security/LIVE_ISO_VERIFICATION.md), and bundled `QUICKSTART.md` in the 6-file `tester-bundle`) plus the synthetic dry-run triage fixture (`compat/apps/fixtures/phase6_feedback_triage_dryrun.json`) are ready, but `check_phase6_exits.py` intentionally stays fail-closed until recorded feedback from real outside testers is supplied via `--feedback-evidence` | **PENDING** |

## Supporting Phase 6 polish verified (host-only)

- **Compatibility Center UX & opt-in reporting (`shell/native/`):** Graceful-alternative cards, per-app opt-in offline `wcos-compat-report-v1` export (`0600`, live PII redaction, exact JSON preview), contextual Keyboard Shortcuts overlay (`F1`), and unified Start search/jump into Settings, Compatibility Center, and Shortcuts — verified by `shell.native.compat-center-ux-live` (`PASS`, `6.29 s`) and `shell.native.start-findability-live` (`PASS`, `10.74 s`) under headless `labwc` (`0` warnings, `0` `AF_INET`/`AF_INET6`, `0` orphans).
- **Theme-maker validation (`shell/native/tests/test_theme_pack_validation.py`):** All three built-in themes (Aurora, Glass Silk, Dusk Ridges) verified for 7-token completeness, WCAG AA contrast, and offline/clean-room authoring rules (`shell.native.theme-pack-validation-unit`: **PASS**).
- **Offline ISO verification & signing (`security/scanner-proto/phase5_security_verify.py`):** Added offline Ed25519 `sign-iso` + `verify-iso --require-signature` round-trip verification and [LIVE_ISO_VERIFICATION.md](../security/LIVE_ISO_VERIFICATION.md) for outside testers.
- **Automated Phase 6 exit checker (`testing/phase6/check_phase6_exits.py`):**
  - `testing.phase6.exits-unit`: **PASS** (`7/7` unit tests)
  - `installer.phase6-demo-proof-unit`: **PASS** (`5/5` unit tests)
  - `shell.native.spdx-headers-unit`: **PASS** (`73/73` `shell/` files covered)
  - `testing/phase6/check_phase6_exits.py --demo-evidence <box>/wcos-efi-build/phase6-demo/phase6_demo_evidence.json --strict-spdx`: **Exits 1, 2, 3 PASS; Exit 4 PENDING** (awaiting real outside-tester feedback).

## Remaining items before Phase 6 sign-off

1. **Exit 4 (required):** Collect recorded install-to-desktop test feedback from outside testers following the published guides and re-run `testing/phase6/check_phase6_exits.py --demo-evidence <path> --feedback-evidence <path> --strict-spdx` until all **4/4** exits report **PASS**.
2. **Public release gates (tracked separately, do not block preview USB testing):** Secure Boot release key provisioning, GTK licence review for public redistribution, and a full `gitleaks` pass alongside `privacy_lint.py`.
3. **Final sign-off:** Coordinator reviews the 4/4 live pass and updates this record's status from **PENDING** to **SIGNED OFF**.
