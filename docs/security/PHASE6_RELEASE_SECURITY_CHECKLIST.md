# Phase 6 Pre-Release Security & Privacy Checklist
<!-- SPDX-License-Identifier: MPL-2.0 -->

This checklist separates security and privacy controls that are **already
verified for preview Live-USB testers** from the **remaining public-release
gates** required before a general public release.

---

## 1. Verified for Preview USB Testers (Green Today)

All items below are checked automatically offline by
`security/scanner-proto/release_security_audit.py` and the fast security unit
and smoke suites:

1. **License & SPDX compliance (Phase 6 Exit 3)**
   - Canonical `LICENSES/MPL-2.0.txt` matches root `LICENSE` byte-for-byte.
   - `CONTRIBUTING.md` (DCO + clean-room onboarding) is present.
   - **100%** of first-party source files under `security/` (excluding third-party
     vendored crates) carry `SPDX-License-Identifier` headers.
2. **Standing security & privacy defaults**
   - **Firewall:** Inbound traffic is default-deny (`policy drop`), outbound
     per-app blocks default to `reject`, and `wineserver` stays isolated.
   - **Scan-on-open (DN-0005):** Real-time `fanotify` open-gate defaults to
     **OFF** (`enabled: false`) until the dedicated `wcos-data` partition is
     deployed and verified end-to-end.
   - **Telemetry (DN-0006 / ADR-0005):** Telemetry defaults to **OFF**
     (`telemetry_enabled: false`) across both the security broker and OOBE.
   - **Update server:** `OFFICIAL_SOURCE` in `wcos_update_check.py` remains
     empty (`""`); zero network requests occur on boot or in the background.
   - **Safe malware test hygiene:** Zero raw EICAR strings are committed
     anywhere in the repository; test strings are synthesized at test runtime.
3. **Offline Live-ISO & tester-bundle verification**
   - `phase5_security_verify.py verify-iso` verifies the `.sha256` sidecar,
     UEFI/GPT/El Torito layout, `live/SHA256SUMS`, `live/tester-bundle/MANIFEST.sha256`,
     FAT32 ESP EFI/kernel/initramfs digests, `editor no`, `wcos.offline=1`,
     and zero secret leakage.
   - `phase5_security_verify.py sign-iso` supports offline Ed25519 detached
     signing (`WCOS-LIVE-ISO-v1\0`) with fail-closed verification.
   - Plain-language tester instructions are published in
     `docs/security/LIVE_ISO_VERIFICATION.md`.
4. **Opt-in Compatibility Center reports & offline theme guarantees**
   - `compat/apps/compat_report.py` and `shell/native/src/compat_report.rs`
     have zero network imports, default to `opt_in=False` (fail-closed), redact
     emails, personal paths, IPv4 addresses, MAC addresses, UUIDs, and API
     tokens before preview/save, and write local exports atomically with mode
     `0600`.
   - `docs/shell/THEME_AUTHORING.md` enforces original assets, MPL-2.0
     licensing, and zero external URLs or network calls.

---

## 2. Remaining Public-Release Gates (Before General Public Release)

Preview USB images may be shared with testers once Section 1 is green, with
these limitations stated plainly. General public release requires completing:

1. **Production Secure Boot & Release Signing Keys**
   - Provision offline production signing keys (separate from developer test
     keys), sign `BOOTX64.EFI` and `systemd-bootx64.efi` with PE/COFF
     Authenticode, and ship an Ed25519 detached `.sig` alongside every release
     ISO so `verify-iso --require-signature --require-authenticode` passes.
   - Early preview ISOs honestly report `"all_efi_authenticode_present": false`
     and `"signature_verified": false` until production keys are provisioned.
2. **Third-Party & GTK Licence Review**
   - **Automated offline inventory (verified & chained):** `security/scanner-proto/license_inventory.py`
     (`wcos-phase6-license-inventory-v1`, chained automatically by
     `release_security_audit.py`) audits all **125** vendored Rust crates
     (`31` in `security/rust-verifier/vendor/`, `94` in `shell/native/vendor/`)
     against an OSI permissive-licence allowlist and verifies documented notice
     coverage for WCOS (`MPL-2.0`), Linux (`GPL-2.0-only`), Wine
     (`LGPL-2.1-or-later`), and GTK 4 (`LGPL-2.1-or-later`). See
     `docs/security/THIRD_PARTY_REDISTRIBUTION.md` for the full crate breakdown
     and GPL/LGPL redistribution obligations. `security/scanner-proto/source_offer_audit.py`
     (`wcos-phase6-source-offer-audit-v1`, also chained by `release_security_audit.py`)
     validates pinned Linux/Wine/GTK 4 metadata, dynamic-linking boundaries, optional
     release source-offer manifests, and emits a machine-readable legal-review checklist
     artifact (`wcos-phase6-legal-review-checklist-v1`).
   - **Remaining human legal gate:** Package the GPL/LGPL corresponding-source
     or written-offer archive and confirm dynamic-linking compliance for GTK 4
     and Wine before publishing binary release archives broadly.
3. **Full `gitleaks` Repository & History Scan**
   - **Automated offline pre-check (verified & chained):**
     `security/scanner-proto/secret_leak_audit.py`
     (`wcos-phase6-secret-leak-audit-v1`, chained automatically by
     `release_security_audit.py`) complements `privacy_lint.py` by scanning
     Phase 6 release docs, staged `tester-bundle` payloads, and first-party
     runtime scripts for private keys, API tokens, JWTs, credentialed URLs, and
     hardcoded credentials.
   - **Remaining CI gate:** Run `gitleaks` (full git history + working tree) on
     a runner where the `gitleaks` binary is installed before public release.
4. **Official Update Server Decision**
   - Keep `OFFICIAL_SOURCE = ""` until the project owner approves a signed
     update-mirror endpoint and key-rotation policy.

---

## 3. Running the Offline Release Security Audit

```bash
python3 security/scanner-proto/release_security_audit.py \
  --iso /path/to/wcos-live-x86_64.iso \
  --out /tmp/wcos-phase6-release-audit.json

python3 security/scanner-proto/license_inventory.py \
  --out /tmp/wcos-phase6-license-inventory.json

python3 security/scanner-proto/release_security_preflight.py \
  --out /tmp/wcos-phase6-release-preflight.json
```

Exit code `0` means all Section 1 checks (and optional ISO verification)
passed; exit code `2` indicates a fail-closed rejection with the exact failing
check named in the output.
