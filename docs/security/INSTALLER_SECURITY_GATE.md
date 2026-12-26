# Phase 5 Installer Security & Encryption Policy Gate
<!-- SPDX-License-Identifier: MPL-2.0 -->

`security/scanner-proto/installer_security_gate.py` is a standalone, host-only, fail-closed policy and trust-handoff gate with zero networking imports (`socket`, `http`, `urllib`, `ssl`, etc.). It enforces the security defaults from `installer/M1_SPEC.md` and `docs/adr/0005-privacy-defaults.md` before and after offline installation.

## What It Enforces

1. **LUKS2 encryption on by default + optional TPM2 & recovery-key export (zero secrets in logs):**
   - Requires `encryption.enabled == true` by default with `format == "luks2"`, `cipher` in `{"aes-xts-plain64" (512-bit), "xchacha12,aes-adiantum-plain64" (256-bit)}`, `kdf == "argon2id"`, and `"wcos-data"` included in `target_partitions` (refusing firmware/live partitions `WCOS-ESP`, `WCOS-LIVE-ESP`, `WCOS-LIVE-LOGS`).
   - Disabling encryption requires `explicit_unencrypted_opt_out == true` and a non-empty `opt_out_reason`, and forbids enabling `tpm2_auto_unlock` or `recovery_key_export` on unencrypted volumes.
   - Optional `tpm2_auto_unlock == true` requires binding PCR `7` (Secure Boot policy state) plus a fallback unlock path (`passphrase_configured` or `recovery_key_export`).
   - Rejects any raw secret keys (`passphrase`, `password`, `recovery_key`, `luks_key`, `email`, etc.) anywhere inside policy JSON.
   - `export_recovery_key()` writes a 128-bit recovery key atomically (`O_NOFOLLOW`, mode `0600`, refusing `/dev`, `/proc`, `/sys`, symlinks, and path traversal) and returns only a secret-free receipt with a domain-separated SHA-256 fingerprint (`WCOS-RECOVERY-KEY-FP-v1\0`).
   - `audit_installer_log_no_secrets()` combines `live_usb_trust.audit_redacted_log()` with LUKS2/recovery-key detectors to fail closed if any secret leaks into installer logs or receipts.
2. **Anonymous updates on by default with explicit opt-out (ADR-0005 item 7):**
   - Requires `updates.updates_enabled == true` and `updates.anonymous_only == true` by default, with `update_server_url == ""` during offline install.
   - Setting `updates_enabled == false` fails closed unless `explicit_opt_out == true`.
3. **Zero telemetry, zero bloat, local-only account (ADR-0005 items 1–6, 8; M1 criteria 11–14):**
   - Enforces `telemetry_enabled == false`, `diagnostics_local_only == true`, `diagnostic_reports == false`, `ads_and_promotions == false`, `bundled_third_party_apps == false`, `security_cloud_lookups == false`, `security_sample_upload == false`, `location_services == false`, `default_search_engine == null`, and `installer_network_egress == "none"`.
   - Enforces `account_type == "local"`, `online_account_required == false`, `online_account_prompted == false`, and `email_requested == false`.
4. **Signed live-USB-to-installed-root trust handoff:**
   - `verify_live_usb_to_root_handoff()` chains `live_usb_trust.verify_live_usb_tree()` (Secure Boot + PE/COFF + Ed25519 `WCOS-LIVE-USB-v1\0`), `installer_image_verify.verify_and_open_verified_image()` (Ed25519 `WCOS-INSTALLER-IMAGE-v1\0` + ADR-0005 + positive `security_epoch`), exact SHA-256/size binding between live-USB `installer_image`, signed bundle, and installed root file (`O_NOFOLLOW`), and optional `ab_slot_policy.validate_ab_state()` slot verification, emitting a secret-audited `wcos-installer-trust-handoff-v1` receipt.

## CLI & Unit Tests

```sh
python3 security/scanner-proto/installer_security_gate.py validate-policy --policy policy.json
python3 security/scanner-proto/installer_security_gate.py export-recovery-key --out-dir /path/to/usb
python3 security/scanner-proto/installer_security_gate.py audit-log --log installer.log
python3 security/scanner-proto/installer_security_gate.py verify-handoff \
  --usb-root usb/ --bundle bundle/ --keys keys/ --policy policy.json \
  --installed-root slot-a.img --slot-state ab-state.json --out-receipt trust-handoff.json

PYTHONDONTWRITEBYTECODE=1 python3 -W error::ResourceWarning \
  security/scanner-proto/tests/test_installer_security_gate.py -v
```

## Broker Runtime Boundary

`installer_security_gate.py` is standalone and is **not** imported by `wcos_dbus.py` or `engine_worker.py`, so `testing/contracts/test_security_broker_contract.py` stays unchanged (`18/18`).
