# Phase 5 Secure Boot / Live-USB Verifier & USB Log Redaction Gate
<!-- SPDX-License-Identifier: MPL-2.0 -->

`security/scanner-proto/live_usb_trust.py` provides two standalone, host-only, fail-closed Phase 5 trust gates with zero networking imports, implementing `installer/M1_SPEC.md` criteria 7 & 8 and ADR-0005.

## 1. Secure Boot & Live-USB Artifact Verifier (Criterion 8)

`verify_live_usb_tree()` verifies a live-USB / ISO directory tree fail-closed before release or boot:
- **Domain-separated Ed25519 signature:** Verifies `live-usb-manifest.sig` (`wcos-live-usb-sig-v1 <key_id> <base64-sig>`) over `b"WCOS-LIVE-USB-v1\x00" + raw_manifest_json` against trusted public keys (`definitions.load_keys()`).
- **Secure Boot metadata:** Enforces `secure_boot.required == true`, `secure_boot.unsigned_fallback_allowed == false`, an allowed signing scheme (`uefi-authenticode+ed25519` or `uefi-mok+ed25519`), and exact `signer_cert_sha256 == secure_boot.db_cert_sha256` on every boot artifact (`efi_shim`, `efi_bootloader`, `uki_kernel`, `kernel`).
- **PE/COFF Authenticode Security Directory check:** Parses each `pe_signed` EFI/boot binary and rejects unsigned or malformed binaries lacking a valid `MZ`/`PE\0\0` PE32/PE32+ header and an in-bounds `WIN_CERTIFICATE` PKCS#7 (`0x0002`) Security Directory.
- **Complete artifact & tree audit:** Streams SHA-256 and exact byte sizes via component-wise `O_NOFOLLOW`, enforces ADR-0005 `privacy_defaults` via `installer_image_verify.validate_privacy_defaults()`, and rejects symlinks or any unlisted `.efi` binary anywhere under `EFI/`.

## 2. "Save Log to USB" PII & Secret Redaction Gate (Criterion 7 + ADR-0005)

`save_redacted_log_to_usb()` scrubs installer error logs before writing them locally to a user's USB drive:
- Redacts PEM private keys, API tokens, `Authorization` headers, URL credentials, password/secret/Wi-Fi key-value pairs, email addresses, non-loopback IPv4/IPv6 addresses, MAC addresses, Unix/Windows home paths, hardware/disk serials/SSIDs, and caller-supplied local literals (hostname, username).
- Runs a fail-closed post-redaction `audit_redacted_log()` pass and refuses to write (`redaction_leak`) if any sensitive pattern survives.
- Refuses `/dev`, `/proc`, `/sys`, symlinked USB directories, path-traversal filenames, and logs over 2 MiB; writes atomically (`fsync` + `os.replace`) with a zero-network-upload header.

## CLI & Tests

```sh
python3 security/scanner-proto/live_usb_trust.py verify-usb --usb-root <dir> --keys <keys_dir>
python3 security/scanner-proto/live_usb_trust.py redact-log --in-log <raw.log> --usb-dir <usb_dir>
python3 security/scanner-proto/live_usb_trust.py audit-log --log <usb_log>
PYTHONDONTWRITEBYTECODE=1 python3 -W error::ResourceWarning security/scanner-proto/tests/test_live_usb_trust.py -v
```
