# Phase 5 Installer Image Trust & ADR-0005 Gate
<!-- SPDX-License-Identifier: MPL-2.0 -->

Status: implemented (host-only verification helper & tests; installer disk-writer integration queued with Kernel's `installer/` work).

## Purpose

Before the Phase 5 installer writes any OS image to a target disk (or A/B system slot), it must pass a fail-closed trust and privacy check in `security/scanner-proto/installer_image_verify.py`:

1. **Ed25519 signature verification with domain separation:** `manifest.sig` (`wcos-image-sig-v1 <key_id> <base64-sig>`) must verify over `b"WCOS-INSTALLER-IMAGE-v1\x00" + raw_manifest_json` using a trusted, non-revoked public key loaded from the trusted keys directory (`definitions.load_keys`). The `key_id` in `manifest.sig` must match `signing_key_id` in `manifest.json`.
   - Domain separation ensures neither a definitions signature (`WCOS-DEFS-v1`) nor a precompiled YARA pack signature (`WCOS-COMPILED-RULES-v1\x00`) can verify as an installer image.
2. **ADR-0005 privacy and zero-egress enforcement:** Every signed installer manifest carries a required `privacy_defaults` object. Any violation refuses the install before opening or writing any target disk:
   - `telemetry_enabled`: `false` (ADR-0005 §1)
   - `diagnostics_local_only`: `true` (ADR-0005 §2)
   - `ads_and_promotions`: `false` (ADR-0005 §3)
   - `bundled_third_party_apps`: `false` (ADR-0005 §4)
   - `online_account_required`: `false` (ADR-0005 §5)
   - `default_search_engine`: `null` (ADR-0005 §6 — no preselected search engine)
   - `security_cloud_lookups`: `false` (ADR-0005 §8)
   - `security_sample_upload`: `false` (ADR-0005 §8)
   - `installer_network_egress`: `"none"` (Installer M1 criteria 11 & 12 — offline install, zero network)
   - `anonymous_update_checks_default`: boolean (`true` or `false`, ADR-0005 §7)
3. **TOCTOU-safe SHA-256 verification:** `verify_and_open_verified_image()` opens `image_file` (basename only, no path separators) with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | O_NOCTTY`, checks `S_ISREG`, verifies exact byte length and streaming SHA-256 with `hmac.compare_digest`, rewinds the descriptor to offset 0, and hands the open read-only FD to the caller so the installer writer never re-opens the image by path.
4. **Optional build-manifest binding:** When `build_manifest_sha256` is supplied, the verifier binds the signed installer bundle to the exact `kernel/systemd-image/build_manifest.py` output digest.
5. **Zero network I/O:** `installer_image_verify.py` imports no networking modules (`socket`, `http`, `urllib`, `ssl`) and performs no outbound connections.

## CLI

```sh
python3 security/scanner-proto/installer_image_verify.py verify \
  --bundle /path/to/install-bundle \
  --keys /etc/wcos/security/keys \
  [--build-manifest-sha256 <64-hex>] [--json]

python3 security/scanner-proto/installer_image_verify.py check-privacy \
  --file /path/to/privacy_defaults.json
```

Exit status is `0` on verified pass and `2` on any fail-closed rejection.

## Broker runtime boundary

`installer_image_verify.py` is standalone and is **not** imported by `wcos_dbus.py` or `engine_worker.py`, so `testing/contracts/test_security_broker_contract.py` stays unchanged (`18/18`).
