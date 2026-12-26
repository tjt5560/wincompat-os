# Phase 7 Security Boundary Spec: Optional Phone Link (`P7-41`)
<!-- SPDX-License-Identifier: MPL-2.0 -->

Clean-room security boundary specification for **`P7-41` (Optional Phone Link — Android/iOS)**. Designed to be **opt-in**, **LAN-only**, **zero-cloud**, **zero-telemetry**, and **fail-closed**, following [Clean-Room & IP Guidelines](../CLEAN_ROOM_AND_IP_GUIDELINES.md), [WCOS Firewall](FIREWALL.md), and [Phase 7 Preview & LAN Drop Spec](PHASE7_PREVIEW_AND_LAN_DROP_SECURITY_SPEC.md).

## 1. Default Posture & Pairing Boundary (`wcos-phone-link-v1`)

1. **Off by default (`enabled: false`):** the Phone Link service is stopped and opens zero inbound ports until the user explicitly enables it in Settings.
2. **LAN-only transport (zero cloud relay):** binds exclusively to local RFC1918 / link-local / IPv6 ULA LAN interfaces with TLS 1.3 mutual authentication (`tls_min_version: "TLSv1.3"`). Never contacts vendor cloud relays, never requires an account, and sets `telemetry_enabled: false`.
3. **Explicit QR + 6-digit SAS pairing:** pairing displays a short-lived local QR code (valid `<= 120 s`) plus a 6-digit Short Authentication String (SAS) verified on both devices. Pinned peer Ed25519/ECDSA public keys are stored locally (`0600`, `O_NOFOLLOW`) with zero private-key export.

## 2. Per-Capability Toggles & Instant Revoke

- Every paired phone has independent, **deny-by-default** capability toggles (aligned with `P7-24` `wcos-app-permissions-v1`):
  - `notifications` (read-only phone notification mirror; sensitive lock-screen notifications redacted by default).
  - `file_transfer` (routes through the same `P7-32` `wcos_scan` pre-accept gate and `~/Downloads/NearbyDrop/` containment).
  - `clipboard_sync` (**off by default**; when explicitly enabled, honors `P7-04` secret-skipping and never transmits password-manager or PEM private-key payloads).
  - `media_controls` (local play/pause/volume only; never grants mic/camera/screen capture).
- **Instant unpair & revoke:** one-click **Unpair** immediately closes active TLS sessions, deletes the pinned peer certificate, removes the scoped LAN-only `nftables` rule, and records a redacted receipt in `P7-26` (`app_receipts.py`).
