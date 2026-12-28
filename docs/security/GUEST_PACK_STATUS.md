<!-- SPDX-License-Identifier: MPL-2.0 -->
# Disposable Guest Verification: Compiled Rule Pack Status

`security/scanner-proto/guest_pack_status/` provides a test-only, injectable `--extra-units` bundle for verifying `wcos_defs.py pack-status` (`0c09e0ff`) and `security_center_status.py --pack-status` (`6594b311`) inside a disposable desktop QEMU guest without modifying the built OS image or enabling `--pack-status` by default.

## Staging and running

1. Stage the injection directory from a clean committed checkout:
   ```bash
   python3 -B security/scanner-proto/guest_pack_status/verify_pack_status.py --stage /tmp/wcos-pack-status-extra
   ```
2. Boot a disposable overlay of the desktop image with `run-uefi-qemu.sh --extra-units /tmp/wcos-pack-status-extra`.
3. `wcos-pack-status-test.service` runs before `wcos-selftest.service` and emits `PACK-STATUS: RESULT GUEST PASS` on success.

## Checks performed

- `bundle-integrity`: verifies SHA-256 of every staged file against `manifest.json`.
- `default-omits-pack-status`: confirms `wcos_defs.py status --json` and default `security_center_status.py` omit `pack_status` and leave `overall: "protected"`.
- `absent-and-valid-readonly`: verifies `absent` and `valid` states on a `0555` definitions store (confirming zero writes and no `store.lock` creation) and exact field parity between `wcos_defs.py pack-status` and `security_center_status.py --pack-status`.
- `mismatch-skipped-invalid-no-degrade`: verifies `skipped` (via skip record), `mismatch` (both `yara_build_mismatch` and `definitions_mismatch`), `invalid` (tampered `rules.bin`), and path/flag guardrails, asserting `protection.degraded` stays `false`.
- `desktop-service-restrictions` (`--guest` only): verifies `wcos-security-status.service` retains `PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`, no `--pack-status` flag, and no drop-ins.
- `live-status-untouched` (`--guest` only): verifies `/run/wcos/security-status/status.json` omits `pack_status` and is untouched.
