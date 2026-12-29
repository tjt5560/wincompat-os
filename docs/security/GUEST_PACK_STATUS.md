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

## Desktop image staging note

Before `ee65733d`, `kernel/systemd-image/desktop/stage_security_status.py` did not stage `wcos_defs.py` or `precompiled_rules.py`, so a staged `security_center_status.py --pack-status` failed closed with `status: "unknown"` and `reason: "pack_status_module_unavailable"`. Since `ee65733d`, `MODULES` includes both helpers, and they are installed in `/usr/lib/wcos/security/` next to `security_center_status.py`. The injectable `guest_pack_status` bundle is still self-contained because `verify_pack_status.py --stage` copies its own helpers.

## Reading the pack-status result in desktop images

`--pack-status` stays off by default. `wcos-security-status.service` does not pass it, so the live `status.json` has no `pack_status` key and Security Center does not show the compiled-pack card. When `--pack-status` is passed with `--compiled-pack-dir`, `--defs-dir` and `--keys-dir`, the top-level `pack_status` object (schema `wcos.defs.pack_status.v1`) matches `wcos_defs.py pack-status --json` field for field. The check is read-only: it never writes to the store, the pack folder or the skip record, and it never loads the pack into YARA.

The compiled pack is only a speed-up. Scanning always falls back to the signed source rules, so no pack state sets `protection.degraded` to `true`. Only `valid` and `absent` leave `reasons` unchanged. Every other state adds `pack_status_<status>` to `reasons`, which on an otherwise healthy system moves `overall` from `protected` to `attention`.

| Status | Reason codes | What it means | Effect on Security Center |
|---|---|---|---|
| `absent` | `pack_absent` | No pack folder, or the folder has none of `pack.json`, `pack.sig` or `rules.bin`. This is the normal state on a fresh image. | No reason added, `overall` unchanged. |
| `valid` | `ok` | The pack signature verifies, the pack was built from the active definition slot and the local YARA build, and `rules.bin` matches its signed size and SHA-256. | No reason added, `overall` unchanged. |
| `mismatch` | `definitions_mismatch`, `yara_build_mismatch` | The pack is signed but was built for other definitions or another YARA build. The scanner ignores it and compiles from source. | Adds `pack_status_mismatch`. |
| `skipped` | `bad_pack_skipped` | The pack verifies, but the skip record marks this exact pack, definitions and YARA build as having failed to load before. | Adds `pack_status_skipped`. |
| `invalid` | for example `rules_sha256_mismatch`, `rules_unreadable`, `not_a_directory`, `bad_pack`, `io`, or a signature error code | The pack is tampered, truncated, unsigned, badly signed or unreadable. It is never loaded. | Adds `pack_status_invalid`. |

If the helpers are missing or the inspection fails, the result is `status: "unknown"` with a reason such as `pack_status_module_unavailable`, `definitions_unavailable` or `pack_status_error`. That adds `pack_status_unknown` and still never degrades core protection.
