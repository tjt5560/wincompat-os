# Injectable Guest Verification for Security Center Hardware Diagnostics
<!-- SPDX-License-Identifier: MPL-2.0 -->

`security/scanner-proto/guest_hardware_diagnostics/` provides a test-only `--extra-units` verification bundle for Security Center's optional `--hardware-diagnostics` flag (`5ddcd96f`).

## Staging and guest run

Stage a fresh injection directory and boot a disposable desktop image with `--extra-units`:

```sh
python3 -B security/scanner-proto/guest_hardware_diagnostics/verify_hardware_diagnostics.py \
  --stage /tmp/wcos-hwdiag-stage
kernel/systemd-image/run-uefi-qemu.sh --extra-units /tmp/wcos-hwdiag-stage ...
```

The staged unit `wcos-hardware-diagnostics-test.service` runs once (`Before=wcos-selftest.service`) and prints `HARDWARE-DIAGNOSTICS: RESULT GUEST PASS` on success.

## Checks performed

1. `bundle-integrity`: verifies SHA-256 of every staged file against `manifest.json`.
2. `default-omits-hardware-diagnostics`: confirms default `security_center_status.py` (stdout and `--output`) omits `hardware_diagnostics` and any `hardware_diagnostics_*` reason.
3. `matches-system-check`: confirms `security_center_status.py --hardware-diagnostics` (stdout and `--output`) matches `security_system_check.py --hardware-diagnostics --json` against the live kernel sysctls and CPU vulnerability files, and sets top-level `reasons`/`overall` consistently.
4. `synthetic-roots-and-guardrails`: verifies pass, warn, and unknown synthetic `--hardware-root` trees and confirms exit 2 for `--hardware-root` without `--hardware-diagnostics`, symlinked `--hardware-root`, and `--output` inside `--hardware-root`.
5. `desktop-service-restrictions` (`--guest` only): verifies `wcos-security-status.service` keeps `PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`, and its existing hardening without `--hardware-diagnostics` or drop-ins.
6. `live-status-untouched` (`--guest` only): confirms `/run/wcos/security-status/status.json` stays untouched and continues to omit `hardware_diagnostics`.
