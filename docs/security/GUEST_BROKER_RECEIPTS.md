# Guest Verification of Optional Broker Receipts
<!-- SPDX-License-Identifier: MPL-2.0 -->

`security/scanner-proto/guest_broker_receipts/verify_broker_receipts.py` verifies optional broker receipts without changing the default configuration. Receipts remain disabled by default. The test uses synthetic files and generates the standard antivirus test file only at runtime.

The verification covers the local broker's `scan` and `serve` commands and the D-Bus broker used by the guest. It checks that:

- No receipts are written when receipts are not explicitly enabled.
- Explicitly enabling receipts writes local records for quarantine actions (local broker) or scans (D-Bus broker).
- Receipts omit file paths, file contents, file hashes, and sensitive identifiers, and have telemetry disabled.
- Receipt files have mode `0640` and their directories have mode `0700`, both owned by the user running the test.
- Removing the explicit setting disables further recording, and the local broker rejects symlinked receipt stores.
- The verification process and the local broker processes do not use network sockets. This audit check does not cover the separate sandboxed scanner worker.

The host and guest need Python 3, the scanner's normal dependencies, `dbus-daemon`, and `python3-dbus-next`. The guest image already includes these.

## Run on the host

From the repository root, as an unprivileged user:

```sh
python3 -B security/scanner-proto/guest_broker_receipts/verify_broker_receipts.py
python3 -B security/scanner-proto/tests/test_guest_broker_receipts_contract.py
```

## Inject into a disposable guest

Create a new injection directory. The destination must not already exist.

```sh
INJECT_PARENT=$(mktemp -d /tmp/wcos-receipts-XXXXXX)
python3 -B security/scanner-proto/guest_broker_receipts/verify_broker_receipts.py --stage "$INJECT_PARENT/inject"
```

This creates only:

- `usr/local/lib/wcos-broker-receipts-test/`, containing the verification script, copies of the broker and its dependencies, rules, the default guest broker configuration, and a SHA-256 manifest.
- `etc/systemd/system/wcos-broker-receipts-test.service`, which starts the verification for that boot.

After announcing the heavy job, boot a disposable guest with the existing image:

```sh
QEMU_SMP=2 QEMU_LOG="$INJECT_PARENT/serial.log" \
  kernel/systemd-image/run-uefi-qemu.sh --extra-units "$INJECT_PARENT/inject"
```

No image rebuild is needed. The injected unit runs before `wcos-selftest.service`, which powers the guest off. It checks the installed `/etc/wcos/security/broker.json` without modifying it, then drops privileges to `wcos-user`. If that account is absent, it uses `nobody`. A second unprivileged account, normally `wcos-app`, must be unable to read the receipts. The test does not change the installed broker or enable receipts for it.

Check the serial log:

```sh
grep 'BROKER-RECEIPTS:' "$INJECT_PARENT/serial.log"
```

Success requires `BROKER-RECEIPTS: RESULT PASS`, including `CHECK other-user-access-denied PASS`. A missing result or `RESULT FAIL` is a failure. The guest self-test's own result does not replace this check.

The QEMU runner uses a disposable overlay, so the injected files disappear with that run. Remove the temporary host directory afterwards:

```sh
rm -rf "$INJECT_PARENT"
```
