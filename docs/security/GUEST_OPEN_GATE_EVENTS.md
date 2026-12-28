# Guest Verification of Optional Open-Gate Write Events
<!-- SPDX-License-Identifier: MPL-2.0 -->

`security/scanner-proto/guest_open_gate_events/verify_open_gate_events.py` verifies the optional `FAN_CLOSE_WRITE` output described in section 9 of [the event producer contract](EVENT_PRODUCER_CONTRACT.md). The open gate and its event output remain disabled in the default guest configuration. This bundle does not change that configuration.

The verification mounts a private 16 MiB temporary filesystem in a separate mount namespace and creates a temporary cgroup for a worker process. The worker writes and reads harmless files, generating real kernel fanotify events. A separate scanner broker uses the bundled rules. The standard antivirus test file is generated only at runtime.

It checks that:

- The default configuration disables the gate and event output, and an enabled gate writes no events unless output is explicitly requested.
- Enabling output through `--events-out` or the `events_out` configuration field records `wcos.security.event.v1` write events. The PID, parent PID, user ID, executable, and application ID match the worker.
- `event_consumer.py` accepts the output in strict mode and preserves those identity fields.
- Event files have mode `0600`, their directories have mode `0700`, and both belong to the user running the gate. In guest mode, another unprivileged user cannot read them.
- Removing the output setting stops further recording.
- The generated antivirus test file is still blocked, and a clean file is still allowed, when the event output has reached its size limit or cannot be opened because of unsafe permissions.
- A symlinked output is rejected, and the test file is blocked when both the scanner and event output are unavailable.

The host and guest need Python 3, the scanner's normal dependencies, a writable cgroup v2 hierarchy, and permission to use fanotify and create a private mount namespace. The full verification must run as root. It removes its temporary filesystem, files, processes, and cgroup when finished.

## Run on the host

From the repository root, an unprivileged user can check the default behavior:

```sh
python3 -B security/scanner-proto/guest_open_gate_events/verify_open_gate_events.py
python3 -B security/scanner-proto/tests/test_guest_open_gate_events_contract.py
```

Without root, the verification script exits with status 3 and prints `GATE-EVENTS: RESULT PARTIAL`. This is not a full pass. The unprivileged contract test skips the real-event test.

To run all checks on the host:

```sh
sudo python3 -B security/scanner-proto/guest_open_gate_events/verify_open_gate_events.py
```

## Inject into a disposable guest

Create a new injection directory. The destination must not already exist.

```sh
INJECT_PARENT=$(mktemp -d /tmp/wcos-gate-events-XXXXXX)
python3 -B security/scanner-proto/guest_open_gate_events/verify_open_gate_events.py --stage "$INJECT_PARENT/inject"
```

This creates only:

- `usr/local/lib/wcos-open-gate-events-test/`, containing the verification script, copies of the gate, event consumer and scanner dependencies, rules, the default guest gate configuration, and a SHA-256 manifest.
- `etc/systemd/system/wcos-open-gate-events-test.service`, which starts the verification as root for that boot.

To run the staged copy on the host before injecting it:

```sh
sudo python3 -I -B "$INJECT_PARENT/inject/usr/local/lib/wcos-open-gate-events-test/verify_open_gate_events.py" --guest
```

After announcing the heavy job, boot a disposable guest with the existing image:

```sh
QEMU_SMP=2 QEMU_LOG="$INJECT_PARENT/serial.log" \
  kernel/systemd-image/run-uefi-qemu.sh --extra-units "$INJECT_PARENT/inject"
```

No image rebuild is needed. The injected unit runs before `wcos-selftest.service`, which powers the guest off. It verifies the bundle manifest and checks the installed `/etc/wcos/security/open-gate.json`, if present, without modifying it. The separate test gate uses only the temporary filesystem and cgroup.

Check the serial log:

```sh
grep 'GATE-EVENTS:' "$INJECT_PARENT/serial.log"
```

Success requires `GATE-EVENTS: RESULT PASS`, including `CHECK other-user-access-denied PASS` and `CHECK installed-guest-config-unchanged PASS`. A missing result, `RESULT PARTIAL`, or `RESULT FAIL` is a failure. The guest self-test's own result does not replace this check.

The QEMU runner uses a disposable overlay, so the injected files disappear with that run. Remove the temporary host directory afterwards:

```sh
rm -rf "$INJECT_PARENT"
```
