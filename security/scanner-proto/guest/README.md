# Slot-3 guest check payload (`guest/sec3-units/`)

Test-only payload for the Phase 1 slot 3 security check. It is injected into a guest boot with
`--extra-units` and is never part of the image. It was moved here, unchanged, from the results
folder `testing/results/20261215-015552-box-sec3/sec3-units/`.

## Layout

| File | Mode | Installed in the guest as |
|---|---|---|
| `sec3-units/etc/systemd/system/wcos-sec3.service` | 0644 | `/etc/systemd/system/wcos-sec3.service` (oneshot; runs after boot-complete and bless-boot, before `wcos-selftest.service`) |
| `sec3-units/usr/local/sbin/wcos-sec3` | 0755 | `/usr/local/sbin/wcos-sec3` (POSIX `sh` script) |

## What it does

The script writes every output line with the prefix `WCOS-SEC:`. It builds the EICAR test file at
boot, inside the guest, from three pieces (`printf '%s%s%s'`), so no raw EICAR string is stored in
the tree. It then checks, and counts pass/fail for each:

1. The broker files are installed.
2. A Scan from the `wcos-app` user activates the broker over D-Bus (via systemd), a clean file gets
   `verdict=clean`, and EICAR gets `verdict=malicious`.
3. `systemctl reload` sends SIGHUP, logs one `RELOAD signal=HUP` line, keeps the same process, and
   the engine still detects EICAR.
4. The launcher scan hook allows the clean file and blocks EICAR with exit code 126.
5. After a plain stop, the next scan starts the broker again (re-activation is intended).
6. After stop and mask, the hook blocks the launch with exit code 126 and "scan unavailable".

If a scan failed, it also prints a diagnosis (journal, and the engine check under each unit
hardening property). At the end it prints `WCOS-SEC: summary N passed, M failed` and `WCOS-SEC: DONE`.

## Run

    kernel/systemd-image/systemd-boot-test.sh --extra-units security/scanner-proto/guest/sec3-units

## Expect (all must appear)

- `WCOS-BOOTCHECK: OK`
- `WCOS-SELFTEST: phase1-slot3`
- `WCOS-SYSTEMD-OK`
- `wcos-broker: CAPS euid=0`
- `CAP_SETUID=yes`
- `sandbox: ok unshare=netns drop=ok`
- `WCOS-SEC: broker-reload PASS RELOAD signal=HUP`
- `WCOS-SEC: hook-blocks-eicar PASS rc=126`
- `WCOS-SEC: launch-blocked-masked PASS rc=126 scan unavailable`
- `WCOS-SEC: summary 10 passed, 0 failed`
- `WCOS-SEC: DONE`

## Forbid (none may appear)

- `CAP_SETUID=no`
- `CAPS WARNING`
- `drop=setuid EPERM`
- `engine start failed`
- any `WCOS-SEC:` line containing ` FAIL`
- `WCOS-SYSTEMD-FAIL`

## Offline check

`tests/smoke.sh` runs `tests/test_guest_payload.py`: the two files exist with the modes above, the
script parses (`sh -n`), and the tracked payload contains no contiguous EICAR string.
