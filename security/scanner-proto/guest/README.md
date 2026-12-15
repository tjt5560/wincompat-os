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
6. **Supervision (broker-restart).** SIGKILL the broker's main PID and time how long until the unit is
   active again with a new MainPID, then a Scan must answer `verdict=clean`. The limit is 2000 ms (the unit
   has `RestartSec=500ms`). This check is only counted when the image's unit has `RestartSec=500ms`
   (read with `systemctl show -p RestartUSec`). The broker unit is baked into the image, and an image built
   with the old `RestartSec=2s` cannot meet the limit, so there the script prints one clearly labelled line
   and counts nothing:
   `WCOS-SEC: broker-restart NOT-RUN (image unit RestartSec=2s, needs rebuild)`
   (no PASS, FAIL or SKIP in the label, so no forbid trips on it). It is not a pass. After the image is
   rebuilt from the current unit the check runs and counts.
7. **App id lookup (broker-app-id).** The broker derives the caller's app_id from the D-Bus peer pid
   (`/proc/<pid>/cgroup`, which must stay readable under the unit's `ProtectControlGroups=yes`) and logs one
   `wcos-broker: SCAN app_id=<id> reason=<why> peer_pid=<pid> uid=<uid> outcome=<..> label=<exe_path> client_app_id=<claim> client_app_id_ignored=same|mismatch`
   line per Scan (the journal format Compat reuses). The check runs two Scans as `wcos-app`, both claiming
   `app_id=sec3` (which the broker must ignore):
   - inside a transient scope named the way `wcos-run-helper` names them
     (`systemd-run --scope --uid=wcos-app --gid=wcos-app --slice=wcos.slice --unit=app-sec3probe`; the wrapper
     prints its own pid and cgroup first and then `exec`s into the D-Bus client, so the pid is the peer pid):
     the journal must show `app_id=sec3probe reason=scope` with that peer pid;
   - from the test service itself (cgroup `/system.slice/..`): the journal must show
     `app_id=unknown reason=not_app_scope`.
   Both scans must answer `verdict=clean`. If the broker reports `reason=unreadable` the check prints
   `broker-app-id FAIL cgroup_readable=0 ... BLOCKER-cgroup-unreadable(...)`; that is a blocker, and the
   unit is never relaxed by the script. The lookup is baked into the image (`wcos_dbus.py`), so an image
   built before commit c90219e (detected by `def lookup_app_id` in the installed `wcos_dbus.py`) prints one
   labelled line and counts nothing:
   `WCOS-SEC: broker-app-id NOT-RUN (image broker has no app_id lookup, needs rebuild from c90219e or later)`
   Pass line: `WCOS-SEC: broker-app-id PASS app_id=sec3probe unknown_ok=1 cgroup_readable=1 reason=scope outside_app_id=unknown outside_reason=not_app_scope peer_pid=<n> uid=<n> protect_cgroups=yes client_app_id_ignored=mismatch`.
8. After stop and mask, the hook blocks the launch with exit code 126 and "scan unavailable".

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
- `WCOS-SEC: summary N passed, 0 failed` with N by image:
  - 10 on an image with the old broker unit (`RestartSec=2s`) and no app_id lookup (both `NOT-RUN` lines printed);
  - 11 on an image with `RestartSec=500ms` but no app_id lookup, or the reverse;
  - **12** on an image built from commit fd20ab9 or later (`RestartSec=500ms` and the app_id lookup).
- after the rebuild, also `WCOS-SEC: broker-app-id PASS app_id=sec3probe unknown_ok=1 cgroup_readable=1` and
  `wcos-broker: SCAN app_id=sec3probe reason=scope` and `wcos-broker: SCAN app_id=unknown reason=not_app_scope`
  in the broker journal
- after the rebuild, also `WCOS-SEC: broker-restart PASS restart_ms=` and ` limit_ms=2000`
  (full line: `... PASS restart_ms=<n> limit_ms=2000 old_pid=<a> new_pid=<b> nrestarts=<k> answer=clean`)
- `WCOS-SEC: DONE`

## Forbid (none may appear)

- `CAP_SETUID=no`
- `CAPS WARNING`
- `drop=setuid EPERM`
- `engine start failed`
- any `WCOS-SEC:` line containing ` FAIL` (a failed restart check is `WCOS-SEC: broker-restart FAIL restart_ms=<n> limit_ms=2000 ...`)
- after the rebuild only: `broker-restart NOT-RUN` (the unit in the image is not the 500 ms one) and `broker-app-id NOT-RUN` (no app_id lookup in the image)
- `broker-app-id FAIL` (a `BLOCKER-cgroup-unreadable` in it means `/proc/<pid>/cgroup` was not readable under `ProtectControlGroups=yes`)
- `WCOS-SYSTEMD-FAIL`

## Offline check

`tests/smoke.sh` runs `tests/test_guest_payload.py`: the two files exist with the modes above, the
script parses (`sh -n`), and the tracked payload contains no contiguous EICAR string. It also runs the
broker-restart block against stub `systemctl`, `kill`, `date` and `sleep` functions and checks every branch: NOT-RUN
for `RestartSec=2s`, an empty value or any other value (nothing counted), PASS (counted once), too slow, not
answering, never back or same PID, and broker down before the kill. The broker-app-id block (section 4c) is run the same way against stubs, with journal lines produced by the broker's own `_record_scan` (so a format change breaks the test): NOT-RUN without the lookup, PASS (counted once), unreadable cgroup (BLOCKER), wrong app ids, scope not created, missing journal lines, peer pid mismatch, a client claim equal to the derived id, a scan that is not clean and an unhardened unit.
`tests/test_broker_unit.py` checks the unit
values (`Restart=on-failure`, `RestartSec=500ms`, start limit 5 in 30 s, no `User=`).
