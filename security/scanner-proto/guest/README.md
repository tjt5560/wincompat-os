# Slot-3 guest check payload (`guest/sec3-units/`)
<!-- SPDX-License-Identifier: MPL-2.0 -->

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
6. **Supervision (broker-restart).** SIGKILL the broker's main PID and time how long it takes until the broker can
   really answer: until the first real verdict on the clean test file, not just until the unit is active. A
   persistent client (`poll.py`, as `wcos-app`) is armed before the kill. After the kill it waits until the bus name
   has a new owner (which proves that systemd restarted the unit; a Scan alone would bus-activate it and pre-empt the
   restart timer), then sends Scan until the first verdict. `NotReady` errors while the broker owns the name but the
   engine is still loading are allowed and counted (`not_ready_seen`). The unit has `RestartSec=500ms`. The limit
   depends on how the guest runs (coordinator-approved fallback, 2026-12-15): **2000 ms under KVM**, and **8000 ms
   under software emulation (QEMU TCG)**. The guest is asked with `systemd-detect-virt --vm` (part of systemd, in the
   image): it prints `kvm` for QEMU with KVM and `qemu` for QEMU TCG. The 2000 ms limit is used only when the answer
   is exactly `kvm`; any other answer, or no answer, gets 8000 ms. Every `broker-restart` result line ends with the
   mode that was used, `virt=kvm` or `virt=tcg`, after the fields that were already there. Measured under TCG:
   4320 ms (10:20, image edd10da9, old broker) and 4014 ms (10:43, image 574684c1 from b4bec95).
   The check is only counted when the image's unit has `RestartSec=500ms` (read with
   `systemctl show -p RestartUSec`) and its broker claims the bus name before it loads the engine (detected by the
   test hook name `WCOS_BROKER_TEST_ENGINE_DELAY_MS` in the installed `wcos_dbus.py`). Both are baked into the image; an
   older image prints one clearly labelled line and counts nothing:
   `WCOS-SEC: broker-restart NOT-RUN (image unit RestartSec=2s, needs rebuild)` or
   `WCOS-SEC: broker-restart NOT-RUN (image broker loads the engine before it claims its bus name, needs rebuild with the background engine load)`
   (no PASS, FAIL or SKIP in the label, so no forbid trips on it). It is not a pass.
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
8. **Not ready (broker-not-ready).** A Scan that arrives while the engine is still loading must get `NotReady`
   (or wait), never a verdict. Deterministic, no race with the loader: the script writes a transient systemd drop-in
   (`/run/systemd/system/wcos-security-broker.service.d/wcos-sec3-test.conf`) that sets the broker's test-only
   variables `WCOS_BROKER_TEST_ENGINE_DELAY_MS=15000` (the engine load sleeps first) and
   `WCOS_BROKER_TEST_READY_WAIT_MS=1500` (a Scan waits at most that long), restarts the broker, and requires: the first
   Scan answers `ERROR org.wcos.Security1.Error.NotReady` after about 1.5 s; Scans repeated until the first verdict
   give `NotReady` until then and that verdict is `clean`; EICAR then gives `malicious`; and the broker's own journal
   shows a `TEST-HOOK` line, `outcome=not_ready` `SCAN` records, and no `clean` or `malicious` `SCAN` line before
   `ENGINE ready`. The drop-in is removed (and systemd reloaded) at the end, pass or fail. On an image without
   the hook name in `wcos_dbus.py` it prints
   `WCOS-SEC: broker-not-ready NOT-RUN (image broker has no background engine load or NotReady, needs rebuild)`
   and counts nothing. Pass line:
   `WCOS-SEC: broker-not-ready PASS first_scan=NotReady waited_ms=<n> not_ready_seen=<k> first_verdict=clean after_start_ms=<n> eicar=malicious engine_delay_ms=15000 ready_wait_ms=1500 journal_not_ready=<j> verdict_after_ready=1 bus_name_ms=<n> engine_ready_ms=<n>`.
9. After stop and mask, the hook blocks the launch with exit code 126 and "scan unavailable".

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
- `WCOS-SEC: summary N passed, 0 failed` with N by image (the payload is injected, the broker code and unit are baked in):
  - **10** on an image from before commit c90219e and with `RestartSec=2s` (all of `broker-restart`, `broker-app-id` and
    `broker-not-ready` print `NOT-RUN`);
  - **11** on the image built from fd20ab9 (`RestartSec=500ms` and the app_id lookup, but the engine still loads before the
    name is claimed): `broker-app-id` counts, `broker-restart` and `broker-not-ready` are `NOT-RUN`;
  - **13** on an image that has the background engine load (the commit that adds this text) on top of that: all three count.
    (On software emulation the limit is 8000 ms since the TCG/KVM fallback; a `broker-restart` slower than its
    limit still FAILs, the summary is then `12 passed, 1 failed`, and it is never turned into a pass.)
- after the rebuild, also `WCOS-SEC: broker-app-id PASS app_id=sec3probe unknown_ok=1 cgroup_readable=1` and
  `wcos-broker: SCAN app_id=sec3probe reason=scope` and `wcos-broker: SCAN app_id=unknown reason=not_app_scope`
  in the broker journal
- after the rebuild, also `WCOS-SEC: broker-restart PASS restart_ms=` and ` limit_ms=` (`limit_ms=8000` under TCG,
  `limit_ms=2000` under KVM)
  (full line: `... PASS restart_ms=<n> limit_ms=<L> old_pid=<a> new_pid=<b> nrestarts=<k> not_ready_seen=<j> answer=clean virt=<kvm|tcg>`;
  on the box's software-emulated slot3 runs expect `limit_ms=8000` and `virt=tcg`)
- after the rebuild, also `WCOS-SEC: broker-not-ready PASS first_scan=NotReady ` and in the broker journal
  `wcos-broker: BUS-NAME owned ms=`, `wcos-broker: ENGINE ready ms=`, `wcos-broker: TEST-HOOK engine_delay_ms=15000 ready_wait_ms=1500`
  and `outcome=not_ready`
- `WCOS-SEC: DONE`

## Forbid (none may appear)

- `CAP_SETUID=no`
- `CAPS WARNING`
- `drop=setuid EPERM`
- `engine start failed`
- any `WCOS-SEC:` line containing ` FAIL` (a failed restart check is `WCOS-SEC: broker-restart FAIL restart_ms=<n> limit_ms=<L> ... virt=<kvm|tcg>`)
- after the rebuild only: `broker-restart NOT-RUN` (not the 500 ms unit, or the broker still loads the engine before it claims its name), `broker-app-id NOT-RUN` (no app_id lookup in the image) and `broker-not-ready NOT-RUN` (no background engine load)
- `VERDICT-DURING-LOAD` (a Scan during the engine load got a verdict)
- `broker-app-id FAIL` (a `BLOCKER-cgroup-unreadable` in it means `/proc/<pid>/cgroup` was not readable under `ProtectControlGroups=yes`)
- `WCOS-SYSTEMD-FAIL`

## Offline check

`tests/smoke.sh` runs `tests/test_guest_payload.py`: the two files exist with the modes above, the
script parses (`sh -n`), and the tracked payload contains no contiguous EICAR string. It also runs the
broker-restart block against stub `systemctl`, `kill`, `date` and `sleep` functions and checks every branch: NOT-RUN
for `RestartSec=2s`, an empty value or any other value (nothing counted), PASS (counted once), too slow, not
answering, never back or same PID, and broker down before the kill, plus both limits with a stub
`systemd-detect-virt`: KVM keeps 2000 ms, TCG (`qemu`) gets 8000 ms and passes the measured 4014 ms and 4320 ms,
TCG still fails above 8000 ms, and `none`, another hypervisor, a failing detector or no detector at all get 8000 ms. The broker-restart block is run against stub `date` and `python3` scripts and `poll.py` itself is run against the real service on a private bus. The broker-not-ready block (section 4d) is run against stubs with a drop-in directory in a temp dir and the broker's real `_record_scan` lines. The broker-app-id block (section 4c) is run the same way against stubs, with journal lines produced by the broker's own `_record_scan` (so a format change breaks the test): NOT-RUN without the lookup, PASS (counted once), unreadable cgroup (BLOCKER), wrong app ids, scope not created, missing journal lines, peer pid mismatch, a client claim equal to the derived id, a scan that is not clean and an unhardened unit.
`tests/test_broker_unit.py` checks the unit
values (`Restart=on-failure`, `RestartSec=500ms`, start limit 5 in 30 s, no `User=`).

# Self-check timing payload (`guest/selfcheck-units/`)

Test-only. It measures whether a healthy engine answers the broker's self-check within its 2 s limit, in particular
under software emulation. It needs no EICAR, network or change to the image:

    kernel/systemd-image/systemd-boot-test.sh --extra-units security/scanner-proto/guest/selfcheck-units

It starts the installed engine 10 times and times the first scan and 5 more after each start, first idle and then with
every CPU busy. Lines start with `WCOS-SELFCHECK:`; the last one is `PASS` or `FAIL` with the slowest idle and busy scan.
`FAIL` means that a scan took 2 s or longer, or that the engine didn't answer `clean`. The start time is only shown: the
2 s don't cover it.
