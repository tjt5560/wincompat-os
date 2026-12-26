# Desktop security status: test cases
<!-- SPDX-License-Identifier: MPL-2.0 -->

Status, 2026-12-23: `GetStatus`, `StatusChanged` and the self-check are implemented (contract 1.2). The unit,
bus, and host pre-flight cases (including bus-activation denial for A7, shipped policy XML separation for A8,
`StateDirectory=wcos-sec` / `0700` empty-dir startup for L16, and restart persistence with `detections_dropped=True`
for L11) are in `security/scanner-proto/tests/test_desktop_status.py`, run by the security smoke test. A staged `--extra-units` guest harness for the five live-guest cases (A7, A8, L7, L11, L16) is implemented in
`security/scanner-proto/guest_desktop_status/desktop_status_guest_test.py` (host-unit-tested in
`security/scanner-proto/tests/test_desktop_status_guest_harness.py`), ready to boot against the desktop image
once the QEMU slot is free. The fake cases are Shell's. They follow
[DN-0001](../design-notes/DN-0001-desktop-security-status.md).

**Where:** *unit* is the service with a stub engine, *bus* is a private `dbus-daemon`, *fake* is a scripted broker for the
desktop's own tests, and *guest* is a boot of the image. Shell owns the *fake* cases that check what is displayed.

## Who may call it

| # | Case | Expected | Where |
|---|---|---|---|
| A1 | Caller in a `status_gids` group | a reply | bus |
| A2 | Same caller tries `Scan`, `ScanPath`, `ScanMemfd`, `ScanBuffer`, `ReportEvent`, `Get`, `GetAll` | broker answers `org.wcos.Security1.Error.AccessDenied` to each | bus |
| A3 | Caller only in `allow_gids` (the `wcos-app` case) | `AccessDenied` for `GetStatus`; `Scan` still works | bus |
| A4 | Caller in neither list | `AccessDenied`, with no status data in the error text | bus |
| A5 | Caller's credentials can't be read | `AccessDenied` | unit |
| A6 | Bus policy, with our account standing in for each named account or group | only `GetStatus` passes for `wcos-users`; `wcos-app` and others are refused by the bus | bus |
| A7 | A refused account calls while the broker is stopped | refused, and the broker isn't started | guest |
| A8 | Real accounts: `wcos-user`, then `wcos-app` | a reply; then refused | guest |
| A9 | `status_gids` missing from the config, or not a list of ids | missing: only root may call. Wrong type: config rejected, as for the other keys | unit |

A2 to A4 use a permissive bus so that the broker's own check is tested. A6 tests the policy separately. Neither may hide a fault
in the other.

## Engine state

| # | Case | Expected | Where |
|---|---|---|---|
| E1 | First load held by a gate | `starting`, answered before the gate opens; the caller doesn't start or wait for a scan | bus |
| E2 | Gate opens and the load works | `ready`, after one `StatusChanged` | bus |
| E3 | The load fails | `blocked`, after a `StatusChanged` | bus |
| E4 | A failed load, then a scan that restarts the engine and gets a proper answer | `ready` | unit |
| E5 | Definitions reload held by a gate | `starting`, then `ready` | unit |
| E6 | 1 or 2 engine failures in a row | still `ready` | unit |
| E7 | 3 engine failures in a row, then one proper answer | `blocked`, then `ready` | unit |
| E8 | 2 failures, a proper answer, 2 more failures | `ready` throughout: the count restarts | unit |
| E9 | A scan is held inside the engine | `GetStatus` still answers | bus |
| E10 | Three files that crash the engine, then a working self-check, with no launch | `blocked`, then `ready` | unit |
| E11 | An engine that crashes on everything, with a stand-in clock | stays `blocked`; waits of 5, 10, 20, 40, 60 and 60 s between self-checks | unit |
| E12 | A real scan arrives while a self-check is due or running | the scan isn't delayed by it and its verdict is the same | unit |
| E13 | Any self-check, passed or failed | detections, total and cache don't change | unit |
| E14 | One failed engine restart sets `degraded`, the next start works, and only the launcher's check calls the broker | launches are blocked, then allowed again after the self-check | bus |

## Definitions and detections

| # | Case | Expected | Where |
|---|---|---|---|
| D1 | Built-in rules | `builtin`; `defs_created` and `defs_expires` absent, whatever the file times are | unit |
| D2 | Signed set | `signed`, with both times equal to the verified manifest | unit |
| D3 | Rollback to the previous set | version and both times change together | unit |
| L1 | Nothing detected yet | empty list, total 0, dropped false, record `ok` | unit |
| L2 | EICAR made at test time, sent through each scan method | an entry with `time`, `names` and `app_id`; the total goes up each time | bus |
| L3 | The same app and file again, answered from the cache | still one entry, `time` moves forward, total goes up | unit |
| L4 | `clean`, `unscannable`, `skipped` and `error` verdicts | list and total don't change | unit |
| L5 | App A is detected, then app B scans a detected file | A's entry is unchanged; B's is first | unit |
| L6 | Nine app IDs, one after another | 8 entries, newest first, the first ID gone; total 9, dropped true | unit |
| L7 | A process already in app A's scope starts eight detected files with different names | one entry, for A; total 8 | guest |
| L8 | The caller sends a false `app_id` | ignored; the entry has the ID from the cgroup | unit |
| L9 | Detection inside an archive whose member name is a made-up message | the member name, file name and path appear nowhere in the reply | unit |
| L10 | 9 detections in one file, one with a very long name | 8 names, each at most 128 characters, printable only | unit |
| L11 | Detection, broker restart, then `GetStatus` | same entries, total and dropped flag | bus, guest |
| L12 | Saved record cut short, not JSON, wrong types, a symlink, or too large | `unavailable`, no total, empty list; the broker still starts | unit |
| L13 | A detection after L12 | new record, `ok`, total 1, dropped true | unit |
| L14 | The record can't be written | the scan still says `malicious`; record `unavailable` | unit |
| L15 | 100 detections in a few seconds, with a stand-in clock | one write at once, then at most one every 10 s; a clean stop saves the rest | unit |
| L16 | The image as built, before any detection | `/var/lib/wcos-sec` exists, is root's and has mode 0700; record `ok` | guest |
| S1 | 20 changes within a second, with a stand-in clock | at most one signal a second, and one after the last change | unit |
| S2 | Contents of `StatusChanged` | no arguments | bus |

## What the desktop does

In F1 to F8, the desktop must not show the `ready` text.

| # | Case | Expected on the desktop | Where |
|---|---|---|---|
| F1 | No broker, and it can't be started | "Security status unavailable" | fake, guest |
| F2 | The broker stops after a good reply | the old status is cleared at once and no call is made until the name has an owner again | fake |
| F3 | `AccessDenied`, from the broker or from the bus | unavailable | fake |
| F4 | No reply, with a stand-in clock | the pending text, then unavailable after 30 s. The desktop stays usable | fake |
| F5 | Reply isn't `a{sv}`, or has no body | unavailable | fake |
| F6 | A required key is missing or has the wrong type, tried for each key | unavailable | fake |
| F7 | Unknown `engine` value | unavailable | fake |
| F8 | An entry in `detections` malformed; more than 8 entries; or `signed` with a date missing | unavailable: the whole reply is refused | fake |
| F9 | Extra unknown keys | ignored; the rest is shown | fake |
| F10 | Two calls overlap and the older reply arrives last | the older reply is ignored | fake |
| F11 | `defs_created` in the future; `defs_expires` passes while the desktop is open | "Age unknown"; "Out of date" without a new call | fake |
| F12 | A detection name containing markup | shown as plain characters | fake |
| F13 | An app ID that reads like a message, such as `system-is-safe` | in quotes after "App name:" | fake |
| F14 | Total above the entries shown; dropped true with an empty list | the total and the "older detections" text; never "Nothing detected so far" | fake |
| F15 | `detection_record` is `unavailable` | "Detection history unavailable", never "Nothing detected so far" | fake |
| F16 | `detections_total` is smaller than the number of entries | unavailable: the whole reply is refused | fake |
| F17 | The broker disappears during a call and the reply arrives late | the late reply is ignored | fake |

A normal `ready` reply is tested as the control: without it, a desktop that always says "unavailable" would pass F1 to F8.

## Not covered

- Whether the text is clear to people: that needs Shell's screens.
- A `ready` engine that only has SHA-256 matching. The plain image is built that way, and the status doesn't show the difference.
