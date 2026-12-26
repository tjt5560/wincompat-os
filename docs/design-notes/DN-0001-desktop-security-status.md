<!-- SPDX-License-Identifier: MPL-2.0 -->
# DN-0001: Security status for the desktop

- id: DN-0001
- date: 2026-12-22
- proposing team: Security
- teams affected: Shell (shows it), Kernel (image config), Testing (contract test), Compat (no change expected)
- status: accepted

## Problem

The desktop needs to show whether the scanner works, how old its definitions are and what it last blocked. Today it can't
read any of this: the bus policy lets only root and `wcos-app` reach the broker, and the desktop runs as neither.

| Needed | In the [broker contract](../contracts/security-broker.md) 1.0 | Missing |
|---|---|---|
| Engine state | `State` is `ok` or `degraded` | it says `ok` while the engine is still loading |
| Definitions age | `defs_version`, only inside a scan verdict | any date; the image's built-in rules have none |
| Last detection | nothing; a detection is only in that scan's reply | all of it; the log line has no detection name or time field |

`security_center_status.py` doesn't fill the gap. It reads root-only files, and nothing writes the broker status file it
expects. It stays as groundwork for the later Security Center page.

## Proposal

One new method and one new signal on `org.wcos.Security1`, making the contract 1.1. Both are read-only for the desktop.

**`GetStatus()` returns `a{sv}`.** It answers from memory, never waits for the engine or a running scan, and starts no scan.

| Key | Type | Meaning |
|---|---|---|
| `engine` | `s` | `starting`, `ready` or `blocked` |
| `defs_version` | `s` | version in use |
| `defs_source` | `s` | `builtin` or `signed` |
| `defs_created`, `defs_expires` | `t` | Unix seconds from the verified manifest. Both absent for `builtin` |
| `detection_record` | `s` | `ok`, or `unavailable` if the saved record can't be read or written |
| `detections` | `aa{sv}` | the newest detection for each app ID, newest first, at most 8. Each holds `time` (`t`), `names` (`as`, at most 8) and `app_id` (`s`, may be `unknown`) |
| `detections_total` | `t` | every detection counted so far, including repeats. Absent when the record is `unavailable` |
| `detections_dropped` | `b` | true once an app's entry was dropped to make room, or an older record was lost. It never goes back to false |

**`StatusChanged`** has no arguments. It only tells the desktop to call `GetStatus` again, because any local account can
receive a broadcast signal. The broker sends it at most once a second, and always after the last change.

Rules for the broker:

- `engine` is `starting` during any engine start or restart, including a definitions reload. It is `blocked` when `State` is
  `degraded`, and also after 3 engine failures in a row until the engine next answers properly. Otherwise it is `ready`.
- **Self-check.** After the third failure in a row the broker sends a small harmless sample of its own through the normal engine
  path. A proper answer sets the status back to `ready`. If it fails, the broker waits 5 s and tries again, doubling the wait each
  time up to 60 s. Real scans go first: a self-check never delays one, never changes a verdict and never counts as a detection.
- The same self-check runs when `State` becomes `degraded`, starting after 5 s. Today one failed engine restart blocks every launch
  for good: the launcher reads `State` first and stops, so the scan that would restart the engine never comes. This was reproduced
  with the real launcher check and a stand-in engine.
- Dates come only from a verified manifest, never from file times.
- A detection is a `malicious` verdict from any scan method. Files that couldn't be inspected don't count.
- `app_id` is always the one the broker works out from the caller's cgroup, never one the caller sends.
- A new detection replaces only the entry with the same app ID. A ninth app ID drops the oldest entry.
- `names` holds the engine and detection name only, printable, at most 128 characters each. It never includes the name of a file
  inside an archive, which the archive's author chooses.
- The entries, total and dropped flag are saved together in `/var/lib/wcos-sec/` (root only, replaced atomically), so they survive
  a restart. The total goes up on every detection and never down while that record is readable.
- The record is written at once, then at most every 10 s while detections continue, and on a clean stop. A crash can lose up to
  10 s of detections. `GetStatus` itself is always current. Failing to save never changes a verdict.
- A damaged record is kept aside for inspection and gives `unavailable`. The next detection starts a new record with
  `detections_dropped` set, so the loss stays visible.
- The service unit gets `StateDirectory=wcos-sec` and `StateDirectoryMode=0700`. Without them the folder doesn't exist in today's
  images and nothing could be saved.
- No file name or path is included. The caller supplies that text, so an app could put its own words on the desktop. The
  launcher already names the file it blocked.

**Access.** Only root and the `wcos-users` group may call `GetStatus`. The broker checks this itself with a new `status_gids`
setting, and the bus policy says the same. The group's number isn't fixed, so the image build looks it up and writes it into
`broker.json`, and stops if it can't. The broker must support `status_gids` before the image sets it, because it rejects unknown
settings. That group gets no scan method. `wcos-app` gets no `GetStatus`, so a Windows app can't
use it to check whether it was detected.

**What the desktop shows** (wording is Shell's to change, the meaning isn't):

| Reply | Suggested text |
|---|---|
| no answer yet, or `starting` | "Scanner starting. Windows apps wait until it's ready." |
| `ready` | "Scanner ready. Windows apps are checked before they start." |
| `blocked` | "Scanner problem. Windows apps can't start." |
| error, 30 s timeout, malformed reply or unknown `engine` value | "Security status unavailable." Never the `ready` text |
| `builtin` | "Built-in definitions", with no age |
| `signed` | "Updated N days ago", from `defs_created`; "Out of date" once `defs_expires` has passed; "Age unknown" if `defs_created` is in the future |
| `detections_total` is 0, `detections_dropped` is false, record `ok` | "Nothing detected so far" |
| `detections` | each entry's time and names, with the app ID in quotes after a fixed "App name:" label |
| `detections_total`, more than the entries shown | the total as well, such as "12 detections in total" |
| `detections_dropped` | "Some older detections aren't shown" |
| record `unavailable` | "Detection history unavailable", never "nothing detected" |

The desktop doesn't say "You're protected": the image checks apps at launch and doesn't watch files in the background. All
text from the broker is shown as plain text, without markup. The desktop calls `GetStatus` once at login, which starts the
broker if needed. After that it calls only on `StatusChanged` or when the bus name gains an owner, with the no-auto-start flag set.
When the name loses its owner it shows "unavailable" and doesn't call, so it can't keep restarting a crashing broker. It doesn't
poll.

Not included: a full history, quarantine, scan buttons, firewall, settings, or any action.

## Alternatives

- **More properties instead of a method.** `wcos-app` can already read every property, so Windows apps would see detections.
- **A status file.** It goes stale if the broker dies and would still say `ready`.
- **Desktop reads the root-only stores.** That needs more privilege for the desktop.

## Tests

- Each engine state, including repeated crashes, a reload, recovery after a failed load, and an answer while a scan is running.
- `builtin` and `signed` definitions; dates never come from file times.
- One app's scan leaves another app's entry intact. Nine app IDs fill the list, and the total and dropped flag show it.
- Three files that crash the engine, then a working self-check: `ready` without a launch. An engine that always crashes stays
  `blocked`, and its retries keep to the limit.
- Detections survive a broker restart, in the guest too. A damaged or unwritable record never changes a verdict.
- `wcos-users` can call only `GetStatus`; `wcos-app` and other accounts can't. A test account stands in for them on the private
  bus, and the guest test uses the real ones.
- Contract test for the keys, types and signal. Shell tests the bad replies with a fake broker.

Full list: [DESKTOP_STATUS_TEST_CASES.md](../security/DESKTOP_STATUS_TEST_CASES.md).

## Can an app push its own detection off the list?

The question was whether an app could launch eight detected test files with different names, each getting its own app ID. From
reading the launcher, it can't do it that way. A program started from inside an app's scope stays in that scope, so all eight count
under the starting app's ID. Getting a new ID takes the `sudo` helper, which `wcos-app` may not run.

Three ways to hide something remain, so the total and dropped flag are needed anyway:

- An app can replace **its own** entry by scanning a test file. The total still goes up.
- A person can start nine detected apps, which drops the oldest entry.
- All Windows apps share one account and one Wine prefix. We haven't shown that one app can't make another running app call `Scan`,
  so an app ID says where the scan came from, not who caused it.

An app can also push the total up on purpose. That is a nuisance and hides nothing.

## Changes during the round

All are now part of the text above.

| Raised by | Change |
|---|---|
| Security | `blocked` after repeated crashes; `starting` on a reload; no archive member names; stand-in account on the private bus |
| Compat | newest detection per app ID, up to 8; limited disk writes; app ID labelled as an app name |
| Kernel | `StateDirectory`; the group number is looked up at build time; save, restart and read back in the guest |
| Shell | no call when the bus name loses its owner; `app_id` always from the broker; newest first |
| Coordinator | total that never goes down; dropped flag; nine-ID test; self-check timing |
| Testing | self-check after the third failure; stand-in clocks for the timing tests |

## Objection round

| Team | Objection or "no objection" | Answer |
|---|---|---|
| Shell | no objection | both points added, and three more desktop test cases |
| Kernel | no objection once the state folder is in | added |
| Testing | no objection once the self-check is in | added |
| Compat | no objection once detections are kept per app | added |

## Coordinator ruling

Accepted on 2026-12-22, once the self-check was in the note, which it now is. The guest tests wait for a later image.
