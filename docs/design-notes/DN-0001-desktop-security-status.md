# DN-0001: Security status for the desktop

- id: DN-0001
- date: 2026-12-22
- proposing team: Security
- teams affected: Shell (shows it), Kernel (image config), Testing (contract test), Compat (no change expected)
- status: in objection round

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
| `last_detection` | `a{sv}` | absent if there is none. Holds `time` (`t`), `names` (`as`, at most 8) and `app_id` (`s`, may be `unknown`) |

**`StatusChanged`** has no arguments. It only tells the desktop to call `GetStatus` again, because any local account can
receive a broadcast signal. The broker sends it at most once a second, and always after the last change.

Rules for the broker:

- `engine` is `starting` while loading, `blocked` when `State` is `degraded`, otherwise `ready`. The internal load flag alone
  isn't enough: it stays `failed` after a later scan has recovered the engine.
- Dates come only from a verified manifest, never from file times.
- A detection is a `malicious` verdict from any scan method. Files that couldn't be inspected don't count.
- The last detection is saved in `/var/lib/wcos-sec/` (root only, replaced atomically), so it survives a restart. Failing to
  save it never changes a verdict.
- No file name or path is included. The caller supplies that text, so an app could put its own words on the desktop. The
  launcher already names the file it blocked.

**Access.** Only root and the `wcos-users` group may call `GetStatus`. The broker checks this itself with a new `status_gids`
setting, and the bus policy says the same. That group gets no scan method. `wcos-app` gets no `GetStatus`, so a Windows app can't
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
| no `last_detection`, record `ok` | "Nothing detected so far" |
| record `unavailable` | "Detection history unavailable", never "nothing detected" |

The desktop doesn't say "You're protected": the image checks apps at launch and doesn't watch files in the background. All
text from the broker is shown as plain text, without markup. The desktop calls `GetStatus` once at login, which starts the
broker if needed, then after each `StatusChanged` and whenever the bus name changes owner. It doesn't poll.

Not included: history lists, quarantine, scan buttons, firewall, settings, or any action.

## Alternatives

- **More properties instead of a method.** `wcos-app` can already read every property, so Windows apps would see detections.
- **A status file.** It goes stale if the broker dies and would still say `ready`.
- **Desktop reads the root-only stores.** That needs more privilege for the desktop.

## Tests

- Each engine state, including recovery after a failed load, and an answer while a scan is running.
- `builtin` and `signed` definitions; dates never come from file times.
- A detection survives a broker restart; a damaged or unwritable record gives `unavailable` and the verdict is unchanged.
- `wcos-users` can call only `GetStatus`; `wcos-app` and other accounts can't, on a private bus with the real policy.
- Contract test for the keys, types and signal. Shell tests the unavailable, malformed and unknown-value cases with a fake.
- In the guest: `wcos-user` reads the status, and `wcos-app` is refused.

Full list: [DESKTOP_STATUS_TEST_CASES.md](../security/DESKTOP_STATUS_TEST_CASES.md).

## Changes during the round

Writing the test cases showed four gaps. These rules replace the text above where they differ.

1. **Repeated crashes.** `State` stays `ok` when the engine crashes on every scan (checked with five in a row), so the desktop
   would say `ready` while every launch is blocked. New rule: `engine` is also `blocked` after 3 engine failures in a row, until
   the engine next answers properly. Verdicts don't change.
2. **Reloading definitions.** `State` also stays `ok` while the engine restarts for new definitions. New rule: `engine` is
   `starting` during any engine restart, not just the first.
3. **Archive member names.** Detection text in a verdict can end with the name of a file inside an archive, which the archive's
   author chooses. New rule: `names` holds only the engine and detection name, printable, at most 128 characters each.
4. **Policy test.** The real accounts exist only in the guest. On the private bus, a test account stands in for them.

## Objection round

| Team | Objection or "no objection" | Answer |
|---|---|---|
| Shell | | |
| Kernel | | |
| Testing | | |
| Compat | | |

## Coordinator ruling

Pending. No code until then.
