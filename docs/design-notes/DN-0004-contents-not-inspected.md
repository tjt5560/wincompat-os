<!-- SPDX-License-Identifier: MPL-2.0 -->
# DN-0004: Saying when a file's contents weren't inspected

- id: DN-0004
- date: 2026-12-22
- proposing team: Security
- teams affected: Shell (shows it), Testing (contract test), Compat (no change expected), Kernel (no change expected)
- status: accepted 2026-12-22

## Problem

Some files hold packed contents that we recognise but can't unpack, such as NSIS and Inno Setup installers. We check their raw
bytes, find nothing and answer `clean`. The [broker contract](../contracts/security-broker.md) says `clean` means "fully scanned",
so today that answer claims too much. The app should still start, but the result has to say what wasn't looked at.

## Proposal

The verdict stays `clean` and the app starts. Three new keys carry the extra fact, which makes the contract 1.2.

**1. In a scan reply: `not_inspected` (`as`).** It is present only with `clean`, and only when we recognised something we can't unpack.
Values come from a fixed list: `nsis`, `inno`, `msi`, `upx`, `tar`, `rar`, `iso`, `gzip`, `xz`, `zstd`. Each appears once.

**2. In `GetStatus`: `not_inspected` (`aa{sv}`) and `not_inspected_dropped` (`b`).** This is how the desktop learns about it. Both are
always present. Each entry in the list holds:

| Field | Type | Meaning |
|---|---|---|
| `time` | `t` | the app's latest scan that had something to mark, Unix seconds |
| `app_id` | `s` | worked out by the broker, may be `unknown` |
| `formats` | `as` | every value seen for this app ID since the broker started |

- There is one entry for each app ID, newest first, at most 8. The list is kept in memory only and starts empty with the broker.
- `not_inspected_dropped` turns true when a ninth app ID pushes out the oldest entry, and stays true until the broker restarts.
- **It is a history, like `detections`.** A later scan with nothing to mark doesn't remove the entry. The launch scan runs as the app's
  own account, so the broker can't tell it from a scan the app asks for. If a clean scan removed the entry, an app could clear its
  own by scanning a harmless file. For the same reason a new scan adds formats and never removes any.
- **Apps with the ID `unknown` share one entry**, which collects the formats of all of them. The desktop can't tell them apart.
- It is separate from `detections` and never changes the detection total. `StatusChanged` is sent as for a detection, within the
  same limit of one a second.
- Access doesn't change: only root and `wcos-users` can read it. No file name, path or archive member name is included.

**No key doesn't mean fully inspected.** It only means we recognised no gap. An unknown packer, or a known one with its marker
changed, gives no mark. This is information for a person, not protection, and no program may treat a missing key as proof.

**How the broker fills it in**

- The engine looks for each format's marker where that format puts it. `tar`, `rar`, `iso`, `gzip`, `xz`, `zstd` and `msi` count only
  at the start of a file or archive member, because short markers turn up by chance elsewhere. `msi` also needs the installer's
  class ID, because other document types share its container.
- Markers come from public format documentation, with the source noted for each. No code is copied.
- The broker doesn't trust the engine. A value outside the list, or the key with any other verdict, is an `engine_protocol` failure and
  blocks, like any other malformed answer.
- The verdict cache keeps the key, so a cached answer says the same thing.

**What doesn't change**

- An archive we do support but can't read in full, such as an encrypted zip, is still `unscannable` and blocked.
- `malicious` still wins: a detection in the raw bytes blocks the file and the key is absent.
- A file skipped by an admin exclusion keeps `reason_code` = `excluded`.

**What the desktop shows** (wording is Shell's to change, the meaning isn't)

| Case | Suggested text |
|---|---|
| Section heading | "Contents not inspected" |
| An entry | the time, "App name: “…”", then "This app has packed contents we couldn't open (NSIS installer), so they weren't checked." |
| A format the desktop doesn't know | the same text without the brackets, never the raw value |
| `not_inspected_dropped` | "Only the most recent apps are shown" |
| Empty list or no key | nothing. Never "fully inspected" or "safe" |

The entry doesn't say "nothing harmful was found". It stays in the list, and a later scan may have found something. The desktop doesn't
use this list to say whether an app was allowed or blocked.

It goes in the security panel, not in a pop-up. Many ordinary installers will have it, and a warning on every install would teach
people to ignore warnings. The status line for `ready` can stay as it is.

## What changes in the contract

| Part | Change |
|---|---|
| version | 1.1 to 1.2. MINOR: new keys only, and callers still do the same thing |
| `clean` | from "fully scanned, nothing found" to "nothing found in what was inspected; `not_inspected` names contents we recognised but couldn't inspect" |
| Optional verdict keys | add `not_inspected` and its list of values |
| `GetStatus` table | add `not_inspected` and `not_inspected_dropped` |
| "The one rule" | unchanged: only `clean` allows |
| Methods, errors, access, config | unchanged |

- **Code:** the engine, the broker's check of the engine's answer, the D-Bus reply and the status. The `VERDICT_FORMAT.md` result gets the same key.
- **Launcher:** none. It already ignores keys it doesn't know.
- **Image:** none beyond the next build that includes the code.

## A bigger gap this doesn't close

The mark says the packed contents weren't checked. It doesn't mean they get checked later. A program that an installer leaves on
disk is scanned when the desktop starts it through the launcher. A program that another Windows program starts isn't scanned, because
Wine opens the file itself and our launcher never sees it. DLLs aren't scanned either. **We have no tested fix for this yet.**

The check planned for M2, `FAN_OPEN_EXEC_PERM`, wouldn't catch it. It fires when Linux executes a file, and Compat measured that Wine
only opens these files: a program, the program it started and a DLL got ordinary opens and no execute opens in 3 of 3 runs, with our
Wine version on the test PC's own kernel ([scan hook notes](../compat/SCAN_HOOK.md)). `FAN_OPEN_PERM` covers ordinary opens, DLLs
included, but fires far more often. The guest showed the same on our kernel. The cost still has to be measured before the M2 hook is
chosen ([DN-0005](DN-0005-scan-on-open.md)).

`.msi` files don't reach the scanner through the launcher today, because it refuses anything that isn't a Windows program. The `msi`
value covers other scans. Opening them through `msiexec` would need its own scan of the package first.

## Alternatives

- **A new verdict such as `partial`.** Every existing caller treats an unknown verdict as a block, so these apps would stop working.
- **Put it in `reason_code`.** It holds one value, and a file can contain several formats.
- **A line on the launcher's error output.** The app writes to the same output, so it could fake the line or bury it.
- **Unpack these formats.** Worth doing for NSIS later, but there will always be formats we can't open.
- **Mark every file with unexplained packed data.** Signed programs and games would often be marked, and the mark would lose its meaning.

## Tests

- One synthetic sample for each format gives `clean` with the right value. The same marker in the wrong place gives no key.
- Harmless programs of our own, and an ordinary document in the same container as `msi`, give no key.
- A test file with both a detection and a marker is `malicious` without the key. An encrypted zip is still `unscannable`.
- A made-up value, a duplicate, or the key with another verdict from a stand-in engine blocks as `engine_protocol`.
- A cached answer keeps the key. Detections stay as they were.
- `not_inspected_dropped` is false with 8 app IDs and true with 9, when the oldest entry goes.
- A later clean scan with nothing to mark keeps the entry. A scan with another format adds to it. Two `unknown` apps share one entry.
- `wcos-app` still can't call `GetStatus`. The 1.1 launcher accepts a 1.2 reply.
- Contract test for all three keys. Shell tests an unknown format, an empty list and a missing key with its fake broker.
- Before it ships: count how many of our real test apps get marked, and check each one by hand.

## Objection round

| Team | Objection or "no objection" | Answer |
|---|---|---|
| Shell | no objection with new wording and a flag for more than 8 apps | flag added; wording changed again because entries are a history, so Shell confirms it |
| Compat | no objection | the M2 text is corrected and the `.msi` limit added |
| Testing | no objection once two cases are settled | entries stay after a clean scan; `unknown` apps share one entry |
| Kernel | no objection | the M2 text is corrected |

## Coordinator ruling

Accepted, Dec 22, 2026, as updated in `2367537`. Entries stay as a dated history until the broker restarts, because an app must not
be able to clear its own warning; this replaces an earlier ruling that a later scan clears the entry. Shell can still adjust the text.
