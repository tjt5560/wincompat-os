# DN-0004: Saying when a file's contents weren't inspected

- id: DN-0004
- date: 2026-12-22
- proposing team: Security
- teams affected: Shell (shows it), Testing (contract test), Compat (no change expected), Kernel (no change expected)
- status: in objection round

## Problem

Some files hold packed contents that we recognise but can't unpack, such as NSIS and Inno Setup installers. We check their raw
bytes, find nothing and answer `clean`. The [broker contract](../contracts/security-broker.md) says `clean` means "fully scanned",
so today that answer claims too much. The app should still start, but the result has to say what wasn't looked at.

## Proposal

The verdict stays `clean` and the app starts. Two optional keys carry the extra fact, which makes the contract 1.2.

**1. In a scan reply: `not_inspected` (`as`).** It is present only with `clean`, and only when we recognised something we can't unpack.
Values come from a fixed list: `nsis`, `inno`, `msi`, `upx`, `tar`, `rar`, `iso`, `gzip`, `xz`, `zstd`. Each appears once.

**2. In `GetStatus`: `not_inspected` (`aa{sv}`).** This is how the desktop learns about it.

| Field | Type | Meaning |
|---|---|---|
| `time` | `t` | when it was last scanned, Unix seconds |
| `app_id` | `s` | worked out by the broker, may be `unknown` |
| `formats` | `as` | the values above |

- It holds the newest entry for each app ID, newest first, at most 8. It is kept in memory only and starts empty with the broker.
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
| An entry | "App name: “setup-exe-…”. Nothing known was found in the file itself, but we couldn't look inside its packed contents (NSIS installer)." |
| `upx` | "(UPX-packed program)" in place of the installer name |
| A format the desktop doesn't know | "(packed contents)" |
| Empty list or no key | nothing. Never "fully inspected" or "safe" |

It goes in the security panel, not in a pop-up. Many ordinary installers will have it, and a warning on every install would teach
people to ignore warnings. The status line for `ready` can stay as it is.

## What changes in the contract

| Part | Change |
|---|---|
| version | 1.1 to 1.2. MINOR: new optional keys, and callers still do the same thing |
| `clean` | from "fully scanned, nothing found" to "nothing found in what was inspected; `not_inspected` names contents we recognised but couldn't inspect" |
| Optional verdict keys | add `not_inspected` and its list of values |
| `GetStatus` table | add `not_inspected` |
| "The one rule" | unchanged: only `clean` allows |
| Methods, errors, access, config | unchanged |

- **Code:** the engine, the broker's check of the engine's answer, the D-Bus reply and the status. The `VERDICT_FORMAT.md` result gets the same key.
- **Launcher:** none. It already ignores keys it doesn't know.
- **Image:** none beyond the next build that includes the code.

## A bigger gap this doesn't close

The mark says the packed contents weren't checked. It doesn't mean they get checked later. A program that an installer leaves on
disk is scanned when the desktop starts it through the launcher. If the installer starts it from inside Wine, that start probably
doesn't go through the launcher, so it probably isn't scanned. DLLs aren't scanned either. We haven't tested the first case, and Compat
should confirm it. The planned kernel-side check on every program start (M2 in [SCAN_HOOK.md](../compat/SCAN_HOOK.md)) is meant to help here.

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
- A cached answer keeps the key. A ninth app ID drops the oldest entry, and detections stay as they were.
- `wcos-app` still can't call `GetStatus`. The 1.1 launcher accepts a 1.2 reply.
- Contract test for both keys. Shell tests an unknown format, an empty list and a missing key with its fake broker.
- Before it ships: count how many of our real test apps get marked, and check each one by hand.

## Objection round

| Team | Objection or "no objection" | Answer |
|---|---|---|
| Shell | | |
| Compat | | |
| Testing | | |
| Kernel | | |

## Coordinator ruling

Open. No code until it is accepted.
