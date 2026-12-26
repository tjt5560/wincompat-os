# Anonymous update check, download and install
<!-- SPDX-License-Identifier: MPL-2.0 -->

Status (Dec 22, 2026): written and tested end to end against a stand-in server on the build machine, with a
throwaway key. **No real server or real signing key exists.** The check is in the image scripts; the
download and install parts are not yet. Decision: D-0009 and ADR-0005 item 7 (anonymous, on by default,
easy to turn off, no personal data). Code: `wcos_update_check.py` and `wcos_update_install.py` in
`security/scanner-proto/`; units: `systemd/wcos-update-*` there.

## What it does
1. **Check.** About every 4 hours, at a random offset, `wcos-update-check` (its own unprivileged account)
   fetches `manifest.sig` and `manifest.json`, checks the signature with the keys in the image, and
   compares the number with the installed set.
2. **Download.** If the set is newer it fetches every file in it, checks each size and SHA-256, and leaves
   the set in its own folder. It doesn't start unless 200 MiB would stay free afterwards. A set that isn't complete and correct is deleted.
3. **Install.** `wcos-update-install` (root, no network access) trusts nothing from step 2. It copies the
   files, checks signature, hashes, dates and number again, compiles the rules, switches to the new set, and
   makes the sandboxed engine detect a harmless test file with it.
4. **Use.** The broker reloads. It loads the installed set only if it still verifies.

There is no OS update format yet, so this covers definitions only.

## Going back
| What fails | What stays in use |
|---|---|
| download, signature, hash, date, number or rule compile | the set in use; nothing was switched |
| the test file isn't detected | the last good set, or the image's own rules if there was none |
| the engine can't start on it, or crashes 3 times within 5 minutes of the install | the same |
| installed files are damaged later | the earlier set if it verifies, else the image's own rules |

A set undone after step 3 keeps its number used up, so it can't return; the check then says
`waiting_for_fixed_update` until a higher number is published. A signed set whose rules don't compile is
fetched again at each check. A power cut between the switch and the test leaves an untested set in use;
the crash rule covers it only in the first 5 minutes.

## What is sent
Every request is exactly this, with the server's name and folder filled in:

```
GET /defs/manifest.json HTTP/1.1
Host: updates.example
User-Agent: WCOS-Update-Check
Connection: close
```

No ID, version, language, cookie, account, list of apps or installed definitions number. Answers can't
plant anything either: cookies and cached-copy tags are dropped, and redirects are refused.

**Downloads say a little more.** Fetching the files shows that this computer didn't have the set yet. The
whole set is always fetched, so the server can't tell which one it had.

**What we can't hide:** the server sees the computer's IP address, the time, and the encryption
handshake, which shows the kind of software in use. The name lookup goes to the network's usual DNS
service. A mirror's address could itself be personal if someone gives each user a different one; user
names, `?` queries and `#` parts are refused, but a unique folder or host name can't be recognised.

## The setting
`/var/lib/wcos-update-setting/setting.json`, changeable by desktop users (`wcos-users`) without an
administrator and not by Windows apps (`wcos-app`). It is one setting for the whole computer.

| Mode | Timer | "Check now", "Update now" |
|---|---|---|
| `automatic` (default) | asks and installs | asks |
| `manual` | no request | asks |
| `off` | no request | no request |

- "No request" includes no name lookup and no socket. The setting is read again before every file.
- No file means the default. A damaged or unreadable setting, or a missing folder, means **no request**
  and the result `setting_unreadable`. Choosing any mode repairs it.
- With no trusted key or an unreadable definitions store it doesn't ask, since the answer would be useless.
- Updating from a file (`offline_bundle.py`) works in every mode.

## For the Settings page
Run the program as the desktop user; it prints one JSON object. `settings`; `automatic`, `manual` or
`off`; `mirror URL` or `mirror none`; `now` (checks only); `install` (the service checks and
installs once). Exit 0 finished, 2 failed (`state` is `failed`, with
`code` and `message`). The service's last check is in
`/var/lib/wcos-update-check/status.json`, the last install in `/var/lib/wcos-update-install/status.json`.

| `state` | Meaning |
|---|---|
| `up_to_date`, `update_available` (with `version`) | the server's signed answer was accepted |
| `downloaded` (with `version`) | handed to the installer; read its result |
| `waiting_for_fixed_update` | the newest set failed here and was undone |
| `installed` (with `version`) | installer only: in the store and tested |
| `requested` | `install` was accepted |
| `off`, `manual`, `setting_changed` | the setting stopped the check |
| `no_server_chosen` | nothing to contact; this is how it ships today |
| `failed` | show "Couldn't check for updates", never "up to date" |

## Tests
`tests/test_update_check.py` runs the real program against an HTTPS server on 127.0.0.1 that records
raw bytes. It compares the whole request with the fixed text, repeats it as two different users with
different home folders, languages, time zones and installed sets, and requires identical bytes. For
"off" it requires no connection at the server and no socket call inside the program.

`tests/test_update_install.py` runs the check, the installer, the real engine and the real broker together:
damaged, cut-off and swapped files, replay, a set that fails its test, an engine that can't start, and
damage after installing.

Not tested: the units running under systemd with their restrictions, the folder
permissions in a real image, and a check that the whole image makes no other connections.
