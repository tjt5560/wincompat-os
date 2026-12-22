# Anonymous update check

Status (Dec 22, 2026): written and tested against a stand-in server on the build machine. Not in the
image yet, and **no real server exists or is contacted**. Decision: D-0009 and ADR-0005 item 7
(anonymous, on by default, easy to turn off, no personal data). Code:
`security/scanner-proto/wcos_update_check.py`; units: `security/scanner-proto/systemd/wcos-update-check.*`.

## What it does
About every 4 hours, at a random offset, it asks whether newer security definitions exist. It fetches
two small files (`manifest.sig`, `manifest.json`), checks the signature with the keys in the image,
and compares the number with the installed set on this computer. It reports the answer. It does not
download definition files or install anything. There is no OS update format yet, so it does not cover
OS updates; those should use the same request code when the format exists.

## What is sent
Each of the two requests is exactly this, with the server's name and folder filled in:

```
GET /defs/manifest.json HTTP/1.1
Host: updates.example
User-Agent: WCOS-Update-Check
Connection: close
```

No ID, version, language, cookie, account, list of apps or installed definitions number. Answers can't
plant anything either: cookies and cached-copy tags are dropped, and redirects are refused.

**What we can't hide:** the server sees the computer's IP address, the time, and the encryption
handshake, which shows the kind of software in use. The name lookup goes to the network's usual DNS
service. A mirror's address could itself be personal if someone gives each user a different one; user
names, `?` queries and `#` parts are refused, but a unique folder or host name can't be recognised.

## The setting
`/var/lib/wcos-update-setting/setting.json`, changeable by desktop users (`wcos-users`) without an
administrator and not by Windows apps (`wcos-app`). It is one setting for the whole computer.

| Mode | Timer | "Check now" |
|---|---|---|
| `automatic` (default) | asks | asks |
| `manual` | no request | asks |
| `off` | no request | no request |

- "No request" includes no name lookup and no socket. The setting is read again before the second file.
- No file means the default. A damaged or unreadable setting, or a missing folder, means **no request**
  and the result `setting_unreadable`. Choosing any mode repairs it.
- With no trusted key or an unreadable definitions store it doesn't ask, since the answer would be useless.
- Updating from a file (`offline_bundle.py`) works in every mode.

## For the Settings page
Run the program as the desktop user; it prints one JSON object. `settings`; `automatic`, `manual` or
`off`; `mirror URL` or `mirror none`; `now`. Exit 0 finished, 2 failed (`state` is `failed`, with
`code` and `message`). The timer's last result is in `/var/lib/wcos-update-check/status.json`.

| `state` | Meaning |
|---|---|
| `up_to_date`, `update_available` (with `version`) | the server's signed answer was accepted |
| `off`, `manual`, `setting_changed` | the setting stopped the check |
| `no_server_chosen` | nothing to contact; this is how it ships today |
| `failed` | show "Couldn't check for updates", never "up to date" |

## Tests
`tests/test_update_check.py` runs the real program against an HTTPS server on 127.0.0.1 that records
raw bytes. It compares the whole request with the fixed text, repeats it as two different users with
different home folders, languages, time zones and installed sets, and requires identical bytes. For
"off" it requires no connection at the server and no socket call inside the program.

Not tested: the service and timer running under systemd with their restrictions, the folder
permissions in a real image, and a check that the whole image makes no other connections.
