# Desktop session: start script and labwc settings
<!-- SPDX-License-Identifier: MPL-2.0 -->

For the testing-only desktop image ([DN-0002](../../docs/design-notes/DN-0002-desktop-image.md)). Not in any image yet.

| File | Install as |
|---|---|
| `wcos-desktop-session` | `/usr/libexec/wcos/wcos-desktop-session`, mode 0755 |
| `labwc/rc.xml`, `labwc/menu.xml` | `/usr/share/wcos/labwc/` |
| `applications/wcos-explorer.desktop` | `/usr/share/applications/wcos-explorer.desktop`, mode 0644 |

    labwc -C /usr/share/wcos/labwc -S /usr/libexec/wcos/wcos-desktop-session

It expects `/usr/libexec/wcos/wcos-app-display` and `/usr/libexec/wcos/wcos-shell`. **`wcos-shell` doesn't exist yet.**

- A crashed shell is started again after 1 s. The fourth crash within 60 s ends the session, and `systemd` starts it again.
- `wcos-app-display` starts first and keeps running when only the shell restarts. The shell doesn't wait for it. If it fails
  or stops, it isn't started again until the next session, and Windows apps are refused.
- The Windows key runs `wcos-shell --toggle-start` and `Win+E` runs `/usr/bin/wcos-explorer` (both without `DISPLAY`). The other keys are in `rc.xml`; labwc's own key list is off.
- The shell's ready lines go to standard output, so the unit has to send that to the serial console as well as the journal.

Test: `python3 shell/session/tests/test_session.py` (about 10 s; the live part needs labwc and wtype). It uses stand-in shells
and the real `wcos-app-display`. **Not tested:** `systemd`, virtio-gpu, the window keys (Alt+Tab, Alt+F4, snapping) and the
empty right-click menu.
