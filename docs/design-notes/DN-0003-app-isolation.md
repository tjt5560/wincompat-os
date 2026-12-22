# DN-0003: Keeping Windows apps apart on the desktop

- id: DN-0003
- date: 2026-12-22
- proposing team: Kernel
- teams affected: Security (review, launch policy), Compat (launcher, Wine display driver, prefixes), Shell (session start),
  Testing (guest tests)
- status: in objection round

## Problem

Windows apps run as `wcos-app`, and the desktop runs as `wcos-user` ([DN-0002](DN-0002-desktop-image.md)). Apps need to show
windows there without being able to capture the screen, read keys meant for others, or send fake input. There are two
boundaries, and they need different fixes:

1. **Windows apps and the rest of the desktop.** labwc can enforce this one.
2. **One Windows app and another.** labwc can't, because all Windows apps share one account and one Wine prefix.

## What labwc and Xwayland already do

Tested on 2026-12-22 with labwc 0.8.3, headless with software drawing, using Linux test programs. **Not tested: Wine, the
guest image, or virtio-gpu.** "Restricted socket" means one made with the `security-context-v1` Wayland protocol.

| Case | Result |
|---|---|
| Normal labwc socket | A client can take a screenshot, type into another app's window, and list windows. The control and clipboard-manager interfaces are open too. |
| Restricted socket | labwc hides 17 interfaces, including screenshots, virtual keyboard and pointer, window control, clipboard manager, panels and lock screen. Asking for a hidden one by number was refused for all 17. The screenshot and typing tools failed. |
| Normal window on the restricted socket | Opens, shows and takes typing, also when the app runs under a different account. |
| Another account on either socket | Refused until the socket is opened to that account. |
| X11 app against a Wayland window | Couldn't see the window, read its keys or type into it. |
| **X11 app against another X11 app on the same Xwayland** | **Not separated.** It captured the other window, read every key typed into it and typed into it. |
| Another account on labwc's own Xwayland | Refused. |
| Separate Xwayland, started through the restricted socket | Its X11 app worked. The shared Xwayland couldn't see that window or its keys. |

**Read about or reasoned, not tested:**

- Windows programs on one desktop can normally find each other's windows, send them messages and input, and read their contents.
  Wine provides those calls through its shared `wineserver`, so they should work inside one prefix whichever display driver is
  used. labwc never sees them.
- Processes under the same account can also signal each other, and reach each other's files and sockets. The kernel has Yama, which can
  limit debugging of other processes, but we haven't checked its setting in the guest.
- An app on the restricted socket can still use the ordinary clipboard while it has focus. It can also draw a full-screen
  window that imitates the desktop or a login prompt.

## Proposal

**Step 1: protect the desktop. Needed before any Windows app opens on it (Phase 3, criterion 2).**

- A small program in the `wcos-user` session creates one restricted socket for Windows apps. Shell's session script starts it
  before the shell, and it keeps running if only the shell restarts, so open Windows apps aren't affected. Only
  `wcos-app` can open it. The normal socket stays in `/run/user/<uid>`, closed to other accounts.
- Wine uses its Wayland driver. The launcher sets `WAYLAND_DISPLAY` to that socket and never passes `DISPLAY`, because Wine
  picks X11 when both are available. Today the launcher accepts `DISPLAY` from its caller; it must refuse it.
- If the restricted socket can't be made, Windows apps don't open. There is no fallback to the normal socket. The
  launcher passes the reason to the desktop; Shell and Compat agree that message before criterion 2.
- A Windows app chooses its own window title and app ID. The taskbar shows both as plain text and never uses them to decide
  trust or show a security status.
- An app that only works through X11 gets its own Xwayland on the restricted socket, never labwc's shared one. That Xwayland shows
  the app inside one plain outer window, so it is a stopgap and waits until an app needs it.

The launcher accepts only a plain name for `WAYLAND_DISPLAY`, looked up in `/run/user/<uid of wcos-app>`. Compat and Kernel need to
agree where the socket lives: make it available under that folder, or have the launcher allow one fixed path.

**Step 2: separate Windows apps from each other. Needs its own note.** It takes a separate Wine prefix for each app or trust group,
and a separate account or an equally strong sandbox. That costs disk space and start-up time, and breaks apps that expect
to share data. A restricted socket for each app only helps once this exists.

**Until step 2 is done, we can say "Windows apps can't capture or control the desktop", once the guest tests pass. We can't say
"Windows apps are isolated from each other".**

**Imitation stays a known gap in both steps.** A full-screen app can still copy the desktop or a login prompt, so "can't capture
or control" must not be read as "can't imitate". Shell will look at a key that always brings back the real desktop. Nothing
like that has been tested.

## Alternatives

- **Give apps the normal socket.** Rejected: any app could take screenshots and send keys.
- **One shared Xwayland for all apps.** Rejected: the test above shows no separation between X11 apps.
- **A restricted socket per app straight away.** It looks stronger but adds little while all apps share an account and a
  `wineserver`.
- **Run Windows apps as `wcos-user`.** Rejected: they could open the normal socket directly.

## Tests

1. **In the guest, as `wcos-app`:** the normal socket and labwc's X11 display are refused, all the interfaces above are hidden
   and refused, and the same requests from `wcos-user` succeed, so the test can tell the difference.
2. **With Wine:** Notepad++ opens through its Wayland driver on the restricted socket, with no `DISPLAY` set.
3. **Launcher:** a caller that passes `DISPLAY` is refused, and the app doesn't start.
4. **Terminal:** the terminal check from [DN-0002](DN-0002-desktop-image.md) (test 6) passes for a Windows app opened from the desktop.
5. **Fail closed:** without the restricted socket, the app doesn't open and the user gets a reason.
6. **Pin the hidden list:** the build fails if a labwc update offers restricted apps an interface not on our list.
7. **Known gap:** a test records whether one Windows program can read and type into another in the same prefix. It is
   reported as a gap, not a pass, until step 2.

The scripts and raw output from the tests above are in the git-ignored `kernel/systemd-image/work/desktop-isolation-probe/`.

## Objection round

| Team | Objection or "no objection" | Answer |
|---|---|---|
| Security | No objection once the launcher refuses `DISPLAY`, with a test, and the guest tests include the terminal check | Both added |
| Compat | | |
| Shell | No objection. Add who starts the socket, that names can't be trusted, and imitation as a known gap | All three added |
| Testing | No objection | |

## Coordinator ruling

Pending. No code is written until then.
