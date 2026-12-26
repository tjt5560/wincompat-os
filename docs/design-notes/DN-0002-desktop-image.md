<!-- SPDX-License-Identifier: MPL-2.0 -->
# DN-0002: Image that boots to a desktop

- id: DN-0002
- date: 2026-12-22
- proposing team: Kernel
- teams affected: Shell (session command, packages), Compat (Windows app windows), Security (what apps may reach on the
  desktop), Testing (screenshot test)
- status: accepted for testing only; build code is in, the image isn't built or booted yet

## Problem

Phase 3's first exit criterion is a QEMU boot with virtio-gpu that reaches a desktop with the taskbar and Start menu, shown
in a screenshot test. The kernel is ready: DRM, virtio-gpu, evdev and virtio-input are built in, and
`virtio-gpu-test.sh` has checked them in the guest. The images have no compositor, no graphics libraries and no way to
start a session for a user.

## Proposal

**A third image, `wcos-systemd-desktop.img`.** `build-image.sh` gets an opt-in `WCOS_DESKTOP=1` on top of `WCOS_WINE=1`. The two
existing images and their package lists don't change.

**Packages** (Debian 13, no recommended extras):

| For | Packages |
|---|---|
| Login session | `libpam-systemd`, `dbus-user-session` |
| Compositor | `labwc` 0.8.3, which brings in wlroots, `libseat1` and `xwayland` |
| Drawing | `libegl1`, `libgles2`, `libgl1-mesa-dri` |
| Shell | `libgtk-4-1`, `libgtk4-layer-shell0`, `at-spi2-core`, `fonts-inter`, and `fonts-dejavu-core` as the fallback font (already in the Wine image) |

Left out: a login manager, `seatd`, 32-bit graphics libraries, Vulkan drivers, audio and `grim`.

**Size.** From an `apt` simulation against the built Wine image, not a real build:

| | Added |
|---|---|
| Packages | 95 |
| Installed | 287 MiB, of which `libllvm19` is 124 MiB and Mesa's main library 41 MiB |
| Debian download | 64 MiB, a rough guide to the growth of the compressed archive (439 MiB today) |

The Wine image's root partition has 1551 MiB free, so its size can stay the same. LLVM can't be dropped: `labwc` pulls it in
through wlroots and Mesa. 32-bit graphics libraries would add another 216 MiB, so they wait until an app needs them.

**How the session starts**

1. `graphical.target` starts `wcos-desktop.service`, a system unit with `User=wcos-user`, `PAMName=wcos-desktop` and `TTYPath=/dev/tty1`.
   (The image has no `login` PAM file, so it brings its own, which refuses every password sign-in.)
   It replaces the login prompt on that terminal. Its input is `StandardInput=null` and its output goes to the journal and the serial console, so `tty1`
   only names the screen for `logind` and isn't the session's controlling terminal. Otherwise a Windows app started from the
   desktop could inherit it and type into it.
2. PAM registers the session with `systemd-logind` on `seat0`. That creates `/run/user/<uid>` and the user's D-Bus session.
3. The unit runs `labwc -C /usr/share/wcos/labwc -S /usr/libexec/wcos/wcos-desktop-session`. Shell owns that command and labwc's
   settings (`shell/session/`). Until the real shell may go in, `/usr/libexec/wcos/wcos-shell` is a placeholder that fills the screen
   with four colours.
4. The unit uses `Restart=always`, up to 5 times in 60 s. `labwc` exits with code 0 when its `-S` command ends, so `on-failure`
   wouldn't bring the desktop back. Shell's start command restarts the shell after a crash, and exits if it keeps crashing
   so `systemd` takes over. The serial console and the existing self-test keep working either way.

This signs in without a password, so the image is for testing only. Its root filesystem gets the label `WCOS-TEST-ONLY`,
and release packaging and both release checks refuse any image with that label, whatever the file is called
(`kernel/preview/check_test_only.py`). The build must set the label when `WCOS_DESKTOP=1`. A real login screen needs its own note.

**No root**

- *In the guest:* the compositor and shell run as `wcos-user`. `logind` hands them the screen and input devices, so the account
  isn't added to the `video` or `input` groups. `LIBSEAT_BACKEND=logind` rules out the other ways in.
- *On the host:* QEMU runs as a normal user, as today, with `-vga none -device virtio-gpu-pci`, a virtio keyboard and a virtio
  tablet. Building the image still needs `sudo`, like the current ones.

**Drawing.** Plain virtio-gpu has no 3D, so the first version draws in software: `WLR_RENDERER=pixman` for labwc and
`GSK_RENDERER=cairo` for GTK. That is enough for criterion 1. It says nothing about the 60 fps criterion, which needs a
session with a GPU.

**Screenshot.** The test asks QEMU for a `screendump`. It captures what the virtual screen shows, needs no screenshot tool in
the image, and also catches a blank screen. Shell prints two
lines to the serial console, each once that part is drawn, with its position and size in screen pixels:
`WCOS-SHELL-READY X Y W H` for the taskbar and `WCOS-SHELL-START-OPEN X Y W H` for the Start menu. The test still retries the
screenshot briefly, because a frame can reach the screen slightly after its line prints.

## Open points

- **Windows apps on the desktop (criterion 2, not needed for criterion 1).** They run as `wcos-app`, which can't enter
  `wcos-user`'s `/run/user` folder, so they can't reach the compositor. Simply opening that socket to them would also let any app
  take screenshots, control other windows and send fake key presses. [DN-0003](DN-0003-app-isolation.md) proposes a
  restricted socket for `wcos-app` instead.
- **Xwayland** is a hard dependency of `labwc`. It sets `DISPLAY=:0` itself, so Shell's start command unsets it for
  the shell and the apps it starts. That is not a security barrier: Xwayland is still there.
- **Licences:** `labwc` is approved (see the ruling). The other new packages are listed in
  [DESKTOP_PACKAGES.md](../../kernel/systemd-image/DESKTOP_PACKAGES.md), accepted for this testing-only image.
  GTK 4 loads `liblzo2`, which is GPL-2-or-later and accepted for this image only.
- **Terminal input:** the kernel has `CONFIG_LEGACY_TIOCSTI=y`, which lets a process type into its own controlling terminal. We turn it
  off at the next kernel rebuild, as a second barrier. That `labwc` and `logind` work with `StandardInput=null` is expected from
  the documentation and has to be shown at the first boot.
- **No text on screen before the desktop:** the kernel has no framebuffer console, so the screen stays blank until labwc
  starts. Boot messages stay on the serial console.
- **Memory:** the current default is 2 GiB. To be measured with the desktop running.

## Alternatives

- **A login manager such as `greetd`.** It adds a root service that isn't needed for one fixed test account.
- **`seatd`, or adding the user to `video` and `input`.** Both give wider device access than a `logind` session.
- **Adding the desktop to the Wine image.** It would grow the image being signed off and change what was tested.
- **Building on the base image.** It is smaller, but Windows apps are the next criterion and need Wine.

## Tests

1. Build check: every package is present, including `fonts-dejavu-core`; the root label is `WCOS-TEST-ONLY`;
   `compat/apps/wayland_readiness.py --rootfs <dir> --require-wayland-ready` passes; and the two existing images keep their
   package lists.
2. Boot under KVM and in emulation, without root on the host: `WCOS-SYSTEMD-OK`, no failed units, and the broker checks still
   pass.
3. Session check: labwc and the shell run as `wcos-user`, the session is active on `seat0`, and the account is in neither `video` nor
   `input`.
4. Screenshot with the taskbar, then with Start open, opened by a key press sent through QEMU.
5. Kill labwc, then separately end the shell command normally: the session comes back both times, and nothing else fails.
6. Terminal check: a process started from the desktop as `wcos-app`, through the launcher, can't open `/dev/tty`, has no open
   terminal, and can't type into `tty1`. A control case on a scratch terminal, where typing works, shows the test can tell
   the difference. With `CONFIG_LEGACY_TIOCSTI` off, the control has to run on a kernel that still has it.

**Order:** this note accepted, licences approved, Phase 2 sign-off runs done, then a first boot with labwc and the coloured
placeholder. Shell's real taskbar and Start menu replace it when ready. Only then can criterion 1 be met.

## Objection round

| Team | Objection or "no objection" | Answer |
|---|---|---|
| Shell | No objection once three changes are in: `Restart=always`, `DISPLAY` unset by the start command, `fonts-dejavu-core` listed and checked | All three added |
| Compat | No objection for criterion 1. Run the Wayland readiness check on the finished root folder. 32-bit graphics libraries can wait. Wine picks X11 when both displays are available, so say which one apps get | Check added. DN-0003 gives apps Wayland only |
| Security | No objection once Windows apps can't inherit the desktop's terminal, with a guest test. Also turn off `CONFIG_LEGACY_TIOCSTI` at the next kernel rebuild | Added: no controlling terminal, test 6, and the kernel option as an open point |
| Testing | No objection if the ready lines go to the serial console with position and size. `screendump` suits the test | Added |

## Coordinator ruling

Dec 22, 2026: approved in direction. Not to be built until every team has answered, the Phase 2 sign-off runs are done and
the coordinator gives the final go-ahead.

- `labwc` is approved as a separate, unmodified Debian program, never linked into our code. Its licence text and matching
  source must be available with any image we ship.
- `grim` stays out; the test uses QEMU's `screendump`.
- The image is for testing only. Release packaging must refuse it, with a test.
- Windows apps get no display access in this version. The isolation note comes first.
- Final go-ahead given on Dec 22, 2026, 8:22 AM ET. The taskbar stays out until its maximised-window check passes. Windows apps
  stay off until Notepad++ opens through the restricted socket (DN-0003).
- `liblzo2` is accepted for this testing-only image. It joins the GTK licence review that blocks a public release.
