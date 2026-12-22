# DN-0002: Image that boots to a desktop

- id: DN-0002
- date: 2026-12-22
- proposing team: Kernel
- teams affected: Shell (session command, packages), Compat (Windows app windows), Security (what apps may reach on the
  desktop), Testing (screenshot test)
- status: in objection round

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
| Shell | `libgtk-4-1`, `libgtk4-layer-shell0`, `at-spi2-core`, `fonts-inter` |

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

1. `graphical.target` starts `wcos-desktop.service`, a system unit with `User=wcos-user`, `PAMName=login` and `TTYPath=/dev/tty1`.
   It replaces the login prompt on that terminal.
2. PAM registers the session with `systemd-logind` on `seat0`. That creates `/run/user/<uid>` and the user's D-Bus session.
3. The unit runs `labwc -S <shell command>`. Shell owns that command and labwc's settings.
4. If the session fails, `systemd` restarts it, up to 5 times in 60 s. The serial console and the existing self-test keep
   working either way.

This signs in without a password, so it is for the test image only. A real login screen needs its own note.

**No root**

- *In the guest:* the compositor and shell run as `wcos-user`. `logind` hands them the screen and input devices, so the account
  isn't added to the `video` or `input` groups. `LIBSEAT_BACKEND=logind` rules out the other ways in.
- *On the host:* QEMU runs as a normal user, as today, with `-vga none -device virtio-gpu-pci`, a virtio keyboard and a virtio
  tablet. Building the image still needs `sudo`, like the current ones.

**Drawing.** Plain virtio-gpu has no 3D, so the first version draws in software: `WLR_RENDERER=pixman` for labwc and
`GSK_RENDERER=cairo` for GTK. That is enough for criterion 1. It says nothing about the 60 fps criterion, which needs a
session with a GPU.

**Screenshot.** The test asks QEMU for a `screendump`. It captures what the virtual screen shows, needs no screenshot tool in
the image, and also catches a blank screen. The shell prints a ready line to the journal after its first frame, so the
test doesn't guess with a timer.

## Open points

- **Windows apps on the desktop (criterion 2, not needed for criterion 1).** They run as `wcos-app`, which can't enter
  `wcos-user`'s `/run/user` folder, so they can't reach the compositor. Simply opening that socket to them would also let any app
  take screenshots, control other windows and send fake key presses. labwc 0.8.3 contains the Wayland security-context
  protocol and code that blocks such requests, so a separate, restricted socket for `wcos-app` looks possible. Not tried.
  It needs its own note with Compat and Security.
- **Xwayland** is a hard dependency of `labwc`. The first version sets no `DISPLAY` for apps.
- **Licences:** `labwc` is GPL-2 and isn't in `LICENSE_ALLOWLIST.md` yet. It would run as a separate, unmodified Debian program.
  It needs the coordinator's OK before it goes into an image. The other new packages need the same check.
- **No text on screen before the desktop:** the kernel has no framebuffer console, so the screen stays blank until labwc
  starts. Boot messages stay on the serial console.
- **Memory:** the current default is 2 GiB. To be measured with the desktop running.

## Alternatives

- **A login manager such as `greetd`.** It adds a root service that isn't needed for one fixed test account.
- **`seatd`, or adding the user to `video` and `input`.** Both give wider device access than a `logind` session.
- **Adding the desktop to the Wine image.** It would grow the image being signed off and change what was tested.
- **Building on the base image.** It is smaller, but Windows apps are the next criterion and need Wine.

## Tests

1. Build check: every package is present, and the two existing images keep their package lists.
2. Boot under KVM and in emulation, without root on the host: `WCOS-SYSTEMD-OK`, no failed units, and the broker checks still
   pass.
3. Session check: labwc and the shell run as `wcos-user`, the session is active on `seat0`, and the account is in neither `video` nor
   `input`.
4. Screenshot with the taskbar, then with Start open, opened by a key press sent through QEMU.
5. Kill labwc: the session comes back, and nothing else fails.

**Order:** this note accepted, licences approved, Phase 2 sign-off runs done, then a first boot with labwc and the spike's
GTK taskbar. Shell's real taskbar and Start menu replace it when ready. Only then can criterion 1 be met.

## Objection round

| Team | Objection or "no objection" | Answer |
|---|---|---|
| Shell | | |
| Compat | | |
| Security | | |
| Testing | | |

## Coordinator ruling

Pending. Nothing is built until then.
