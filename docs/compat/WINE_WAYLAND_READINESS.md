# Wine Wayland & Compositor Readiness Audit (Phase 3)
<!-- SPDX-License-Identifier: MPL-2.0 -->

This document audits our current Wine 10 installation and guest rootfs images against
Phase 3's goal of running Windows GUI apps under a real Wayland compositor on `virtio-gpu`
(moving off headless `Xvfb`).

- **Kernel side (already ready):** Kernel's `a182d96` verified Linux `7.3.9-wcos` already builds
  in `CONFIG_DRM=y`, `CONFIG_DRM_KMS_HELPER=y`, `CONFIG_DRM_VIRTIO_GPU=y`,
  `CONFIG_DRM_VIRTIO_GPU_KMS=y`, `CONFIG_INPUT_EVDEV=y`, and `CONFIG_VIRTIO_INPUT=y` —
  live-verified on `wcos-systemd.img` (`/dev/dri/card0`, `card0-Virtual-1` connected with 26
  modes starting `1280x800`, 5 `evdev` nodes). No kernel rebuild is needed for Wayland KMS.
- **Automated checker:** `python3 compat/apps/wayland_readiness.py --rootfs <dir-or-ext4>`
  (zero-`sudo`; supports `--json` and `--require-wayland-ready`).

---

## 1. Current Inventory (Audited 2026-12-18)

Both guest Wine images are built from **Debian 13 (Trixie, `amd64` + `i386`)** with
`APT::Install-Recommends "false"` and ship **Wine `10.0~repack-6`**:

| Component | `rootfs-wine.ext4` (boot test, 512 pkgs) | `wcos-systemd-wine.img` (systemd, 477 pkgs) | Notes |
|---|---|---|---|
| Wine core (`wine`, `wine64`, `wine32:i386`, `libwine:{amd64,i386}`) | `10.0~repack-6` | `10.0~repack-6` | Both amd64 + WoW64 i386 |
| `winewayland.so` + `winewayland.drv` (`x86_64`) | **Present** (191,600 B / 126,414 B) | **Present** | Built into Debian Wine 10 |
| `winewayland.so` + `winewayland.drv` (`i386`) | **Present** (170,104 B / 111,143 B) | **Present** | Built into Debian Wine 10 |
| `winex11.so` + `winex11.drv` (`x86_64` & `i386`) | **Present** | **Present** | X11 / XWayland driver |
| `winevulkan.so/.dll` & `opengl32.so/.dll` (`x86_64` & `i386`) | **Present** | **Present** | PE + Unix thunks present |
| `winewayland.so` `DT_NEEDED` libs (`amd64` & `i386`) | **All resolved** | **All resolved** | `libwayland-client0` 1.23.1, `libwayland-egl1` 1.23.1, `libxkbcommon0` 1.7.0, `libxkbregistry0` |
| EGL (`libEGL.so.1`, `/usr/share/glvnd/egl_vendor.d/`) | **Missing** (empty) | **Missing** (empty) | `dlopen("libEGL.so.1")` by `winewayland.so` |
| OpenGL / Mesa DRI (`amd64`) | **Present** (14 DRI drivers incl. `virtio_gpu_dri.so`, `swrast_dri.so`, `kms_swrast_dri.so`; Mesa `25.0.7-2+deb13u1`) | **Missing** (0 DRI drivers; `libgl1` not installed) | Pulled into `rootfs-wine.ext4` only as an `xvfb` dependency |
| OpenGL / Mesa DRI (`i386`) | **Missing** (0 DRI drivers) | **Missing** (0 DRI drivers) | Only `libdrm2:i386` + `libwayland-egl1:i386` present |
| Vulkan loader (`libvulkan1`) | `amd64` only (`1.4.309.0-1`); `i386` **Missing** | **Missing** (both arches) | Loader only — no ICDs |
| Vulkan ICDs (`/usr/share/vulkan/icd.d/`) | **Missing** (empty) | **Missing** (empty) | No `lvp_icd` (lavapipe) or `virtio_icd` |
| Wayland compositor (`labwc`, `weston`, `cage`, `sway`) | **Missing** | **Missing** | None installed |
| `Xwayland` (`/usr/bin/Xwayland`) | **Missing** | **Missing** | Only `xvfb` (`2:21.1.16`) in `rootfs-wine.ext4` |
| Seat manager (`systemd-logind` / `seatd`) | **Missing** | **Present** (`systemd-logind` 257.13) | Needed for KMS `/dev/dri/card0` + `evdev` non-root access |
| Screenshot tool | `xwd` + `netpbm` (`Xvfb` only) | **Missing** | Wayland needs `grim` or compositor screencopy |
| Launcher env allow-list (`compat/launcher/wcos-run{,-helper}`) | **Ready** | **Ready** | Ignores the caller's display variables and sets the app's own socket (DN-0003, `LAUNCHER.md` section 5) |

### Verified Binary Details (`winewayland.so` & `explorer.exe`)

- **`DT_NEEDED` of `winewayland.so` (both `x86_64` and `i386`):**
  `ntdll.so`, `win32u.so`, `libwayland-client.so.0`, `libwayland-egl.so.1`,
  `libxkbcommon.so.0`, `libxkbregistry.so.0`, `libm.so.6`, `libc.so.6`. Every one of these
  already exists in both rootfs images.
- **Dynamic `dlopen` references in `winewayland.so`:** `libEGL.so.1` (missing on both
  arches in both images). `winex11.so` references `libGL.so.1` and `libvulkan.so.1` (missing
  on `i386` in both images, and on `amd64` in `wcos-systemd-wine.img`).
- **Wayland protocols & Vulkan surface support compiled into `winewayland.so`:**
  `wl_compositor`, `wl_shm`, `wl_seat`, `wl_output`, `xdg_wm_base`, `xdg_toplevel`,
  `xdg_popup`, `xdg_output_manager_v1`, `wp_viewporter`, `zwp_pointer_constraints_v1`,
  `zwp_relative_pointer_manager_v1`, and **`VK_KHR_wayland_surface`**.
- **Default Wine 10 graphics driver order (verified in `explorer.exe`):**
  `mac,x11,wayland`.
  - **Consequence:** If both `DISPLAY` (from XWayland) and `WAYLAND_DISPLAY` are exported
    and `HKCU\Software\Wine\Drivers\Graphics` is unset, Wine 10 will pick **`x11`
    (XWayland)** instead of native Wayland.
  - **Fix for WCOS (matches `docs/compat/WINE_INTEGRATION.md`):**
    1. Set `HKCU\Software\Wine\Drivers` `"Graphics"="wayland,x11"` in the Wine prefix
       template (`kernel/boot/build-wine-prefix-template.sh`) so native Wayland is tried
       first and XWayland is automatic fallback; and/or
    2. For per-app XWayland fallback (AppDB flag), launch with `WAYLAND_DISPLAY` unset and
       `DISPLAY` set (or per-prefix `Graphics="x11"`).
  - **Superseded on 2026-12-22 by DN-0003:** apps on the desktop get only the restricted Wayland socket. The launcher
    never passes `DISPLAY`, so there is no XWayland fallback there, and the x11-first order no longer matters.

---

## 2. Prioritized Gap List (Debian 13 Trixie Packages)

Adding packages to `kernel/systemd-image/build-image.sh` (and `kernel/boot/build-rootfs.sh`
when ready) is owned by **Kernel**. Exact packages needed on top of the current lists:

### P0 — Required to run Windows GUI apps on a real Wayland compositor (`virtio-gpu`)

| Gap | Debian Trixie packages | Why |
|---|---|---|
| EGL + Mesa EGL vendor (`amd64`) | `libegl1`, `libegl-mesa0`, `libgles2` | `winewayland.so` `dlopen`s `libEGL.so.1`; wlroots compositors require EGL + GBM |
| OpenGL + Mesa DRI (`amd64`, missing in `wcos-systemd-wine.img`) | `libgl1`, `libgl1-mesa-dri`, `libgbm1` | Provides `virtio_gpu_dri.so`, `kms_swrast_dri.so`, `swrast_dri.so` |
| Wayland compositor (wlroots) | `labwc` (or `cage` / `weston` for minimal headless bring-up) | Aligns with `ADR-0003` wlroots compositor target; `labwc` gives stacking Windows-like window management + XWayland integration |
| XWayland fallback | `xwayland` | Required for per-app X11 fallback (`winex11.drv`) and apps that hit `winewayland.drv` edge cases |
| Seat management | Already satisfied in `wcos-systemd-wine.img` by `systemd-logind` (`seatd` only needed if bringing up Wayland on non-systemd `rootfs-wine.ext4`) | Grants non-root `wcos-app` access to `/dev/dri/card0` and `/dev/input/event*` |

### P1 — Required for 32-bit WoW64 GUI/OpenGL apps and Vulkan / DXVK

| Gap | Debian Trixie packages | Why |
|---|---|---|
| 32-bit Mesa EGL + OpenGL (`i386`) | `libegl1:i386`, `libegl-mesa0:i386`, `libgl1:i386`, `libgl1-mesa-dri:i386` | Required for 32-bit WoW64 OpenGL/EGL rendering (e.g. 32-bit Qt5, older 32-bit Windows GUI apps and games) |
| Vulkan loader + Mesa ICDs (`amd64` + `i386`) | `libvulkan1`, `libvulkan1:i386`, `mesa-vulkan-drivers`, `mesa-vulkan-drivers:i386` | Populates `/usr/share/vulkan/icd.d/` with `lvp_icd` (software lavapipe in QEMU TCG), `virtio_icd` (Venus), and real-hardware ICDs (`radeon`, `intel`, `nouveau`) for `VK_KHR_wayland_surface` and future DXVK / vkd3d-proton |
| 32-bit X11 extensions (`i386`) | `libxcursor1:i386`, `libxi6:i386`, `libxrandr2:i386`, `libxcomposite1:i386`, `libxinerama1:i386` | Referenced by `winex11.so` (i386) when 32-bit apps run under XWayland fallback |

### P2 — Automated Testing & Desktop Polish

| Gap | Debian Trixie packages | Why |
|---|---|---|
| Wayland screenshot capture | `grim` | Replaces `xwd` + `netpbm` for Phase 3 exit #1/#3 screenshot verification under wlroots (`wlr-screencopy-unstable-v1`) |
| Wayland clipboard / input test helpers | `wl-clipboard`, `wtype` (optional) | Enables scripted clipboard and compositor-level input checks |
| Audio + portals (later Phase 3) | `pipewire`, `pipewire-pulse`, `wireplumber`, `xdg-desktop-portal`, `xdg-desktop-portal-wlr` | Audio routing (`libpulse0` is already installed on both arches) and file-picker/screencast portals |

---

## 3. Migrating Our GUI Corpus Off `Xvfb`

`compat/apps/corpus.toml` pins **24 entries** (`15` `[[app]]` + `9` `[[bundle]]`): **13 console apps**,
**1 installer** (`7zip-x64-installer-26.06`), and **10 pinned Windows GUI apps** (plus Wine's built-in
`notepad.exe`) spanning 8 distinct UI toolkits (`9` passing in guest, `1` currently `unstable` with its
crash open):

| App (`compat/apps/corpus.toml`) | Arch | Toolkit | Wayland Bring-Up Priority & Notes |
|---|---|---|---|
| `notepad.exe` (Wine built-in) | x64 | Win32 GDI | **Smoke #1** — pure `wl_shm` GDI window + edit control |
| `putty-0.85` | x64 | Win32 GDI | Pure Win32 dialog; good early `winewayland.drv` check |
| `notepadpp-x64-8.9.9.1` | x64 | Win32 + Scintilla | **Phase 3 Exit #2 target** (open, move, minimize, close from taskbar) |
| `notepadpp-x86-8.9.9.1` | x86 | Win32 + Scintilla (WoW64) | Validates 32-bit `winewayland.drv` + Scintilla |
| `sumatrapdf-3.6.1-x64` | x64 | Win32 + MuPDF | Validates high-DPI / bitmap rendering under `wl_shm` |
| `windirstat-2.9.3-x64` | x64 | MFC / Win32 | Validates tree-view + custom treemap painting |
| `winscp-portable-6.7.2` | x86 | Delphi / VCL (WoW64) | Validates 32-bit multi-window / dialog focus under Wayland |
| `keepassxc-portable-2.7.12` | x64 | Qt 5.15 (x64) | Exercises Qt5 `Qt51518QWindowIcon` + EGL/software fallback |
| `qview-7.1-x64` | x64 | Qt 6 (x64) | Exercises 64-bit Qt 6 image-viewer window open/close under Wayland |
| `sqlitebrowser-3.13.1-x86` | x86 | Qt 5.15 (WoW64) | Currently **Unstable** (open crash; exercises 32-bit Qt5 + modal dialog dismiss) |
| `peazip-portable-11.5.0` | x64 | Lazarus / LCL (FreePascal) | Exercises non-standard Win32 LCL window framing |

### What Changes in Guest Tests (`wcos-wine-tests.sh` & Phase 3 Desktop Tests)

1. **`wcos-wintext.exe` stays intact:** `wcos-wintext.exe` is a native Win32 helper running
   inside the same Wine prefix (`EnumWindows`, `GetWindowTextW`, `WM_CLOSE`, `SendMessage`,
   dialog dismissal). It talks to `wineserver` / `win32u`, **not** X11, so window discovery,
   text verification, and graceful `WM_CLOSE` checks carry over directly to `winewayland.drv`.
2. **Display startup changes:** Replace `Xvfb :99` with a headless wlroots compositor session
   on `virtio-gpu` (or `WLR_BACKENDS=headless WLR_LIBINPUT_NO_DEVICES=1` when no GPU device
   is attached) exporting `XDG_RUNTIME_DIR=/run/user/1001` and `WAYLAND_DISPLAY=wayland-0`
   (with `DISPLAY=:0` only for XWayland fallback checks).
3. **Screenshots change:** Replace `xwd -root -display :99 | xwdtopnm | pnmtopng` with
   `grim <out.png>` (via `wlr-screencopy-unstable-v1`).
4. **Driver selection verification:** Add a check confirming `winewayland.drv` (not
   `winex11.drv`) actually handles native-Wayland runs, plus a separate XWayland fallback
   check with `WAYLAND_DISPLAY` unset / `DISPLAY` set so both paths stay regression-tested.

### Notepad++ on the desktop image (written 2026-12-22, never run on an image)

`python3 compat/apps/desktop/npp_desktop_test.py --image IMAGE` decides whether Windows apps may go on the desktop
(DN-0003). It starts Notepad++ 8.9.9.1 (x64) through `wcos-run` as `wcos-user`, and passes only if all of these hold:

- the window opens with the right title and the editor shows the file's text;
- Notepad++ runs as `wcos-app` in an app scope, with `WAYLAND_DISPLAY` set to the restricted socket, and no app process
  has `DISPLAY`;
- Notepad++ has Wine's Wayland driver loaded and not the X11 one, and its open connection leads to the restricted
  socket. No app process is connected to an X server or to the desktop's own socket;
- the compositor lists the window, and a picture taken from outside the guest shows it;
- it closes when asked, leaving no process or window.

Apps are always started with the launcher that is in the image. For other tests, `wcos-npp open`, `prove` and `gone`
(`compat/apps/desktop/guest_npp.py`) are separate steps, and `prove` works however Notepad++ was started.
**Not covered:** the 32-bit version, moving and minimising, and anything started from the taskbar.
Host test: `python3 compat/apps/tests/test_npp_desktop.py`.

---

## 4. Repeatable Verification Command

```bash
# Audit staged rootfs directory or ext4 image (zero sudo)
python3 compat/apps/wayland_readiness.py --rootfs kernel/boot/work/rootfs-wine.ext4
python3 compat/apps/wayland_readiness.py --rootfs kernel/systemd-image/work/rootfs-wine

# Machine-readable JSON output
python3 compat/apps/wayland_readiness.py --rootfs kernel/systemd-image/work/rootfs-wine --json

# Phase 3 gate (exits 0 only once all P0 Wayland/XWayland gaps are resolved)
python3 compat/apps/wayland_readiness.py --rootfs kernel/systemd-image/work/rootfs-wine --require-wayland-ready

# Unit tests for the auditor (fast, offline, zero sudo)
python3 compat/apps/tests/test_wayland_readiness.py
```
