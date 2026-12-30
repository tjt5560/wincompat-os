# First GUI app: Notepad2 import coverage and how to show its window

<!-- SPDX-License-Identifier: MPL-2.0 -->

Written 2026-12-29 (Compat), host-only, no QEMU. Loader at `98c1dd0b` (387 built-in exports).

## Which editor

Both candidates are official x64 builds pinned by SHA-256. The binaries stay git-ignored.

| Editor | Pin | Imports | DLLs | Implemented by the loader |
|---|---|---|---|---|
| Notepad2 4.2.25 x64 | `compat/apps/candidates.toml` (`notepad2-x64-4.2.25`) | 506 | 12 | 88 (17.4%) |
| Notepad++ 8.9.9.1 portable x64 | `compat/apps/corpus.toml` (`notepadpp-x64-8.9.9.1`) | 633 | 21 | 109 (17.2%) |

**Pick: Notepad2.** It has 127 fewer imports, 9 fewer DLLs, a single 919,552-byte exe and no plugins.
Neither editor uses delay-load imports.

## Notepad2 unresolved imports by DLL

From `wcos-peload --coverage --json Notepad2.exe`:

| DLL | Imports | Implemented | Missing |
|---|---|---|---|
| **USER32.dll** | 173 | 1 | 172 |
| **GDI32.dll** | 50 | 5 | 45 |
| **COMCTL32.dll** | 6 | 0 | 6 |
| **COMDLG32.dll** | 6 | 3 | 3 |
| KERNEL32.dll | 104 | 46 | 58 |
| msvcrt.dll | 58 | 23 | 35 |
| SHLWAPI.dll | 50 | 7 | 43 |
| msvcp60.dll | 23 | 0 | 23 |
| SHELL32.dll | 17 | 0 | 17 |
| ole32.dll | 10 | 0 | 10 |
| IMM32.dll | 6 | 2 | 4 |
| ADVAPI32.dll | 3 | 1 | 2 |
| **Total** | **506** | **88** | **418** |

- **USER32:** only `CharUpperW` is implemented. Window classes, the message loop, menus, accelerators, dialogs and
  painting are all missing.
- **GDI32:** only the five DIB and DC helpers (`CreateDIBSection`, `CreateCompatibleDC`, `SelectObject`, `DeleteDC`,
  `DeleteObject`) are implemented. Fonts, text drawing, brushes, pens and regions are missing.
- **COMCTL32:** all 6 are missing, including `InitCommonControlsEx`, `CreateStatusWindowW` and ordinal 8.
- **COMDLG32:** the Open, Save and colour dialogs resolve. `PrintDlgW`, `ChooseFontW` and `PageSetupDlgW` are
  missing.
- `msvcp60.dll` (the old C++ runtime) has no shim at all.

Running it fails closed before the entry point: `wcos-peload --run Notepad2.exe` exits 2 with
`load failed: 418 unresolved import(s)`.

## Host run under Wine's Wayland driver (2026-12-29)

Pinned Notepad2 (`Notepad2.exe` SHA-256 `c6086336…`) was run on the build host under Wine's Wayland driver, with no
X server and no QEMU. `compat/apps/wayland_host/notepad2_wayland_host.py` repeats the whole run and writes a JSON
summary plus three screenshots to a git-ignored folder.

**Setup.** Debian packages from Debian's own archive only (trixie main, no third-party repositories), amd64 only:
`wine`, `wine64` and `libwine` `10.0~repack-6` (installed with `--no-install-recommends`), `labwc 0.8.3-1`,
`libwlroots-0.18 0.18.2-3`, `grim 1.4.0+ds-2+b1`, `libxkbcommon0 1.7.0-2` and `libwayland-client0 1.23.1-3`.
`labwc` runs on the headless wlroots backend with the pixman renderer and a private runtime directory. Each run
creates a fresh Wine prefix with the graphics driver set to `wayland`. The app's environment has `WAYLAND_DISPLAY`
and no `DISPLAY`.

**What works.**
- The prefix is created in about 5 seconds. Notepad2 maps a toplevel window (`identifier=notepad2.exe`) and the
  screenshot shows its menus, toolbar, editing area and status bar drawn correctly.
- A line typed through the virtual-keyboard protocol appears in the window, including capitals, and the title shows
  the unsaved `*` marker.
- Ctrl+S saves it: the file on disk holds exactly `Hello from Notepad2 on Wine Wayland` (35 bytes), the `*` marker
  clears, and the app keeps running. The whole run takes about 18 seconds.

**What fails or is missing.**
- Wine's Wayland driver ends the app (`Failed to read events from the compositor, terminating process`) when its
  read thread faults on a NULL pointer after the keymap sent by the stock `wtype` tool, which uploads a small keymap
  with only the keys it types. The full keymaps labwc sends are handled fine. Our own helper
  `compat/apps/wayland_host/wcos_vkbd_type.c` uploads a complete, named `us` keymap built by xkbcommon instead, and
  it also presses Shift and Ctrl as keys, because Wine ignored modifier state that was sent without key presses.
  Real keyboards are not affected; this matters only for test automation.
- The caption buttons draw as the letters `0`, `1` and `r`, because the symbol font Wine expects for them is
  missing from the prefix. That is a font gap, not a driver bug.
- Without the 32-bit Wine packages, `wineboot` prints that `wine32` is missing and cannot start
  `syswow64\rundll32.exe`. That doesn't affect a 64-bit app.
- Not tested yet: Save As through the common file dialog, closing from the window frame, and the guest image. The
  guest still lacks the EGL and compositor pieces that Kernel is adding.

## Two ways to show its window on our Wayland shell

**A. Wine's Wayland driver (`winewayland.drv`).** Debian Wine `10.0~repack-6` already ships it in our images
(see `WINE_WAYLAND_READINESS.md`).
- Wine's own USER32, GDI32, COMCTL32, COMDLG32 and msvcp60 cover the whole list above.
- The desktop path is already designed: the launcher starts the app as `wcos-app` with only the restricted
  `WAYLAND_DISPLAY` and no `DISPLAY`. `npp_desktop_test.py` checks the Wayland driver is loaded, the compositor
  lists the window, and the app closes cleanly.
- Notepad++ already passes window, text, save-as and close checks in the guest under Wine, but on `Xvfb`, not yet
  on Wayland. The Wayland desktop test has never run on an image. Notepad2 now opens, types and saves under the
  Wayland driver on the host (see above), but not yet in the guest.
- Costs: the image needs EGL and the compositor (the P0 gaps). The driver is still marked experimental upstream.
  We depend on Wine's release cadence, under the LGPL.

**B. Extending the clean-room loader.**
- We would write the 226 missing USER32, GDI32, COMCTL32 and COMDLG32 functions for Notepad2 alone. On top of that:
  - a window manager with Win32 semantics (z-order, focus, modal dialogs and owner windows);
  - a GDI rasteriser and font engine drawing into `wl_shm` buffers;
  - resources, menus and accelerators;
  - an IME;
  - and a Wayland client inside the loader.
- Each function needs a sanitized test, and every app adds more. Notepad++ alone needs 217 USER32 and 62 GDI32
  functions.
- Benefits: we own every line, there's no Wine dependency, and it's easy to trace. That paid off for 7-Zip, a
  console app.

## Recommendation

**Use Wine's Wayland driver (A) for GUI apps, starting with Notepad2.** Keep the clean-room loader for console
apps, PE analysis and diagnostics, where it already round-trips `.zip` and `.7z` with 7-Zip.

Extending the loader to GUI apps means rebuilding a windowing system before even one editor opens. Wine already
has that, and our launcher and desktop checks are built around it.

Next steps:
1. Add Notepad2 to the guest corpus with a window, text, save and close check modelled on Notepad++.
2. Kernel closes the EGL and compositor gaps in the desktop image.

Doc test: `compat/apps/tests/test_notepad2_pin_and_gui_window_path_doc_contract.py`.

## Guest smoke, staged but not booted yet (2026-12-29)

`compat/apps/guest_notepad2_wayland/` adds pinned Notepad2 as an opt-in guest smoke on top of the
Wine notepad guest path. It gives the one-boot guest runner the same pair the other guest smokes use:

- `notepad2_guest_smoke.py --stage DIR` writes a root overlay: the guest script, an enabled unit
  that runs as the unprivileged test user (ordered after the Wine notepad and 7-Zip smokes and
  before the selftest), the typing helper built from `compat/apps/wayland_host/wcos_vkbd_type.c`,
  and `Notepad2.exe` with its `License.txt`, taken from the pinned zip after both SHA-256 pins
  match. It exits 77 when the pinned zip is not cached or the helper cannot be built.
- `notepad2_guest_smoke.py --check-log SERIAL [--png-out FILE]` exits 0 only when every step
  passed (tools with the pin confirmed, compositor, prefix, Notepad2 started with
  `winewayland.so` loaded, window drawn, typed, saved), the screenshot decodes and matches its
  hash, `RESULT GUEST PASS` is printed, and the selftest reports no failed units.

What was checked: the staged guest script ran on the build host as a rehearsal (headless labwc,
no X, a fresh prefix made by `wineboot`). The window was drawn, the line
`WCOS Notepad2 guest smoke line 2026` was typed, Ctrl+S saved those 35 bytes, and `--check-log`
accepted the captured output. **It has not run in the guest yet**: the first boot waits until the
runner's own first boot is done and the heavy-job slot is free. Notepad2 stays out of `corpus.toml`.
Contract: `compat/apps/tests/test_notepad2_guest_wayland_smoke_strict_parity_contract.py`.
