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

## Two ways to show its window on our Wayland shell

**A. Wine's Wayland driver (`winewayland.drv`).** Debian Wine `10.0~repack-6` already ships it in our images
(see `WINE_WAYLAND_READINESS.md`).
- Wine's own USER32, GDI32, COMCTL32, COMDLG32 and msvcp60 cover the whole list above.
- The desktop path is already designed: the launcher starts the app as `wcos-app` with only the restricted
  `WAYLAND_DISPLAY` and no `DISPLAY`. `npp_desktop_test.py` checks the Wayland driver is loaded, the compositor
  lists the window, and the app closes cleanly.
- Notepad++ already passes window, text, save-as and close checks in the guest under Wine, but on `Xvfb`, not yet
  on Wayland. The Wayland desktop test has never run on an image. Notepad2 should be a smaller step on the same
  path.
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
