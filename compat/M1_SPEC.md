<!-- SPDX-License-Identifier: MPL-2.0 -->
# Win32/Win64 Compatibility — Milestone 1 spec (due M6)

**Goal:** a PE loader and a core Win32 subset that run *simple* Windows apps (console tools, small
GUI utilities, classic installers) on WCOS.

## 1. Strategy

Per [ADR-0002](../docs/adr/0002-wine-derived-compat.md) the product loader and Win32 DLLs come from
a **Wine fork** (`compat/wine`). Our own clean-room code (`compat/peloader`) is a test and
diagnostic tool:

- `wcos-peload --coverage` lists every import of an app and whether it is implemented; in M1 its
  resolver is extended to read Wine's `.spec` files so it reports *Wine* coverage for any corpus app
  without running it.
- Its parser is fuzzed continuously and is used by the AppDB scanner (Testing M2) to classify
  binaries (PE32/PE32+, subsystem, .NET CLR header, Delay imports, TLS callbacks).

## 2. Components

| Component | Description | Owner sub-team |
|---|---|---|
| Wine fork | Wine stable branch as git subtree; WCOS patches in a separate series; WoW64 mode build (64-bit unix side, 32-bit PE) | Core |
| Loader integration | binfmt_misc → `wine` preloader; per-user prefix at `~/.wcos/prefix` created on first run; drive mapping C: → prefix, Z: hidden by default | Core |
| ntdll/kernelbase | sync via `/dev/ntsync`; file I/O case-insensitivity via casefold-enabled ext4 directories | Core |
| user32/gdi32/win32u | Wine Wayland driver as default display driver (X11 fallback via Xwayland) | GUI |
| Registry | Wine registry files; WCOS defaults (locale, fonts, shell folders) seeded at prefix creation | Core |
| Installer support | msiexec, InnoSetup/NSIS-based installers must complete in silent and interactive modes | Apps |
| Diagnostics | `WINEDEBUG` presets, crash dialog with "copy report", wcos-peload coverage | Apps |

### Interfaces

| With | Interface |
|---|---|
| Kernel | binfmt entry, ntsync, futex_waitv, modify_ldt, 32-bit entry (see kernel/M1_SPEC.md) |
| Graphics | Wayland: xdg-shell, xdg-decoration, fractional-scale, cursor-shape, text-input-v3; Vulkan ICD for DXVK later (M3) |
| Shell | `.lnk` → desktop entry translation; Start menu entries from Wine's menu builder; file associations; tray icons (StatusNotifierItem) |
| Testing | `wcos-run --json` result: exit code, first-window-shown time, crash signature |

## 3. M1 target corpus (50 apps, redistributable or freely downloadable, pinned by SHA-256)

Categories: 15 console tools (e.g. 7-Zip CLI, curl for Windows, Lua, sqlite3), 20 small GUI apps
(e.g. Notepad++, PuTTY, WinSCP, IrfanView, Paint.NET-class excluded until .NET in M3), 10 installers
(NSIS, Inno Setup, MSI), 5 fixtures we build ourselves (`compat/peloader/fixtures` grows here).
The concrete list is owned by Testing (`testing/corpus/m1.toml`, created in Testing M1 month 2).

## 4. Acceptance criteria

1. ≥ 45/50 corpus apps (90%) reach "works": launches, primary window or expected stdout within
   10 s, core task completes (scripted), clean exit. Measured by the farm on every merge.
2. 10/10 corpus installers complete and their app launches from the WCOS Start menu.
3. No regression: a corpus app that passed may not fail on main for > 24 h (revert policy).
4. 32-bit and 64-bit apps both run (≥ 10 of each in the corpus).
5. Cold start of a small GUI app (PuTTY-class) ≤ 1.5 s on reference hardware; prefix creation ≤ 5 s.
6. Upstream: every WCOS Wine patch is either submitted upstream or has a written reason it can't be.
7. Loader prototype: parser fuzzed ≥ 1 CPU-hour per week with zero crashes; coverage report
   available for every corpus app. *(M0: 20k-mutation + all-prefix truncation tests pass under ASan.)*

## 5. What exists today (M0)

- `compat/peloader`: parses DOS/PE headers, optional header (PE32 and PE32+), 16 data directories,
  up to 96 sections, imports (by name and ordinal), base relocations (DIR64/HIGHLOW); maps x86-64
  images with `MAP_FIXED_NOREPLACE` at ImageBase or relocates; sets per-section page protections;
  binds imports to 14 shim functions (kernel32, user32) implemented with `ms_abi`.
- Runs `hello_min.exe` and `msgbox.exe` (no CRT). Does **not** run CRT programs: `hello_crt.exe`
  needs 47 imports (kernel32 + msvcrt) of which 2 are implemented, plus TLS, SEH unwinding and a
  TEB/PEB (`gs`-based) that the prototype doesn't provide. That gap is exactly why the product uses Wine.

## 6. Risks

| Risk | Mitigation |
|---|---|
| Fork drift from upstream Wine | monthly rebase; patch budget; upstream-first |
| Wayland driver maturity in Wine | Xwayland fallback per-app switch in AppDB |
| Anti-cheat / DRM apps | explicitly out of M1 corpus |
| Corpus licensing (redistribution) | store download URL + hash, not binaries, unless the license allows |

## 7. Staffing assumption (M1)

12 engineers: 1 lead, 4 core (ntdll/kernelbase/loader), 3 GUI (user32/win32u/Wayland driver),
2 apps/installers, 1 test tooling, 1 upstream liaison. At least 4 with prior Wine contributions.

## 8. Decisions recorded 2026-12-14

### 8.1 App bring-up order

Real Windows apps are brought up on the Wine layer in this order, and each app is pinned from its
official source by SHA-256 in `compat/apps/corpus.toml` before its guest checks are written:

1. Notepad++ 8.9.9.1 portable x64: done. The guest wine test reports `19 passed, 0 failed`.
2. 7-Zip 26.06 (7zr, 7za, x64 installer): already working in the guest.
3. PuTTY 0.85 x64: `putty.exe` (configuration window) and `plink.exe` (`-V`) already pass in the
   guest; `psftp.exe` is pinned in the corpus, with no guest check yet.
4. WinSCP 6.7.2 portable: pinned in the corpus as a whole-folder app. The standard portable build is
   32-bit, so it also needs 32-bit Wine support in the guest. Not run yet.
5. A simple browser or PDF reader, if feasible: not chosen or pinned yet.

### 8.2 Scan hook

- The Wine-side scan hook talks to the security scanner over **D-Bus**. Security IPC is moving from
  JSON over a Unix socket to D-Bus.
- The hook is **fail-closed**: if the scan fails, cannot be reached, or times out, the app or file
  is blocked rather than allowed.
- The hook interface (D-Bus service name, methods, arguments, timeouts, and where in the Wine loader
  or launcher the hook runs) is **to be co-designed with Security**. This spec does not define
  Security's side of the interface.
- Proposal for that interface: [docs/compat/SCAN_HOOK.md](../docs/compat/SCAN_HOOK.md).
