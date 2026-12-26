# Wine 10.0 Known Compatibility Gaps on WCOS
<!-- SPDX-License-Identifier: MPL-2.0 -->

Tracked runtime gaps observed while bringing up real Windows applications under Wine 10.0 on the WCOS Linux 7.3.9 kernel (`rootfs-wine.ext4`). Every entry records the exact observed failure, verified root cause, clean-room resolution path (per `docs/CLEAN_ROOM_AND_IP_GUIDELINES.md`, never copy Microsoft DLLs), and current corpus workaround.

## GAP-001: Missing `icuuc.dll` breaks Qt6 Windows builds

- **Observed:** 2026-12-17 during KeePassXC 2.8.0 (`KeePassXC-2.8.0-x64.zip`, `sha256: 48ff4f088e9ce70e241da1270e5081528dba77c38b17dae4aa6690ffc50fc828`) live QEMU TCG probe on `bzImage-wcos` (`7.3.9-wcos`) + `rootfs-wine.ext4` (`ccb315dc`).
- **Symptom:** Both `keepassxc-cli.exe --version` and `KeePassXC.exe` exit immediately with Wine exit code `53` (`ERROR_MOD_NOT_FOUND`) before creating any output or window.
- **Root cause:** `Qt6Core.dll` (bundled in KeePassXC 2.8.0 and standard MSVC Qt6 Windows builds targeting Windows 10 1903+) has a direct PE import on `icuuc.dll`. Inspecting `/usr/lib/x86_64-linux-gnu/wine/x86_64-windows/` in `rootfs-wine.ext4` (`ccb315dc`) confirms Wine 10.0 does not ship `icuuc.dll` (nor `icuin.dll` / `icu.dll`).
- **Current workaround:** Pinned **KeePassXC 2.7.12 portable x64** (`keepassxc-portable-2.7.12`, Qt5) in `compat/apps/corpus.toml`. Its `Qt5Core.dll` does not import `icuuc.dll`, and all three guest checks (`keepassxc-cli-roundtrip`, `keepassxc-window`, `keepassxc-close`) pass live on WCOS (`testing/regression/RUN_20261217-box-tcg-keepassxc-PASS-ccb315dc.md`).
- **Resolution path:** Evaluate Wine 11.x (or an LGPL/open-source ICU build / Wine `icuuc.dll` wrapper) as part of the Wine upgrade track, then re-test KeePassXC 2.8.0 (and other Qt6 Windows apps) against the upgraded rootfs.

## GAP-002 (non-blocking): `SetWindowDisplayAffinity` screenshot-block warning

- **Observed:** 2026-12-17 during live KeePassXC 2.7.12 GUI verification (`testing/evidence/20261217-191836-box-keepassxc-ccb315dc/keepassxc.png`).
- **Symptom:** KeePassXC renders and closes cleanly, but displays a dismissible orange banner: `"Warning: Failed to block screenshot capture on a top-level window."`
- **Root cause:** Wine 10.0's `user32.dll` `SetWindowDisplayAffinity` is a stub returning failure (expected under Xvfb/X11 without compositor-level capture exclusion).
- **Impact:** Informational / non-blocking; does not prevent database operations or window close. Re-check once WCOS moves to a Wayland compositor with capture-exclusion support.

## GAP-003 (advisory): Visual C++ 2015–2022 runtime dependency (`vcruntime140.dll` / `msvcp140.dll`)

- **Preflight trigger:** PE import on `vcruntime140.dll`, `vcruntime140_1.dll`, `msvcp140.dll`, `msvcp140_1.dll`, `msvcp140_2.dll`, or `concrt140.dll`.
- **Root cause:** WCOS stays 100% offline and does not auto-download Microsoft Visual C++ redistributables. In a clean offline Wine prefix, standalone `.exe` binaries that do not ship their MSVC runtime DLLs beside the executable will fail to start.
- **Tester guidance:** Prefer a self-contained portable ZIP that bundles its runtime DLLs in the same folder, or verify the required DLLs are present beside the `.exe`.

## GAP-004: .NET Framework / .NET runtime dependency (`mscoree.dll` / CLR header / `hostfxr.dll`)

- **Preflight trigger:** PE import on `mscoree.dll`, `hostfxr.dll`, or `hostpolicy.dll`, or a non-zero PE Optional Header CLR Runtime Header entry (Data Directory 14).
- **Root cause:** WCOS Live USB disables automatic Wine Mono / .NET downloads to keep launches strictly offline and deterministic.
- **Tester guidance:** Use a self-contained portable build that bundles its runtime, or pick a verified **Works** native Win32 alternative in Compatibility Center (`compat_cli.py alternatives`).

## GAP-005: Microsoft Edge WebView2 dependency (`WebView2Loader.dll`)

- **Preflight trigger:** PE import on `WebView2Loader.dll` or bounded metadata markers (`WebView2Loader.dll`, `MicrosoftEdgeWebview2Setup`, `EBWebView`).
- **Root cause:** The Microsoft Edge WebView2 runtime is not shipped on WCOS and cannot be downloaded automatically in offline mode.
- **Tester guidance:** Use a standalone Win32/portable version that does not require WebView2, or pick a verified **Works** alternative in Compatibility Center.

## GAP-006 (advisory): Direct3D 12 GPU requirement (`d3d12.dll`)

- **Preflight trigger:** PE import on `d3d12.dll` or `d3d12core.dll`.
- **Root cause:** Direct3D 12 requires Vulkan-capable GPU hardware and will not run on software or virtual-KMS displays (`Desktop-only` GPU tier).
- **Tester guidance:** Check whether the app supports a Direct3D 11, OpenGL, or software-rendering launch flag, or test on a `Full` GPU-tier machine.

## GAP-007: Windows kernel-mode driver or kernel anti-cheat blocker

- **Preflight trigger:** PE Native subsystem (`IMAGE_SUBSYSTEM_NATIVE == 1`), kernel imports (`ntoskrnl.exe`, `hal.dll`, `fltmgr.sys`, `wdmsec.sys`), or bounded installer/binary markers (`EasyAntiCheat`, `BEDaisy.sys`, `BattlEye`, `vgk.sys`, `WinRing0`).
- **Root cause:** Windows kernel drivers (`.sys`) and kernel-level anti-cheat services cannot load on the Linux-based WCOS kernel.
- **Tester guidance:** Kernel-mode drivers and kernel anti-cheat titles are unsupported on WCOS; use a user-mode application or verified **Works** alternative instead.
