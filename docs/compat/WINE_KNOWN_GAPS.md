# Wine 10.0 Known Compatibility Gaps on WCOS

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
