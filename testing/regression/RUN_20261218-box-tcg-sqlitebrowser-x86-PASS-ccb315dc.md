# Guest Wine Run Record: DB Browser for SQLite 3.13.1 (x86 WoW64, Qt5 GUI) — Box TCG
<!-- SPDX-License-Identifier: MPL-2.0 -->

- **Date:** 2026-12-18 17:10–17:16 EST (~362 s wall)
- **Host / accelerator:** shared box QEMU TCG (`-snapshot`, non-root)
- **Kernel:** `kernel/boot/work/bzImage-wcos` (`7.3.9-wcos`)
- **Base rootfs (untouched):** `kernel/boot/work/rootfs-wine.ext4` (`sha256: ccb315dcb23dc71553a4b99e0cdc7d91076f0cd8f6a10a94402eaec030bb5493`)
- **Overlay injected via read-only `/dev/vdb`:** `/opt/wcos/appdirs/sqlitebrowser-x86` (`DB.Browser.for.SQLite-v3.13.1-win32.zip`, `sha256: 917ad2fa8d36e3bfa3fc85b11a34a8c18d189fbc2289f5a0d3bf41de8a288edc`, 106 files, `DB Browser for SQLite.exe` `sha256: 000d59092cf88abb9b00896242afa7f4a8b9bdd1b1a085e079d05f2671cb1cab`), `/opt/wcos/apps/WinDirStat.exe`, `/opt/wcos/apps/syncthing.exe`, `/opt/wcos/appdirs/keepassxc`, `/opt/wcos/appdirs/peazip`, `/opt/wcos/appdirs/python-3.13`, and updated `/opt/wcos/wcos-wine-tests.sh`
- **Evidence directory (git-ignored):** `testing/evidence/20261218-171048-box-sqlitebrowser-x86-ccb315dc/`

## Verbatim Guest Output (DB Browser for SQLite x86 + Summary)

```text
PHASE1-NONROOT: uid 1001 PASS
WCOS-WINE: screenshot sqlitebrowser-x86.png 42912 bytes
WCOS-WINE: CHECK sqlitebrowser-x86-window PASS (22s) - DB Browser for SQLite (x86 Qt5) opened sample.db: class='Qt5152QWindowIcon' title='DB Browser for SQLite - Z:\tmp\db4s\sample.db' dlg-rc=0
WCOS-WINE: CHECK sqlitebrowser-x86-close PASS (5s) - close rc=0 close-retry=0; DB Browser for SQLite (x86) exited without a kill
WCOS-WINE: summary 41 passed, 0 failed
WCOS-WINE: done
```
