# Guest Wine Run Record: qView 7.1 (x64, Qt 6.8 GUI) — Box TCG
<!-- SPDX-License-Identifier: MPL-2.0 -->

- **Date:** 2026-12-19 09:26 EST (QEMU TCG `-snapshot` overlay via `/sbin/wcos-guest-init`)
- **Host / accelerator:** shared box QEMU TCG (`-snapshot`, non-root `wcos-app`)
- **Kernel:** `kernel/boot/work/bzImage-wcos` (`7.3.9-wcos`)
- **Base rootfs (untouched):** `kernel/boot/work/rootfs-wine.ext4` (`sha256: ccb315dcb23dc71553a4b99e0cdc7d91076f0cd8f6a10a94402eaec030bb5493`)
- **Overlay injected via read-only `/dev/vdc`:** `/opt/wcos/appdirs/qview-x64` (`qView-7.1-win64.zip`, `sha256: dce9dc09be15c003d5bf4a73971b7e66790c66692db163813b9f266341bcaa25`, 217 files, `qView/qView.exe` `sha256: a6970376ad7a860c73f4239a0e73bedd2b7a6b2c53206c572eb088eca95cb097`), `/opt/wcos/apps/WinDirStat.exe`, `/opt/wcos/apps/syncthing.exe`, `/opt/wcos/appdirs/keepassxc`, `/opt/wcos/appdirs/peazip`, `/opt/wcos/appdirs/python-3.13`, `/opt/wcos/appdirs/sqlitebrowser-x86`, and updated `/opt/wcos/wcos-wine-tests.sh`
- **Evidence directory (git-ignored):** `testing/evidence/20261219-092618-box-qview-x64-ccb315dc/`

## Verbatim Guest Output (qView x64 Qt 6.8 + Summary)

```text
PHASE1-NONROOT: uid 1001 PASS
WCOS-WINE: screenshot qview-x64.png 9028 bytes
WCOS-WINE: CHECK qview-x64-window PASS (16s) - qView (x64 Qt6) opened sample.png: class='Qt683QWindowIcon' title='sample.png' dlg-rc=0
WCOS-WINE: CHECK qview-x64-close PASS (2s) - close rc=0 close-retry=0; qView (x64 Qt6) exited without a kill
WCOS-WINE: summary 43 passed, 0 failed
WCOS-WINE: done
```
