# Guest Wine Run Record: WinDirStat 2.9.3 portable (x64) — Box TCG
<!-- SPDX-License-Identifier: MPL-2.0 -->

- **Date:** 2026-12-17 19:39–19:44 EST (293 s wall)
- **Host / accelerator:** shared box QEMU TCG (`-snapshot`, non-root)
- **Kernel:** `kernel/boot/work/bzImage-wcos` (`7.3.9-wcos`)
- **Base rootfs (untouched):** `kernel/boot/work/rootfs-wine.ext4` (`sha256: ccb315dcb23dc71553a4b99e0cdc7d91076f0cd8f6a10a94402eaec030bb5493`)
- **Overlay injected via read-only `/dev/vdc`:** `/opt/wcos/apps/WinDirStat.exe` (`sha256: c6925752fe688aa72115723f23dbb95a7e1c55f094a7d7f30acb5f509a38045b`), `/opt/wcos/appdirs/keepassxc` (130 files), and updated `/opt/wcos/wcos-wine-tests.sh`
- **Evidence directory (git-ignored):** `testing/evidence/20261217-193944-box-windirstat-ccb315dc/`

## Verbatim Guest Output (WinDirStat + Summary)

```text
PHASE1-NONROOT: uid 1001 PASS
WCOS-WINE: screenshot windirstat.png 73395 bytes
WCOS-WINE: CHECK windirstat-scan PASS (16s) - WinDirStat scanned Z:\tmp\wds-scan (12 KiB test dir): class='WdsWindow.8.0000000000020054.0000000000000010.0000000000010088' title='WinDirStat 2.9.3 - Scanning Z:\tmp\wds-scan\' dlg-rc=0
WCOS-WINE: CHECK windirstat-close PASS (2s) - close rc=0 close-retry=0; WinDirStat process exited without a kill
WCOS-WINE: summary 34 passed, 0 failed
WCOS-WINE: done
```
