# Guest Wine Run Record: PeaZip 11.5.0 portable (x64, LCL) — Box TCG
<!-- SPDX-License-Identifier: MPL-2.0 -->

- **Date:** 2026-12-17 19:51–19:56 EST (~300 s wall)
- **Host / accelerator:** shared box QEMU TCG (`-snapshot`, non-root)
- **Kernel:** `kernel/boot/work/bzImage-wcos` (`7.3.9-wcos`)
- **Base rootfs (untouched):** `kernel/boot/work/rootfs-wine.ext4` (`sha256: ccb315dcb23dc71553a4b99e0cdc7d91076f0cd8f6a10a94402eaec030bb5493`)
- **Overlay injected via read-only `/dev/vdc`:** `/opt/wcos/appdirs/peazip` (`peazip_portable-11.5.0.WIN64/peazip.exe`, `sha256: 707797f41c667a4c1a16077452d8a381c627a367989e4f66d3232253f698107c`, 494 files), `/opt/wcos/apps/WinDirStat.exe`, `/opt/wcos/appdirs/keepassxc`, and updated `/opt/wcos/wcos-wine-tests.sh`
- **Evidence directory (git-ignored):** `testing/evidence/20261217-195102-box-peazip-ccb315dc/`

## Verbatim Guest Output (PeaZip + Summary)

```text
PHASE1-NONROOT: uid 1001 PASS
WCOS-WINE: CHECK peazip-archive-roundtrip PASS (6s) - bundled 7z.exe zip create + extract + cmp matched (178 byte archive)
WCOS-WINE: screenshot peazip.png 14372 bytes
WCOS-WINE: CHECK peazip-window PASS (20s) - PeaZip LCL window opened sample.zip: class='Window' title='sample.zip | .zip/ZIP | zip | 0 dir(s), 1 file(s), 26 B > 26 B (100%)'
WCOS-WINE: CHECK peazip-close PASS (3s) - close rc=0 close-retry=0; PeaZip process exited without a kill
WCOS-WINE: summary 37 passed, 0 failed
WCOS-WINE: done
```
