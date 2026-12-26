# Guest Wine Run Record: CPython 3.13.17 Embeddable (x64, C/ctypes/SQLite/OpenSSL) — Box TCG
<!-- SPDX-License-Identifier: MPL-2.0 -->

- **Date:** 2026-12-18 16:50–16:56 EST (~350 s wall)
- **Host / accelerator:** shared box QEMU TCG (`-snapshot`, non-root)
- **Kernel:** `kernel/boot/work/bzImage-wcos` (`7.3.9-wcos`)
- **Base rootfs (untouched):** `kernel/boot/work/rootfs-wine.ext4` (`sha256: ccb315dcb23dc71553a4b99e0cdc7d91076f0cd8f6a10a94402eaec030bb5493`)
- **Overlay injected via read-only `/dev/vdb`:** `/opt/wcos/appdirs/python-3.13` (`python-3.13.17-embed-amd64.zip`, `sha256: 9e35319bffedab8b36ad44d8f377cb4f1733bcec257a0b6d04d94f01486ddb38`, 34 files, `python.exe` `sha256: 7c2fc2b303a4ee3cc14cc17b47bc6e8bca98c78792edd123b846a560da44b203`), `/opt/wcos/apps/WinDirStat.exe`, `/opt/wcos/apps/syncthing.exe`, `/opt/wcos/appdirs/keepassxc`, `/opt/wcos/appdirs/peazip`, and updated `/opt/wcos/wcos-wine-tests.sh`
- **Evidence directory (git-ignored):** `testing/evidence/20261218-165020-box-cpython-ccb315dc/`

## Verbatim Guest Output (CPython + Summary)

```text
PHASE1-NONROOT: uid 1001 PASS
WCOS-WINE: CHECK cpython-stdlib-ctypes-roundtrip PASS (9s) - ver rc=0 ('Python 3.13.17'); roundtrip rc=0 (PY_OK 3.13.17 AMD64 pid=456 sqlite=3.50.4 openssl=OpenSSL 3.5.9 29 Sep 2026 sha256=cbf744768f0ff1c2; test.db=8192B a.zip=153B)
WCOS-WINE: summary 39 passed, 0 failed
WCOS-WINE: done
```
