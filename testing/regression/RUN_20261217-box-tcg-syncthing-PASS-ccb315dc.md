# Guest Wine Run Record: Syncthing 2.2.0 (x64, Go) — Box TCG
<!-- SPDX-License-Identifier: MPL-2.0 -->

- **Date:** 2026-12-17 20:40–20:46 EST (~335 s wall)
- **Host / accelerator:** shared box QEMU TCG (`-snapshot`, non-root)
- **Kernel:** `kernel/boot/work/bzImage-wcos` (`7.3.9-wcos`)
- **Base rootfs (untouched):** `kernel/boot/work/rootfs-wine.ext4` (`sha256: ccb315dcb23dc71553a4b99e0cdc7d91076f0cd8f6a10a94402eaec030bb5493`)
- **Overlay injected via read-only `/dev/vdc`:** `/opt/wcos/apps/syncthing.exe` (`syncthing-windows-amd64-v2.2.0/syncthing.exe`, `sha256: e844a794eb7698dd2b9e315117cb3bdf90f79bdd8126badb77d6dd0e1a047ce8`), `/opt/wcos/apps/WinDirStat.exe`, `/opt/wcos/appdirs/keepassxc`, `/opt/wcos/appdirs/peazip`, and updated `/opt/wcos/wcos-wine-tests.sh`
- **Evidence directory (git-ignored):** `testing/evidence/20261217-204045-box-syncthing-ccb315dc/`

## Verbatim Guest Output (Syncthing + Summary)

```text
PHASE1-NONROOT: uid 1001 PASS
WCOS-WINE: CHECK syncthing-generate-device-id PASS (10s) - ver rc=0 ('syncthing v2.2.0 "Hafnium Hornet" (go1.27.4 windows-amd64) builder@github.syncthing.net 2026-12-08 09:51:34 UTC'); generate rc=0 (cert.pem=623B key.pem=119B config.xml=6650B); device-id rc=0 matched config.xml (KAXQPUY-XZPWYUN-W3SVY3E-LTRC7FR-DNMGQ5G-ZOYCFUI-GPFRNH6-UUYYRQC)
WCOS-WINE: summary 38 passed, 0 failed
WCOS-WINE: done
```
