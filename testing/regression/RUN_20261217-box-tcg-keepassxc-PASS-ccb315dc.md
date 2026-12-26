# Guest Wine run — 2026-12-17, box TCG, `keepassxc-portable-2.7.12` (32 passed, 0 failed)
<!-- SPDX-License-Identifier: MPL-2.0 -->

- **Date:** 2026-12-17 19:18 EST
- **Host:** shared box (`qemu-system-x86_64`, `accel=tcg`, `-smp 4 -m 3G -snapshot`)
- **Kernel:** `kernel/boot/work/bzImage-wcos` (`7.3.9-wcos`, `/dev/ntsync` present)
- **Rootfs:** `kernel/boot/work/rootfs-wine.ext4` (`sha256: ccb315dcb23dc71553a4b99e0cdc7d91076f0cd8f6a10a94402eaec030bb5493`, untouched before and after via `-snapshot`)
- **Overlay:** read-only virtio tar (`/dev/vdc`) unpacking `/opt/wcos/appdirs/keepassxc` (`KeePassXC-2.7.12-Win64.zip`, `sha256: 958234b0669d757b53eacf42bdd5de0fa1cc1ab7527709ddf4f7e29c06a8305f`) and updated `/opt/wcos/wcos-wine-tests.sh` inside the ephemeral `-snapshot` overlay before `exec /sbin/wcos-guest-init`
- **Duration:** 275 s (QEMU exit 0)
- **Raw evidence (git-ignored):** `testing/evidence/20261217-191836-box-keepassxc-ccb315dc/` (`boot.log`, `console.log`, `keepassxc.png`, per-check logs)

## Verbatim guest check lines

```
WCOS-GUEST: kernel 7.3.9-wcos, 4 cpus, 2909 MB
WCOS-GUEST: /dev/ntsync present
WCOS-GUEST: running the Wine checks as wcos-app (uid 1001)
WCOS-WINE: CHECK keepassxc-cli-roundtrip PASS (20s) - keepassxc-cli 2.7.12 db-create + add + show -s round-trip matched (1614 byte .kdbx)
WCOS-WINE: screenshot keepassxc.png 6264 bytes
WCOS-WINE: CHECK keepassxc-window PASS (16s) - KeePassXC.exe window found: class='Qt51518QWindowIcon' title='KeePassXC'
WCOS-WINE: CHECK keepassxc-close PASS (3s) - close rc=0 close-retry=0; KeePassXC process exited without a kill
WCOS-WINE: summary 32 passed, 0 failed
```

## Notes

- KeePassXC 2.8.0 (Qt6) was also probed first and exited with Wine status 53 (`ERROR_MOD_NOT_FOUND`) because `Qt6Core.dll` imports Windows 10's `icuuc.dll`, which is not shipped in Wine 10.0 (`rootfs-wine.ext4`). KeePassXC 2.7.12 (Qt5, official Win64 portable zip) has zero missing non-API-set DLLs under Wine 10.0 and passes CLI round-trip, GUI window launch, and clean `WM_CLOSE` exit without a kill.
