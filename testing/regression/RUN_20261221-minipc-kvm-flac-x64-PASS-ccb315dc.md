# Guest Wine Run Record: FLAC 1.5.0 (x64 lossless audio codec), test PC KVM
<!-- SPDX-License-Identifier: MPL-2.0 -->

- **Date:** 2026-12-21, after the Testing team's full smoke baseline (`RUN_20261221-minipc-kvm-full-baseline-67of71.md`)
- **Host / accelerator:** test PC, QEMU with KVM, 4 CPUs, 2 GB, non-root `wcos-app` in the guest; run by the Testing team
- **Kernel / base rootfs:** `7.3.9-wcos`; `rootfs-wine.ext4` `sha256: ccb315dcb23dc71553a4b99e0cdc7d91076f0cd8f6a10a94402eaec030bb5493`
- **Overlay disk:** `sha256: 99f88718c4b7909528f02943356649d5b9cfe9461303dde3f0eca8b8c6370a61`, the same file as in the box runs
- **Evidence directory (git-ignored):** `testing/evidence/20261221-223120-minipc-kvm-c453/logs/` (`overlay-1.log` to `overlay-3.log`)
- **Result:** 3 boots, each `44 passed, 0 failed`
- **Under software emulation:** the same overlay gave 42 of 44 twice. FLAC passed both times; DB Browser crashed, most likely on a QEMU emulation fault. See `RUN_20261221-box-tcg-flac-x64-42of44-ccb315dc.md`.

## Verbatim Guest Output

Boot 1:

```text
PHASE1-NONROOT: uid 1001 PASS
WCOS-WINE: CHECK sqlitebrowser-x86-window PASS (2s) - DB Browser for SQLite (x86 Qt5) opened sample.db: class='Qt5152QWindowIcon' title='DB Browser for SQLite - Z:\tmp\db4s\sample.db' dlg-rc=0
WCOS-WINE: CHECK sqlitebrowser-x86-close PASS (0s) - close rc=0 close-retry=0; DB Browser for SQLite (x86) exited without a kill
WCOS-WINE: CHECK flac-x64-roundtrip PASS (1s) - ver='flac 1.5.0' enc/meta/dec rc=0/0/0 wav=4140B flac=8797B cmp=identical meta='44100 1 16 2048 d06bf1a8b30686f399a1a3939c26e3eb'
WCOS-WINE: summary 44 passed, 0 failed
WCOS-WINE: done
```

Boot 2:

```text
PHASE1-NONROOT: uid 1001 PASS
WCOS-WINE: CHECK sqlitebrowser-x86-window PASS (1s) - DB Browser for SQLite (x86 Qt5) opened sample.db: class='Qt5152QWindowIcon' title='DB Browser for SQLite - Z:\tmp\db4s\sample.db' dlg-rc=0
WCOS-WINE: CHECK sqlitebrowser-x86-close PASS (1s) - close rc=0 close-retry=0; DB Browser for SQLite (x86) exited without a kill
WCOS-WINE: CHECK flac-x64-roundtrip PASS (0s) - ver='flac 1.5.0' enc/meta/dec rc=0/0/0 wav=4140B flac=8797B cmp=identical meta='44100 1 16 2048 d06bf1a8b30686f399a1a3939c26e3eb'
WCOS-WINE: summary 44 passed, 0 failed
WCOS-WINE: done
```

Boot 3:

```text
PHASE1-NONROOT: uid 1001 PASS
WCOS-WINE: CHECK sqlitebrowser-x86-window PASS (2s) - DB Browser for SQLite (x86 Qt5) opened sample.db: class='Qt5152QWindowIcon' title='DB Browser for SQLite - Z:\tmp\db4s\sample.db' dlg-rc=0
WCOS-WINE: CHECK sqlitebrowser-x86-close PASS (0s) - close rc=0 close-retry=0; DB Browser for SQLite (x86) exited without a kill
WCOS-WINE: CHECK flac-x64-roundtrip PASS (0s) - ver='flac 1.5.0' enc/meta/dec rc=0/0/0 wav=4140B flac=8797B cmp=identical meta='44100 1 16 2048 d06bf1a8b30686f399a1a3939c26e3eb'
WCOS-WINE: summary 44 passed, 0 failed
WCOS-WINE: done
```
