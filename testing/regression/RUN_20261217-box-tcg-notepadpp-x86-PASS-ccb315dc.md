# Guest Run Record — `notepadpp-x86-8.9.9.1` (Box TCG, 2026-12-17)
<!-- SPDX-License-Identifier: MPL-2.0 -->

- **Date / Time:** 2026-12-17 18:38–18:44 EST (America/Toronto)
- **Host:** shared box (`qemu-system-x86_64`, `-machine q35,accel=tcg -cpu max -smp 4 -m 3G -snapshot`)
- **Kernel:** `kernel/boot/work/bzImage-wcos` (`sha256: 84c3120e22fdbf8aaf86b3667357ffd620d6b0d91c8cfa5a68f0e0c9d4f5b9c2`, `7.3.9-wcos`)
- **Rootfs:** `kernel/boot/work/rootfs-wine.ext4` (`sha256: ccb315dcb23dc71553a4b99e0cdc7d91076f0cd8f6a10a94402eaec030bb5493`, verified unchanged after run; `-snapshot` ephemeral overlay used to run the updated `kernel/boot/guest/wcos-wine-tests.sh`)
- **Guest user:** `wcos-app` (`uid=1001`, `PHASE1-NONROOT: uid 1001 PASS`)
- **Wine:** `wine-10.0 (Debian 10.0~repack-6)`, `wineboot rc=0 (template copy)` in 4s
- **Duration:** 331s total
- **Result:** `WCOS-WINE: summary 29 passed, 0 failed` (0 skipped)
- **Evidence directory (git-ignored):** `testing/evidence/20261217-183857-box-notepadpp-x86-ccb315dc/` (`boot-wine.log`, `notepadpp-x86.png` 24,557 bytes, `wintext-npp86*.log`)

## `notepadpp-x86-8.9.9.1` Checks (32-bit portable, `/opt/wcos/appdirs/notepadpp-x86/notepad++.exe`)

1. `notepadpp-x86-window` — **PASS (20s)**: `wintext rc=0 title-ok=1 class-ok=1 title-path-prefix='Z:\tmp\npp86\' title-suffix=' [Administrator]'; 4 plugin DLLs in /opt/wcos/appdirs/notepadpp-x86/plugins`
2. `notepadpp-x86-scintilla-text` — **PASS (20s)**: `sci_class=Scintilla sci_count=1 sci_encoding=65001 scintilla_len_wm=93 scintilla_len_sci=93`, exact match with `npp86-hello.txt`
3. `notepadpp-x86-save-as` — **PASS (8s)**: `save-as; saveas file present; marker in saveas=1 in original=0; sci-type=sent cmd=41008 posted dialog-file=sent`
4. `notepadpp-x86-close` — **PASS (7s)**: `WM_CLOSE rc=0, process exited`

All 25 existing checks also passed in the same run (`29 passed, 0 failed`).

## Verbatim Guest Log Excerpt

```text
WCOS-WINE: CHECK notepadpp-x86-window PASS (20s) - wintext rc=0 title-ok=1 class-ok=1 title-path-prefix='Z:\tmp\npp86\' title-suffix=' [Administrator]'; 4 plugin DLLs in /opt/wcos/appdirs/notepadpp-x86/plugins
WCOS-WINE: CHECK notepadpp-x86-scintilla-text PASS (20s) - sci_class=Scintilla sci_count=1 sci_hwnd=0000000000010124 sci_area=574816 sci_encoding=65001 scintilla_len_wm=93 scintilla_len_sci=93 ; got: Hello from Notepad++ 32-bit under Wine on the WCOS kernel.\nSecond line of npp86-hello.txt
WCOS-WINE: screenshot notepadpp-x86.png 24557 bytes
WCOS-WINE: CHECK notepadpp-x86-save-as PASS (8s) - save-as; saveas file present; marker in saveas=1 in original=0; sci-type=sent cmd=41008 posted dialog=00000000000101c2 edit=00000000000101ca dialog-file=sent 
WCOS-WINE: CHECK notepadpp-x86-close PASS (7s) - WM_CLOSE rc=0, process exited
WCOS-WINE: summary 29 passed, 0 failed
WCOS-WINE: done
```
