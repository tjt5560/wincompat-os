# Box TCG 3x consecutive PASS of boot.qemu.wine-7zip, 2026-12-17 (rootfs ccb315dc)
<!-- SPDX-License-Identifier: MPL-2.0 -->

Durable, tracked summary of Compat's 3 consecutive box TCG runs of `boot.qemu.wine-7zip` on the rebuilt `rootfs-wine.ext4` (with the pre-baked read-only `/usr/share/wcos/wine-prefix-template`, cutting `wineboot` from ~59 s to 2 s), for Phase 2 exits 1, 2 (box half) and 3. The full logs are git-ignored and archived on the shared box under `testing/evidence/20261217-165806-box-phase2-3x-ccb315dc/` with manifest `testing/evidence/20261217-165806-box-phase2-3x-ccb315dc.sha256` (sha256 `63debcfb696c939d798c0fdd855e7494fdc66c63799aea0e61e82a15b7e7fa2f`). Generated directly from the archived logs and `summary.json` files; nothing below was retyped by hand. Times are America/Toronto (EST).

## Run identity & images

- Command (run 3 times consecutively, no reruns or skipped attempts): `python3 testing/smoke/smoke.py --tags slow --only boot.qemu.wine-7zip`
- Source commit: `e158ef298a517f5216c585c23e090e79b7dd98b3` (`72a5cab`), branch `main`
- Tree state: `dirty: true` across all 3 runs (`dirty_file_count: 8`: `docs/WORKBOARD.md`, `docs/pc-runner/QUEUE.md`, `security/scanner-proto/tests/smoke.sh`, `security/scanner-proto/tests/test_config_reload.py`, `security/scanner-proto/wcos_dbus.py`, `testing/smoke/suite.toml`, `art2/`, `security/scanner-proto/tests/fuzz_broker_config.py`; no `compat/` or `kernel/boot/` files were dirty).
- Runner: label `box`, OS `Linux-6.12.115+-x86_64-with-glibc2.41`, Python `3.13.5`, 8 CPUs, KVM: `false`, QEMU accel: `tcg` (`accel_mixed_tests: []` on all 3 runs).
- Suite: `testing/smoke/suite.toml` sha256 `f0fa9e0c6e1e3351a479afadc974c9241f421ff211501bf3df66b2ae3d82c224`

| Image | SHA-256 (verified identical before Run 1 and after Run 3) |
|---|---|
| `kernel/boot/work/rootfs-wine.ext4` | `ccb315dcb23dc71553a4b99e0cdc7d91076f0cd8f6a10a94402eaec030bb5493` |
| `kernel/boot/work/bzImage-wcos` | `84c3120e22fdbf8aaf86b3667357ffd620d6b0d91c8cfa5a68f0e0c9d4f5b9c2` |

## Summary table (3/3 consecutive PASS)

| Run | Run ID | Started (EST) | Finished (EST) | Wall (s) | Accel | Wineboot | Non-root | Guest summary | `boot.qemu.wine-7zip.log` SHA-256 |
|---|---|---|---|---|---|---|---|---|---|
| 1 | `20261217-165814-box-6065` | 2026-12-17T16:58:14-05:00 | 2026-12-17T17:01:47-05:00 | 212.83 | `tcg` | template copy (2s) | `PHASE1-NONROOT: uid 1001 PASS` | `WCOS-WINE: summary 25 passed, 0 failed` (0 SKIP) | `51e39a0cb06ace1c...` |
| 2 | `20261217-170156-box-95ea` | 2026-12-17T17:01:56-05:00 | 2026-12-17T17:06:01-05:00 | 244.16 | `tcg` | template copy (2s) | `PHASE1-NONROOT: uid 1001 PASS` | `WCOS-WINE: summary 25 passed, 0 failed` (0 SKIP) | `beeb802d2f043003...` |
| 3 | `20261217-170601-box-d24e` | 2026-12-17T17:06:01-05:00 | 2026-12-17T17:09:32-05:00 | 211.63 | `tcg` | template copy (2s) | `PHASE1-NONROOT: uid 1001 PASS` | `WCOS-WINE: summary 25 passed, 0 failed` (0 SKIP) | `7f4897ad6de9210f...` |

Coverage confirmed across all 3 consecutive runs (25/25 PASS, 0 FAIL, 0 SKIP):
- Phase 2 app order: Notepad++ (`notepadpp-x64-8.9.9.1`: window, Scintilla text, Save As, clean close), 7-Zip (`7zip-7zr-26.06` 32-bit console, `7zip-x64-installer-26.06` x64 installer + installed `7z.exe`, `7zip-7za-x64-26.06` x64), PuTTY (`putty-0.85` GUI, `plink-0.85`, `psftp-0.85`), WinSCP (`winscp-portable-6.7.2` 32-bit GUI + `WinSCP.com` console help + clean close without kill), SumatraPDF (`sumatrapdf-3.6.1-x64` open + clean close without kill).
- Additional corpus apps: `age-1.4.0-x64`, `curl-8.24.0_1`, `sqlite-tools-3.55.0`, `nasm-3.02`, `jq-1.8.2`, `ripgrep-16.0.0`.
- Phase 2 exit 3 (32-bit apps): 32-bit GUI `winscp-portable-6.7.2` (`WinSCP.exe`, `arch = x86`, `kind = gui`) and 32-bit console `7zip-7zr-26.06` (`7zr.exe`, `arch = x86`, `kind = console`) passed 3/3.
- Pending: 3/3 consecutive KVM runs on the test PC on the same `ccb315dc` image (queued for when the test PC slot is free).

## Run 1 (`20261217-165814-box-6065`)

- Result: `pass`, exit `0`, `212.83s` (`wine-boot-test: 6 passed, 0 failed (213s)`)
- Boot line: `booting kernel/boot/work/bzImage-wcos + <repo>/kernel/boot/work/rootfs-wine.ext4 (accel=tcg)`
- Wineboot: `WCOS-WINE: wineboot rc=0 (template copy, wine-10.0 (Debian 10.0~repack-6)) (2s)`
- Non-root: `PHASE1-NONROOT: uid 1001 PASS`
- Guest summary: `WCOS-WINE: summary 25 passed, 0 failed`
- Archived `run1/boot.qemu.wine-7zip.log` sha256: `51e39a0cb06ace1c35ba23ebcc71edc0a239335433394f91f7d4bf9865ec33a0`
- Archived `run1.boot-wine.log` sha256: `c806d9010e1417abd9f20526c8204525f5db7f151e7dc9f1c856c898bc9e5eea`

```text
WCOS-WINE: CHECK disk-space PASS (0s) - 5484 MB free on /, need >= 1024 MB
WCOS-WINE: CHECK 7zr-add-extract-verify PASS (1s)
WCOS-WINE: CHECK 7za-x64-zip-add-extract-verify PASS (7s) - add rc=0 extract rc=0 verify rc=0; 7-Zip (a) 26.06 (x64) : Copyright (c) 1999-2026 Igor Pavlov : 2026-11-06
WCOS-WINE: CHECK 7z-x64-installed-add-extract-verify PASS (4s) - add rc=0 extract rc=0 verify rc=0; 7-Zip 26.06 (x64) : Copyright (c) 1999-2026 Igor Pavlov : 2026-11-06
WCOS-WINE: CHECK binfmt-wine-direct-exec PASS (2s) - ./7zr.exe l -> rc=0 via /usr/bin/wine
WCOS-WINE: CHECK binfmt-order-newest-wins PASS (2s) - with wine disabled, wcos-pe handler ran (rc=42)
WCOS-WINE: CHECK plink-version PASS (7s) - plink: Release 0.85
WCOS-WINE: CHECK psftp-version PASS (1s) - rc=0 arch=x64 version-ok=1; psftp: Release 0.85; output tail: Build platform: 64-bit x86 Windows|Compiler: clang 14.0.6 , emulating Visual Studio 2022 (17.2), _MSC_VER=1932, _MSC_FULL_VER=193231329|Source commit: a3cce3a48d4ab12e0fccb32998b9042d4f7c3ff1|
WCOS-WINE: CHECK winscp-console-help PASS (5s) - rc=0 arch=x86/x86 version-ok=1; WinSCP, Version 6.7.2 (Build 17955 2026-12-10); output tail:  /copyid              Installs your public key in a server's authorized_keys.| /info                Prints list of supported ciphers and algorithms.| /help                Prints this usage.|
WCOS-WINE: CHECK curl-version-and-file-download PASS (7s) - version rc=0 download rc=0 cmp=0; curl 8.24.0 (x86_64-w64-mingw32) libcurl/8.24.0 LibreSSL/4.4
WCOS-WINE: CHECK sqlite3-db-file PASS (2s) - rc=0 sum=6; db 8192 bytes
WCOS-WINE: CHECK nasm-assemble PASS (6s) - rc=0 bytes-ok=1; NASM version 3.02 compiled on Jun 28 202
WCOS-WINE: CHECK jq-add PASS (1s) - rc=0 result=6
WCOS-WINE: CHECK ripgrep-count PASS (3s) - rc=0 count=50000
WCOS-WINE: CHECK age-encrypt-decrypt-verify PASS (21s) - version rc=0 version-ok=1 (v1.4.0); arch=x64; identity rc=0; encrypt rc=0 header-ok=1 ciphertext-differs=1 (1250504 bytes); decrypt rc=0 cmp=0; sha256 plain=7f309c5d5ef13522 dec=7f309c5d5ef13522; output tail: age: warning: the encrypted file could be decrypted by a future quantum computer, see https://age-encryption.org/pq-warning|
WCOS-WINE: CHECK notepad-window-and-text PASS (6s) - wintext rc=0 title-ok=1 edit-text-ok=1
WCOS-WINE: CHECK notepad-close PASS (1s) - WM_CLOSE rc=0, process exited
WCOS-WINE: CHECK putty-config-window PASS (4s) - WINTEXT title=PuTTY Configuration
WCOS-WINE: CHECK notepadpp-window PASS (13s) - wintext rc=0 title-ok=1 class-ok=1 title-path-prefix='Z:\tmp\npp\' title-suffix=' [Administrator]'; 4 plugin DLLs in /opt/wcos/appdirs/notepadpp-x64/plugins
WCOS-WINE: CHECK notepadpp-scintilla-text PASS (13s) - sci_class=Scintilla sci_count=1 sci_hwnd=0000000000010124 sci_area=574816 sci_encoding=65001 scintilla_len_wm=84 scintilla_len_sci=84 ; got: Hello from Notepad++ under Wine on the WCOS kernel.\nSecond line of npp-hello.txt.\n
WCOS-WINE: CHECK notepadpp-save-as PASS (7s) - save-as; saveas file present; marker in saveas=1 in original=0; sci-type=sent cmd=41008 posted dialog=00000000000101c2 edit=00000000000101ca dialog-file=sent 
WCOS-WINE: CHECK notepadpp-close PASS (6s) - WM_CLOSE rc=0, process exited
WCOS-WINE: CHECK winscp-window PASS (27s) - wintext rc=0 arch=x86 title='Documents – WinSCP' class='TScpCommanderForm'; windows: hwnd=00000000000100c2 owner=0000000000000000 title=Documents – WinSCP;hwnd=000000000001008e owner=0000000000000000 title=;; app output tail: 
WCOS-WINE: CHECK winscp-close PASS (23s) - exit-path=dialog-then-wm_close; steps: dialog-close(rc=0) wm_close(rc=0); close-retry=0; WinSCP process exited without a kill
WCOS-WINE: CHECK sumatrapdf-open-close PASS (12s) - generated test PDF 593 bytes; wintext rc=0 title-ok=1 class='SUMATRA_PDF_FRAME' title-path-prefix='' title='wcos-sumatra-test.pdf - SumatraPDF'; close rc=0 close-retry=0; SumatraPDF process exited without a kill
```

## Run 2 (`20261217-170156-box-95ea`)

- Result: `pass`, exit `0`, `244.16s` (`wine-boot-test: 6 passed, 0 failed (244s)`)
- Boot line: `booting kernel/boot/work/bzImage-wcos + <repo>/kernel/boot/work/rootfs-wine.ext4 (accel=tcg)`
- Wineboot: `WCOS-WINE: wineboot rc=0 (template copy, wine-10.0 (Debian 10.0~repack-6)) (2s)`
- Non-root: `PHASE1-NONROOT: uid 1001 PASS`
- Guest summary: `WCOS-WINE: summary 25 passed, 0 failed`
- Archived `run2/boot.qemu.wine-7zip.log` sha256: `beeb802d2f043003990cdfbd6346f53795db414709d25e0308892058426dd9df`
- Archived `run2.boot-wine.log` sha256: `1d1a15c68c49cd5e4c1fd86c46fcb362f0643f0d0e7aeccaafa63305a33c4471`

```text
WCOS-WINE: CHECK disk-space PASS (0s) - 5484 MB free on /, need >= 1024 MB
WCOS-WINE: CHECK 7zr-add-extract-verify PASS (1s)
WCOS-WINE: CHECK 7za-x64-zip-add-extract-verify PASS (7s) - add rc=0 extract rc=0 verify rc=0; 7-Zip (a) 26.06 (x64) : Copyright (c) 1999-2026 Igor Pavlov : 2026-11-06
WCOS-WINE: CHECK 7z-x64-installed-add-extract-verify PASS (4s) - add rc=0 extract rc=0 verify rc=0; 7-Zip 26.06 (x64) : Copyright (c) 1999-2026 Igor Pavlov : 2026-11-06
WCOS-WINE: CHECK binfmt-wine-direct-exec PASS (1s) - ./7zr.exe l -> rc=0 via /usr/bin/wine
WCOS-WINE: CHECK binfmt-order-newest-wins PASS (1s) - with wine disabled, wcos-pe handler ran (rc=42)
WCOS-WINE: CHECK plink-version PASS (5s) - plink: Release 0.85
WCOS-WINE: CHECK psftp-version PASS (3s) - rc=0 arch=x64 version-ok=1; psftp: Release 0.85; output tail: Build platform: 64-bit x86 Windows|Compiler: clang 14.0.6 , emulating Visual Studio 2022 (17.2), _MSC_VER=1932, _MSC_FULL_VER=193231329|Source commit: a3cce3a48d4ab12e0fccb32998b9042d4f7c3ff1|
WCOS-WINE: CHECK winscp-console-help PASS (24s) - rc=0 arch=x86/x86 version-ok=1; WinSCP, Version 6.7.2 (Build 17955 2026-12-10); output tail:  /copyid              Installs your public key in a server's authorized_keys.| /info                Prints list of supported ciphers and algorithms.| /help                Prints this usage.|
WCOS-WINE: CHECK curl-version-and-file-download PASS (13s) - version rc=0 download rc=0 cmp=0; curl 8.24.0 (x86_64-w64-mingw32) libcurl/8.24.0 LibreSSL/4.4
WCOS-WINE: CHECK sqlite3-db-file PASS (1s) - rc=0 sum=6; db 8192 bytes
WCOS-WINE: CHECK nasm-assemble PASS (6s) - rc=0 bytes-ok=1; NASM version 3.02 compiled on Jun 28 202
WCOS-WINE: CHECK jq-add PASS (1s) - rc=0 result=6
WCOS-WINE: CHECK ripgrep-count PASS (2s) - rc=0 count=50000
WCOS-WINE: CHECK age-encrypt-decrypt-verify PASS (12s) - version rc=0 version-ok=1 (v1.4.0); arch=x64; identity rc=0; encrypt rc=0 header-ok=1 ciphertext-differs=1 (1250504 bytes); decrypt rc=0 cmp=0; sha256 plain=7f309c5d5ef13522 dec=7f309c5d5ef13522; output tail: age: warning: the encrypted file could be decrypted by a future quantum computer, see https://age-encryption.org/pq-warning|
WCOS-WINE: CHECK notepad-window-and-text PASS (5s) - wintext rc=0 title-ok=1 edit-text-ok=1
WCOS-WINE: CHECK notepad-close PASS (1s) - WM_CLOSE rc=0, process exited
WCOS-WINE: CHECK putty-config-window PASS (4s) - WINTEXT title=PuTTY Configuration
WCOS-WINE: CHECK notepadpp-window PASS (14s) - wintext rc=0 title-ok=1 class-ok=1 title-path-prefix='Z:\tmp\npp\' title-suffix=' [Administrator]'; 4 plugin DLLs in /opt/wcos/appdirs/notepadpp-x64/plugins
WCOS-WINE: CHECK notepadpp-scintilla-text PASS (14s) - sci_class=Scintilla sci_count=1 sci_hwnd=0000000000010124 sci_area=574816 sci_encoding=65001 scintilla_len_wm=84 scintilla_len_sci=84 ; got: Hello from Notepad++ under Wine on the WCOS kernel.\nSecond line of npp-hello.txt.\n
WCOS-WINE: CHECK notepadpp-save-as PASS (7s) - save-as; saveas file present; marker in saveas=1 in original=0; sci-type=sent cmd=41008 posted dialog=00000000000101c2 edit=00000000000101ca dialog-file=sent 
WCOS-WINE: CHECK notepadpp-close PASS (6s) - WM_CLOSE rc=0, process exited
WCOS-WINE: CHECK winscp-window PASS (45s) - wintext rc=0 arch=x86 title='Documents – WinSCP' class='TScpCommanderForm'; windows: hwnd=00000000000100c2 owner=0000000000000000 title=Documents – WinSCP;hwnd=000000000001008e owner=0000000000000000 title=;; app output tail: 
WCOS-WINE: CHECK winscp-close PASS (24s) - exit-path=dialog-then-wm_close; steps: dialog-close(rc=0) wm_close(rc=0); close-retry=0; WinSCP process exited without a kill
WCOS-WINE: CHECK sumatrapdf-open-close PASS (13s) - generated test PDF 593 bytes; wintext rc=0 title-ok=1 class='SUMATRA_PDF_FRAME' title-path-prefix='' title='wcos-sumatra-test.pdf - SumatraPDF'; close rc=0 close-retry=0; SumatraPDF process exited without a kill
```

## Run 3 (`20261217-170601-box-d24e`)

- Result: `pass`, exit `0`, `211.63s` (`wine-boot-test: 6 passed, 0 failed (211s)`)
- Boot line: `booting kernel/boot/work/bzImage-wcos + <repo>/kernel/boot/work/rootfs-wine.ext4 (accel=tcg)`
- Wineboot: `WCOS-WINE: wineboot rc=0 (template copy, wine-10.0 (Debian 10.0~repack-6)) (2s)`
- Non-root: `PHASE1-NONROOT: uid 1001 PASS`
- Guest summary: `WCOS-WINE: summary 25 passed, 0 failed`
- Archived `run3/boot.qemu.wine-7zip.log` sha256: `7f4897ad6de9210f0da0ea6b605c24e78d9cc3f29d9e4e280537f71e9f518c22`
- Archived `run3.boot-wine.log` sha256: `e1c250ea3d8c5c1f4b7df764b24480783ea062a784866cd99e59d3dc37048626`

```text
WCOS-WINE: CHECK disk-space PASS (1s) - 5484 MB free on /, need >= 1024 MB
WCOS-WINE: CHECK 7zr-add-extract-verify PASS (2s)
WCOS-WINE: CHECK 7za-x64-zip-add-extract-verify PASS (7s) - add rc=0 extract rc=0 verify rc=0; 7-Zip (a) 26.06 (x64) : Copyright (c) 1999-2026 Igor Pavlov : 2026-11-06
WCOS-WINE: CHECK 7z-x64-installed-add-extract-verify PASS (5s) - add rc=0 extract rc=0 verify rc=0; 7-Zip 26.06 (x64) : Copyright (c) 1999-2026 Igor Pavlov : 2026-11-06
WCOS-WINE: CHECK binfmt-wine-direct-exec PASS (1s) - ./7zr.exe l -> rc=0 via /usr/bin/wine
WCOS-WINE: CHECK binfmt-order-newest-wins PASS (1s) - with wine disabled, wcos-pe handler ran (rc=42)
WCOS-WINE: CHECK plink-version PASS (5s) - plink: Release 0.85
WCOS-WINE: CHECK psftp-version PASS (1s) - rc=0 arch=x64 version-ok=1; psftp: Release 0.85; output tail: Build platform: 64-bit x86 Windows|Compiler: clang 14.0.6 , emulating Visual Studio 2022 (17.2), _MSC_VER=1932, _MSC_FULL_VER=193231329|Source commit: a3cce3a48d4ab12e0fccb32998b9042d4f7c3ff1|
WCOS-WINE: CHECK winscp-console-help PASS (4s) - rc=0 arch=x86/x86 version-ok=1; WinSCP, Version 6.7.2 (Build 17955 2026-12-10); output tail:  /copyid              Installs your public key in a server's authorized_keys.| /info                Prints list of supported ciphers and algorithms.| /help                Prints this usage.|
WCOS-WINE: CHECK curl-version-and-file-download PASS (5s) - version rc=0 download rc=0 cmp=0; curl 8.24.0 (x86_64-w64-mingw32) libcurl/8.24.0 LibreSSL/4.4
WCOS-WINE: CHECK sqlite3-db-file PASS (2s) - rc=0 sum=6; db 8192 bytes
WCOS-WINE: CHECK nasm-assemble PASS (5s) - rc=0 bytes-ok=1; NASM version 3.02 compiled on Jun 28 202
WCOS-WINE: CHECK jq-add PASS (1s) - rc=0 result=6
WCOS-WINE: CHECK ripgrep-count PASS (2s) - rc=0 count=50000
WCOS-WINE: CHECK age-encrypt-decrypt-verify PASS (13s) - version rc=0 version-ok=1 (v1.4.0); arch=x64; identity rc=0; encrypt rc=0 header-ok=1 ciphertext-differs=1 (1250504 bytes); decrypt rc=0 cmp=0; sha256 plain=7f309c5d5ef13522 dec=7f309c5d5ef13522; output tail: age: warning: the encrypted file could be decrypted by a future quantum computer, see https://age-encryption.org/pq-warning|
WCOS-WINE: CHECK notepad-window-and-text PASS (13s) - wintext rc=0 title-ok=1 edit-text-ok=1
WCOS-WINE: CHECK notepad-close PASS (3s) - WM_CLOSE rc=0, process exited
WCOS-WINE: CHECK putty-config-window PASS (5s) - WINTEXT title=PuTTY Configuration
WCOS-WINE: CHECK notepadpp-window PASS (13s) - wintext rc=0 title-ok=1 class-ok=1 title-path-prefix='Z:\tmp\npp\' title-suffix=' [Administrator]'; 4 plugin DLLs in /opt/wcos/appdirs/notepadpp-x64/plugins
WCOS-WINE: CHECK notepadpp-scintilla-text PASS (13s) - sci_class=Scintilla sci_count=1 sci_hwnd=0000000000010124 sci_area=574816 sci_encoding=65001 scintilla_len_wm=84 scintilla_len_sci=84 ; got: Hello from Notepad++ under Wine on the WCOS kernel.\nSecond line of npp-hello.txt.\n
WCOS-WINE: CHECK notepadpp-save-as PASS (7s) - save-as; saveas file present; marker in saveas=1 in original=0; sci-type=sent cmd=41008 posted dialog=00000000000101c2 edit=00000000000101ca dialog-file=sent 
WCOS-WINE: CHECK notepadpp-close PASS (6s) - WM_CLOSE rc=0, process exited
WCOS-WINE: CHECK winscp-window PASS (25s) - wintext rc=0 arch=x86 title='Documents – WinSCP' class='TScpCommanderForm'; windows: hwnd=00000000000100c2 owner=0000000000000000 title=Documents – WinSCP;hwnd=000000000001008e owner=0000000000000000 title=;; app output tail: 
WCOS-WINE: CHECK winscp-close PASS (24s) - exit-path=dialog-then-wm_close; steps: dialog-close(rc=0) wm_close(rc=0); close-retry=0; WinSCP process exited without a kill
WCOS-WINE: CHECK sumatrapdf-open-close PASS (13s) - generated test PDF 593 bytes; wintext rc=0 title-ok=1 class='SUMATRA_PDF_FRAME' title-path-prefix='' title='wcos-sumatra-test.pdf - SumatraPDF'; close rc=0 close-retry=0; SumatraPDF process exited without a kill
```
