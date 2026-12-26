# Test PC KVM 3x consecutive PASS of boot.qemu.wine-7zip, 2026-12-17 (rootfs ccb315dc)
<!-- SPDX-License-Identifier: MPL-2.0 -->

Durable, tracked summary of Compat's 3 consecutive non-root KVM runs of `boot.qemu.wine-7zip` on the test PC using the rebuilt `rootfs-wine.ext4` (with the pre-baked read-only `/usr/share/wcos/wine-prefix-template`, cutting `wineboot` to 0-1 s under KVM), completing the test PC half of Phase 2 exits 1, 2, and 3 alongside the box TCG 3/3 record (`testing/regression/RUN_20261217-box-tcg-wine-3x-PASS-ccb315dc.md`). Full logs are git-ignored and archived on the shared box under `testing/evidence/20261217-181931-minipc-kvm-phase2-3x-ccb315dc/` with manifest `testing/evidence/20261217-181931-minipc-kvm-phase2-3x-ccb315dc.sha256` (sha256 `f55e9272860451cba7165e4c6db55831872cc50fdbfad1f85ac6695e88bb9bb4`). Generated directly from the archived logs and `summary.json` files; nothing below was retyped by hand. Times are America/Toronto (EST).

## Run identity & images

- Command (run 3 times consecutively as non-root user `wcos`, no reruns or skipped attempts): `QEMU_ACCEL=kvm python3 testing/smoke/smoke.py --tags slow --only boot.qemu.wine-7zip --runner minipc-kvm --require-non-root`
- Source commit: `bc3ed6f6bb78f529288702f13d2b9d28f8dc476e` (`9e3ea3f`), detached clean checkout from `git bundle`
- Tree state: `dirty: false` across all 3 runs (`dirty_file_count: 0`).
- Runner: label `minipc-kvm` (test PC, WSL Debian, non-root `uid=1000`, `non_root: true`), Python `3.13.5`, 12 CPUs, KVM: `true`, QEMU accel: `kvm` (`accel_mixed_tests: []` on all 3 runs).
- Suite: `testing/smoke/suite.toml` sha256 `592cf2925690c129c966fae5e9dfc3c280afead939480feb6fc84db846fe9fac`
- Bonus non-root check on the same checkout: `compat.launcher-unit` passed in `13.20s` (`20261217-181913-minipc-kvm-22e0`, `non_root: true`, `uid: 1000`).

| Image | SHA-256 (verified identical before Run 1 and after Run 3) |
|---|---|
| `kernel/boot/work/rootfs-wine.ext4` | `ccb315dcb23dc71553a4b99e0cdc7d91076f0cd8f6a10a94402eaec030bb5493` |
| `kernel/boot/work/bzImage-wcos` | `6da6d04a73c1cb3f7f3a32155d3f84197650230b664bba1432799bef119c7af6` |

## Summary table (3/3 consecutive PASS)

| Run | Run ID | Started (EST) | Finished (EST) | Wall (s) | Accel | Wineboot | Non-root | Guest summary | `boot.qemu.wine-7zip.log` SHA-256 |
|---|---|---|---|---|---|---|---|---|---|
| 1 | `20261217-181931-minipc-kvm-ab30` | 2026-12-17T18:19:31-05:00 | 2026-12-17T18:20:07-05:00 | 36.57 | `kvm` | WCOS-WINE: wineboot rc=0 (template copy, wine-10.0 (Debian 10.0~repack-6)) (1s) | `PHASE1-NONROOT: uid 1001 PASS` | `WCOS-WINE: summary 25 passed, 0 failed` (0 SKIP) | `b7311dad77aef419...` |
| 2 | `20261217-182007-minipc-kvm-b918` | 2026-12-17T18:20:07-05:00 | 2026-12-17T18:20:44-05:00 | 36.29 | `kvm` | WCOS-WINE: wineboot rc=0 (template copy, wine-10.0 (Debian 10.0~repack-6)) (0s) | `PHASE1-NONROOT: uid 1001 PASS` | `WCOS-WINE: summary 25 passed, 0 failed` (0 SKIP) | `aed4191b26144100...` |
| 3 | `20261217-182044-minipc-kvm-1955` | 2026-12-17T18:20:44-05:00 | 2026-12-17T18:21:20-05:00 | 35.81 | `kvm` | WCOS-WINE: wineboot rc=0 (template copy, wine-10.0 (Debian 10.0~repack-6)) (0s) | `PHASE1-NONROOT: uid 1001 PASS` | `WCOS-WINE: summary 25 passed, 0 failed` (0 SKIP) | `3de20b6fe71fecee...` |

Coverage confirmed across all 3 consecutive KVM runs (25/25 PASS, 0 FAIL, 0 SKIP):
- Phase 2 app order: Notepad++ (`notepadpp-x64-8.9.9.1`: window, Scintilla text, Save As, clean close), 7-Zip (`7zip-7zr-26.06` 32-bit console, `7zip-x64-installer-26.06` x64 installer + installed `7z.exe`, `7zip-7za-x64-26.06` x64), PuTTY (`putty-0.85` GUI, `plink-0.85`, `psftp-0.85`), WinSCP (`winscp-portable-6.7.2` 32-bit GUI + `WinSCP.com` console help + clean close without kill), SumatraPDF (`sumatrapdf-3.6.1-x64` open + clean close without kill).
- Additional corpus apps: `age-1.4.0-x64`, `curl-8.24.0_1`, `sqlite-tools-3.55.0`, `nasm-3.02`, `jq-1.8.2`, `ripgrep-16.0.0`.
- Phase 2 exit 3 (32-bit apps): 32-bit GUI `winscp-portable-6.7.2` (`WinSCP.exe`, `arch = x86`, `kind = gui`) and 32-bit console `7zip-7zr-26.06` (`7zr.exe`, `arch = x86`, `kind = console`) passed 3/3.
- Both halves of Phase 2 exit 2 (3/3 consecutive box TCG runs and 3/3 consecutive test PC non-root KVM runs on `ccb315dc`) are now complete.

## Run 1 (`20261217-181931-minipc-kvm-ab30`)

- Result: `pass`, exit `0`, `36.57s` (`wine-boot-test: 6 passed, 0 failed (36s)`)
- Wineboot: `WCOS-WINE: wineboot rc=0 (template copy, wine-10.0 (Debian 10.0~repack-6)) (1s)`
- Non-root: `PHASE1-NONROOT: uid 1001 PASS`
- Guest summary: `WCOS-WINE: summary 25 passed, 0 failed`
- Archived `boot.qemu.wine-7zip.log` sha256: `b7311dad77aef4192c867d9f2b957c90c0940159469167bf5445692f77596fb0`

```text
WCOS-WINE: CHECK disk-space PASS (0s) - 5484 MB free on /, need >= 1024 MB
WCOS-WINE: CHECK 7zr-add-extract-verify PASS (0s)
WCOS-WINE: CHECK 7za-x64-zip-add-extract-verify PASS (1s) - add rc=0 extract rc=0 verify rc=0; 7-Zip (a) 26.06 (x64) : Copyright (c) 1999-2026 Igor Pavlov : 2026-11-06
WCOS-WINE: CHECK 7z-x64-installed-add-extract-verify PASS (1s) - add rc=0 extract rc=0 verify rc=0; 7-Zip 26.06 (x64) : Copyright (c) 1999-2026 Igor Pavlov : 2026-11-06
WCOS-WINE: CHECK binfmt-wine-direct-exec PASS (0s) - ./7zr.exe l -> rc=0 via /usr/bin/wine
WCOS-WINE: CHECK binfmt-order-newest-wins PASS (0s) - with wine disabled, wcos-pe handler ran (rc=42)
WCOS-WINE: CHECK plink-version PASS (0s) - plink: Release 0.85
WCOS-WINE: CHECK psftp-version PASS (0s) - rc=0 arch=x64 version-ok=1; psftp: Release 0.85; output tail: Build platform: 64-bit x86 Windows|Compiler: clang 14.0.6 , emulating Visual Studio 2022 (17.2), _MSC_VER=1932, _MSC_FULL_VER=193231329|Source commit: a3cce3a48d4ab12e0fccb32998b9042d4f7c3ff1|
WCOS-WINE: CHECK winscp-console-help PASS (1s) - rc=0 arch=x86/x86 version-ok=1; WinSCP, Version 6.7.2 (Build 17955 2026-12-10); output tail:  /copyid              Installs your public key in a server's authorized_keys.| /info                Prints list of supported ciphers and algorithms.| /help                Prints this usage.|
WCOS-WINE: CHECK curl-version-and-file-download PASS (0s) - version rc=0 download rc=0 cmp=0; curl 8.24.0 (x86_64-w64-mingw32) libcurl/8.24.0 LibreSSL/4.4
WCOS-WINE: CHECK sqlite3-db-file PASS (0s) - rc=0 sum=6; db 8192 bytes
WCOS-WINE: CHECK nasm-assemble PASS (0s) - rc=0 bytes-ok=1; NASM version 3.02 compiled on Jun 28 202
WCOS-WINE: CHECK jq-add PASS (0s) - rc=0 result=6
WCOS-WINE: CHECK ripgrep-count PASS (0s) - rc=0 count=50000
WCOS-WINE: CHECK age-encrypt-decrypt-verify PASS (1s) - version rc=0 version-ok=1 (v1.4.0); arch=x64; identity rc=0; encrypt rc=0 header-ok=1 ciphertext-differs=1 (1250504 bytes); decrypt rc=0 cmp=0; sha256 plain=7f309c5d5ef13522 dec=7f309c5d5ef13522; output tail: age: warning: the encrypted file could be decrypted by a future quantum computer, see https://age-encryption.org/pq-warning|
WCOS-WINE: CHECK notepad-window-and-text PASS (1s) - wintext rc=0 title-ok=1 edit-text-ok=1
WCOS-WINE: CHECK notepad-close PASS (0s) - WM_CLOSE rc=0, process exited
WCOS-WINE: CHECK putty-config-window PASS (1s) - WINTEXT title=PuTTY Configuration
WCOS-WINE: CHECK notepadpp-window PASS (1s) - wintext rc=0 title-ok=1 class-ok=1 title-path-prefix='Z:\tmp\npp\' title-suffix=' [Administrator]'; 4 plugin DLLs in /opt/wcos/appdirs/notepadpp-x64/plugins
WCOS-WINE: CHECK notepadpp-scintilla-text PASS (1s) - sci_class=Scintilla sci_count=1 sci_hwnd=0000000000010124 sci_area=574816 sci_encoding=65001 scintilla_len_wm=84 scintilla_len_sci=84 ; got: Hello from Notepad++ under Wine on the WCOS kernel.\nSecond line of npp-hello.txt.\n
WCOS-WINE: CHECK notepadpp-save-as PASS (5s) - save-as; saveas file present; marker in saveas=1 in original=0; sci-type=sent cmd=41008 posted dialog=00000000000101c2 edit=00000000000101ca dialog-file=sent
WCOS-WINE: CHECK notepadpp-close PASS (3s) - WM_CLOSE rc=0, process exited
WCOS-WINE: CHECK winscp-window PASS (3s) - wintext rc=0 arch=x86 title='Documents – WinSCP' class='TScpCommanderForm'; windows: hwnd=00000000000100c2 owner=0000000000000000 title=Documents – WinSCP;hwnd=000000000001008e owner=0000000000000000 title=;; app output tail:
WCOS-WINE: CHECK winscp-close PASS (5s) - exit-path=dialog-then-wm_close; steps: dialog-close(rc=0) wm_close(rc=0); close-retry=0; WinSCP process exited without a kill
WCOS-WINE: CHECK sumatrapdf-open-close PASS (1s) - generated test PDF 593 bytes; wintext rc=0 title-ok=1 class='SUMATRA_PDF_FRAME' title-path-prefix='' title='wcos-sumatra-test.pdf - SumatraPDF'; close rc=0 close-retry=0; SumatraPDF process exited without a kill
```

## Run 2 (`20261217-182007-minipc-kvm-b918`)

- Result: `pass`, exit `0`, `36.29s` (`wine-boot-test: 6 passed, 0 failed (37s)`)
- Wineboot: `WCOS-WINE: wineboot rc=0 (template copy, wine-10.0 (Debian 10.0~repack-6)) (0s)`
- Non-root: `PHASE1-NONROOT: uid 1001 PASS`
- Guest summary: `WCOS-WINE: summary 25 passed, 0 failed`
- Archived `boot.qemu.wine-7zip.log` sha256: `aed4191b26144100e6473c45f9a4cd8b7fd305f158b05fceaf53df67011d1e09`

```text
WCOS-WINE: CHECK disk-space PASS (0s) - 5484 MB free on /, need >= 1024 MB
WCOS-WINE: CHECK 7zr-add-extract-verify PASS (0s)
WCOS-WINE: CHECK 7za-x64-zip-add-extract-verify PASS (0s) - add rc=0 extract rc=0 verify rc=0; 7-Zip (a) 26.06 (x64) : Copyright (c) 1999-2026 Igor Pavlov : 2026-11-06
WCOS-WINE: CHECK 7z-x64-installed-add-extract-verify PASS (0s) - add rc=0 extract rc=0 verify rc=0; 7-Zip 26.06 (x64) : Copyright (c) 1999-2026 Igor Pavlov : 2026-11-06
WCOS-WINE: CHECK binfmt-wine-direct-exec PASS (0s) - ./7zr.exe l -> rc=0 via /usr/bin/wine
WCOS-WINE: CHECK binfmt-order-newest-wins PASS (0s) - with wine disabled, wcos-pe handler ran (rc=42)
WCOS-WINE: CHECK plink-version PASS (0s) - plink: Release 0.85
WCOS-WINE: CHECK psftp-version PASS (1s) - rc=0 arch=x64 version-ok=1; psftp: Release 0.85; output tail: Build platform: 64-bit x86 Windows|Compiler: clang 14.0.6 , emulating Visual Studio 2022 (17.2), _MSC_VER=1932, _MSC_FULL_VER=193231329|Source commit: a3cce3a48d4ab12e0fccb32998b9042d4f7c3ff1|
WCOS-WINE: CHECK winscp-console-help PASS (0s) - rc=0 arch=x86/x86 version-ok=1; WinSCP, Version 6.7.2 (Build 17955 2026-12-10); output tail:  /copyid              Installs your public key in a server's authorized_keys.| /info                Prints list of supported ciphers and algorithms.| /help                Prints this usage.|
WCOS-WINE: CHECK curl-version-and-file-download PASS (0s) - version rc=0 download rc=0 cmp=0; curl 8.24.0 (x86_64-w64-mingw32) libcurl/8.24.0 LibreSSL/4.4
WCOS-WINE: CHECK sqlite3-db-file PASS (0s) - rc=0 sum=6; db 8192 bytes
WCOS-WINE: CHECK nasm-assemble PASS (1s) - rc=0 bytes-ok=1; NASM version 3.02 compiled on Jun 28 202
WCOS-WINE: CHECK jq-add PASS (0s) - rc=0 result=6
WCOS-WINE: CHECK ripgrep-count PASS (0s) - rc=0 count=50000
WCOS-WINE: CHECK age-encrypt-decrypt-verify PASS (0s) - version rc=0 version-ok=1 (v1.4.0); arch=x64; identity rc=0; encrypt rc=0 header-ok=1 ciphertext-differs=1 (1250504 bytes); decrypt rc=0 cmp=0; sha256 plain=7f309c5d5ef13522 dec=7f309c5d5ef13522; output tail: age: warning: the encrypted file could be decrypted by a future quantum computer, see https://age-encryption.org/pq-warning|
WCOS-WINE: CHECK notepad-window-and-text PASS (1s) - wintext rc=0 title-ok=1 edit-text-ok=1
WCOS-WINE: CHECK notepad-close PASS (1s) - WM_CLOSE rc=0, process exited
WCOS-WINE: CHECK putty-config-window PASS (0s) - WINTEXT title=PuTTY Configuration
WCOS-WINE: CHECK notepadpp-window PASS (2s) - wintext rc=0 title-ok=1 class-ok=1 title-path-prefix='Z:\tmp\npp\' title-suffix=' [Administrator]'; 4 plugin DLLs in /opt/wcos/appdirs/notepadpp-x64/plugins
WCOS-WINE: CHECK notepadpp-scintilla-text PASS (2s) - sci_class=Scintilla sci_count=1 sci_hwnd=0000000000010124 sci_area=574816 sci_encoding=65001 scintilla_len_wm=84 scintilla_len_sci=84 ; got: Hello from Notepad++ under Wine on the WCOS kernel.\nSecond line of npp-hello.txt.\n
WCOS-WINE: CHECK notepadpp-save-as PASS (5s) - save-as; saveas file present; marker in saveas=1 in original=0; sci-type=sent cmd=41008 posted dialog=00000000000101c2 edit=00000000000101ca dialog-file=sent
WCOS-WINE: CHECK notepadpp-close PASS (3s) - WM_CLOSE rc=0, process exited
WCOS-WINE: CHECK winscp-window PASS (3s) - wintext rc=0 arch=x86 title='Documents – WinSCP' class='TScpCommanderForm'; windows: hwnd=00000000000100c2 owner=0000000000000000 title=Documents – WinSCP;hwnd=000000000001008e owner=0000000000000000 title=;; app output tail:
WCOS-WINE: CHECK winscp-close PASS (5s) - exit-path=dialog-then-wm_close; steps: dialog-close(rc=0) wm_close(rc=0); close-retry=0; WinSCP process exited without a kill
WCOS-WINE: CHECK sumatrapdf-open-close PASS (2s) - generated test PDF 593 bytes; wintext rc=0 title-ok=1 class='SUMATRA_PDF_FRAME' title-path-prefix='' title='wcos-sumatra-test.pdf - SumatraPDF'; close rc=0 close-retry=0; SumatraPDF process exited without a kill
```

## Run 3 (`20261217-182044-minipc-kvm-1955`)

- Result: `pass`, exit `0`, `35.81s` (`wine-boot-test: 6 passed, 0 failed (36s)`)
- Wineboot: `WCOS-WINE: wineboot rc=0 (template copy, wine-10.0 (Debian 10.0~repack-6)) (0s)`
- Non-root: `PHASE1-NONROOT: uid 1001 PASS`
- Guest summary: `WCOS-WINE: summary 25 passed, 0 failed`
- Archived `boot.qemu.wine-7zip.log` sha256: `3de20b6fe71fecee2eb9ad84cbb9c84c4e68d35e9cfb90be304ad7edac8d504a`

```text
WCOS-WINE: CHECK disk-space PASS (0s) - 5484 MB free on /, need >= 1024 MB
WCOS-WINE: CHECK 7zr-add-extract-verify PASS (0s)
WCOS-WINE: CHECK 7za-x64-zip-add-extract-verify PASS (0s) - add rc=0 extract rc=0 verify rc=0; 7-Zip (a) 26.06 (x64) : Copyright (c) 1999-2026 Igor Pavlov : 2026-11-06
WCOS-WINE: CHECK 7z-x64-installed-add-extract-verify PASS (1s) - add rc=0 extract rc=0 verify rc=0; 7-Zip 26.06 (x64) : Copyright (c) 1999-2026 Igor Pavlov : 2026-11-06
WCOS-WINE: CHECK binfmt-wine-direct-exec PASS (0s) - ./7zr.exe l -> rc=0 via /usr/bin/wine
WCOS-WINE: CHECK binfmt-order-newest-wins PASS (0s) - with wine disabled, wcos-pe handler ran (rc=42)
WCOS-WINE: CHECK plink-version PASS (0s) - plink: Release 0.85
WCOS-WINE: CHECK psftp-version PASS (0s) - rc=0 arch=x64 version-ok=1; psftp: Release 0.85; output tail: Build platform: 64-bit x86 Windows|Compiler: clang 14.0.6 , emulating Visual Studio 2022 (17.2), _MSC_VER=1932, _MSC_FULL_VER=193231329|Source commit: a3cce3a48d4ab12e0fccb32998b9042d4f7c3ff1|
WCOS-WINE: CHECK winscp-console-help PASS (0s) - rc=0 arch=x86/x86 version-ok=1; WinSCP, Version 6.7.2 (Build 17955 2026-12-10); output tail:  /copyid              Installs your public key in a server's authorized_keys.| /info                Prints list of supported ciphers and algorithms.| /help                Prints this usage.|
WCOS-WINE: CHECK curl-version-and-file-download PASS (1s) - version rc=0 download rc=0 cmp=0; curl 8.24.0 (x86_64-w64-mingw32) libcurl/8.24.0 LibreSSL/4.4
WCOS-WINE: CHECK sqlite3-db-file PASS (0s) - rc=0 sum=6; db 8192 bytes
WCOS-WINE: CHECK nasm-assemble PASS (0s) - rc=0 bytes-ok=1; NASM version 3.02 compiled on Jun 28 202
WCOS-WINE: CHECK jq-add PASS (0s) - rc=0 result=6
WCOS-WINE: CHECK ripgrep-count PASS (0s) - rc=0 count=50000
WCOS-WINE: CHECK age-encrypt-decrypt-verify PASS (0s) - version rc=0 version-ok=1 (v1.4.0); arch=x64; identity rc=0; encrypt rc=0 header-ok=1 ciphertext-differs=1 (1250504 bytes); decrypt rc=0 cmp=0; sha256 plain=7f309c5d5ef13522 dec=7f309c5d5ef13522; output tail: age: warning: the encrypted file could be decrypted by a future quantum computer, see https://age-encryption.org/pq-warning|
WCOS-WINE: CHECK notepad-window-and-text PASS (0s) - wintext rc=0 title-ok=1 edit-text-ok=1
WCOS-WINE: CHECK notepad-close PASS (1s) - WM_CLOSE rc=0, process exited
WCOS-WINE: CHECK putty-config-window PASS (0s) - WINTEXT title=PuTTY Configuration
WCOS-WINE: CHECK notepadpp-window PASS (1s) - wintext rc=0 title-ok=1 class-ok=1 title-path-prefix='Z:\tmp\npp\' title-suffix=' [Administrator]'; 4 plugin DLLs in /opt/wcos/appdirs/notepadpp-x64/plugins
WCOS-WINE: CHECK notepadpp-scintilla-text PASS (1s) - sci_class=Scintilla sci_count=1 sci_hwnd=0000000000010124 sci_area=574816 sci_encoding=65001 scintilla_len_wm=84 scintilla_len_sci=84 ; got: Hello from Notepad++ under Wine on the WCOS kernel.\nSecond line of npp-hello.txt.\n
WCOS-WINE: CHECK notepadpp-save-as PASS (5s) - save-as; saveas file present; marker in saveas=1 in original=0; sci-type=sent cmd=41008 posted dialog=00000000000101c2 edit=00000000000101ca dialog-file=sent
WCOS-WINE: CHECK notepadpp-close PASS (3s) - WM_CLOSE rc=0, process exited
WCOS-WINE: CHECK winscp-window PASS (3s) - wintext rc=0 arch=x86 title='Documents – WinSCP' class='TScpCommanderForm'; windows: hwnd=00000000000100c2 owner=0000000000000000 title=Documents – WinSCP;hwnd=000000000001008e owner=0000000000000000 title=;; app output tail:
WCOS-WINE: CHECK winscp-close PASS (5s) - exit-path=dialog-then-wm_close; steps: dialog-close(rc=0) wm_close(rc=0); close-retry=0; WinSCP process exited without a kill
WCOS-WINE: CHECK sumatrapdf-open-close PASS (1s) - generated test PDF 593 bytes; wintext rc=0 title-ok=1 class='SUMATRA_PDF_FRAME' title-path-prefix='' title='wcos-sumatra-test.pdf - SumatraPDF'; close rc=0 close-retry=0; SumatraPDF process exited without a kill
```
