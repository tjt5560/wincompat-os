# Wine bring-up on the WCOS kernel (QEMU)
<!-- SPDX-License-Identifier: MPL-2.0 -->

Status: **working**, Dec 14, 2026, 21:08 America/Toronto. Real Windows applications run under Wine
on our own **Linux 7.3.9-wcos** kernel inside QEMU (TCG software emulation, no KVM): the 32-bit
7-Zip console build compresses and extracts files with matching SHA-256 sums, the official 7-Zip x64
installer installs silently, the installed 64-bit 7z.exe tests the archive, Wine's cmd and reg work,
and notepad and winemine render under Xvfb (screenshots below).

## How it works

| Piece | File | What it does |
|---|---|---|
| App corpus | `compat/apps/corpus.toml` | Official download URLs pinned by SHA-256 (7-Zip 26.06 `7zr.exe`, `7z2606-x64.exe`). Binaries are never committed. |
| Fetcher | `compat/apps/fetch-apps.sh` | Downloads into `kernel/boot/work/apps/` and verifies the hashes (fails on mismatch). |
| Root filesystem | `kernel/boot/build-rootfs.sh` | `mmdebstrap` Debian trixie, amd64 + i386 multiarch, packages `mount util-linux wine wine64 wine32:i386 xvfb x11-apps x11-utils netpbm …` (no recommends). Copies apps + guest scripts, builds a **sparse ext4 image** `kernel/boot/work/rootfs-wine.ext4` = rootfs size + 6 GiB headroom (`ROOTFS_HEADROOM_MB`). ~45 s cold, ~8 s rebuild. |
| Guest PID 1 | `kernel/boot/guest/wcos-guest-init` | Mounts proc/sys/dev/devpts/shm/tmp, prints `WCOS-GUEST:` markers, runs the tests (or `wcos-diag.sh` when the kernel command line has `wcos.diag=1`), writes `/results` as a tar stream to the second virtio disk, powers off via sysrq. |
| Tests | `kernel/boot/guest/wcos-wine-tests.sh` | Every step prints a `WCOS-WINE:` line with its result and wall time. |
| Runner | `kernel/boot/wine-boot-test.sh` | QEMU q35, `-cpu max -smp 4 -m 3G`, rootfs on virtio-blk with `-snapshot` (each run starts clean), results disk unpacked to `kernel/boot/work/wine-results/`, asserts 6 markers. Env: `QEMU_TIMEOUT` (default 3000 s), `QEMU_MEM`, `QEMU_SMP`, `QEMU_CPU`, `WCOS_APPEND`. |

No kernel config change was needed: virtio-blk, ext4, devtmpfs, ntsync, IA32 emulation and
binfmt_misc were already in `kernel/config/wcos.config`.

Reproduce:

```sh
kernel/boot/build-kernel.sh        # if kernel/boot/work/bzImage-wcos is missing (~4 min)
kernel/boot/build-rootfs.sh        # needs sudo (mmdebstrap --mode=root)
kernel/boot/wine-boot-test.sh      # ~2 min under TCG
```

## Result of the passing run (exact guest console output)

Host: Debian 13 box, 8 vCPU, no `/dev/kvm`. Guest: 4 vCPU, 3 GB, TCG. Total QEMU wall time **107 s**.

```text
WCOS-GUEST: kernel 7.3.9-wcos, 4 cpus, 2913 MB
WCOS-GUEST: /dev/ntsync present
WCOS-WINE: wine-10.0 (Debian 10.0~repack-6)
  | df: Filesystem      Size  Used Avail Use% Mounted on
  | df: /dev/root       7.9G  2.1G  5.4G  28% /
  | df: tmpfs           1.5G     0  1.5G   0% /tmp
  | df: tmpfs           1.5G     0  1.5G   0% /dev/shm
  | df -i: Filesystem     Inodes IUsed  IFree IUse% Mounted on
  | df -i: /dev/root      528320 17655 510665    4% /
WCOS-WINE: wineboot rc=0 (56s)
WCOS-WINE: 7zr add rc=0 (7s)
  |
  | Files read from disk: 3
  | Archive size: 3002814 bytes (2933 KiB)
  | Everything is Ok
  | archive size 3002814 bytes
WCOS-WINE: 7zr extract rc=0 (1s)
WCOS-WINE: 7zr checksum verify PASS
  | random.bin: OK
  | text.txt: OK
  | script.sh: OK
WCOS-WINE: 7z2606-x64 silent install rc=0 (6s)
WCOS-WINE: installed: 7-zip.chm 7-zip.dll 7-zip32.dll 7z.dll 7z.exe 7z.sfx 7zCon.sfx 7zFM.exe 7zG.exe History.txt Lang License.txt Uninstall.exe descript.ion readme.txt
WCOS-WINE: 7z.exe (x64) archive test rc=0 (4s)
  | Everything is Ok
  | Files: 3
  | Size:       4253865
WCOS-WINE: cmd /c ver -> Microsoft Windows 10.0.19043 (1s)
WCOS-WINE: reg query ->     Hello    REG_SZ    World (3s)
WCOS-WINE: notepad window "hello.txt - Notepad" (6s)
WCOS-WINE: screenshot notepad.png 5073 bytes
WCOS-WINE: winemine window "winemine.exe" (2s)
WCOS-WINE: screenshot desktop.png 9079 bytes
WCOS-WINE: done
WCOS-GUEST: results written to /dev/vdb
WCOS-GUEST: powering off
```

Host-side assertion summary: `wine-boot-test: 6 passed, 0 failed (107s)`.

7zr.exe banner from `7zr-add.log`: `7-Zip (r) 26.06 (x86) : Igor Pavlov : Public domain : 2026-11-06`.
The test data was 3 files (3 MB random, 1.2 MB text, the test script), 4,253,865 bytes in total.

Note on the `cmd /c ver` line: "Microsoft Windows 10.0.19043" is the version string Wine's own
cmd.exe reports for its default Windows-version setting; no Microsoft code is involved.

## Screenshots (Xvfb 1024×768 inside the guest, no window manager, so no title bars)

- `docs/compat/img/wine-notepad-on-wcos-kernel.png`: Wine notepad with a file opened from `Z:\tmp\hello.txt`
- `docs/compat/img/wine-notepad-winemine-on-wcos-kernel.png`: winemine on top of notepad

## Problems found and fixed (in order)

The compatibility layer independently diagnosed fixes 1 and 2: [WINE_NTDLL_DIAGNOSIS.md](WINE_NTDLL_DIAGNOSIS.md).

| # | Symptom | Root cause | Fix |
|---|---|---|---|
| 1 | Every Wine command printed `wine: could not load ntdll.so: (null)`; wineboot rc=1 | The minimal rootfs had **no `mount` binary** (mmdebstrap `--variant=apt` omits util-linux `mount`), so the guest init could not mount `/proc`. Wine's loader needs `/proc/self/exe` etc. Also explains the empty memory figure in the first boots. | Added `mount,util-linux` to the package list. A `wcos.diag=1` boot then showed both the 32- and 64-bit loaders working. |
| 2 | wineboot rc=53, `wineserver: could not save registry branch to system.reg : No space left on device` (also reported by the test suite) | Image sized at rootfs×1.3+512 MB (3.2 GB, ~1 GB free); prefix creation with 32-bit and 64-bit system directories plus installs ran out of space | Image now = rootfs + 6 GiB headroom, sparse (8.2 GB apparent, ~2.2 GB on host disk). Guest prints `df -h` / `df -i` before tests. |
| 3 | `error: XDG_RUNTIME_DIR is invalid or not set` from Wine | No session manager in the guest | Tests export `XDG_RUNTIME_DIR=/tmp/xdg` (mode 0700) |
| 4 | Kernel panic "Attempted to kill init" at the end of a run | No `poweroff` binary without systemd; PID 1 exited | Falls back to `echo o > /proc/sysrq-trigger` then sleeps |

Wrong turns, for the record: the first runs took 7+ minutes because the GUI step waited the full
timeout for windows that never appeared (Wine wasn't working at all). Once Wine worked, the whole run
takes ~2 minutes.

## Honest limits

- Wine here is **Debian's prebuilt Wine 10.0 package**, not a WCOS fork; this is a bring-up harness,
  not the M1 product layer.
- Wine is running in classic 32-bit + 64-bit mode (wine32:i386 multiarch), not WoW64 mode.
- **ntsync is not in use.** `/dev/ntsync` exists in the guest (CONFIG_NTSYNC=y), but the 21:37 run found 0 open
  `/dev/ntsync` fds in wineserver and in the Wine clients, and Debian's Wine 10.0 binaries contain no ntsync code. Upstream
  Wine added ntsync in 10.16 (Oct 2025, now in the Wine 11 stable line). Using it needs a newer Wine, not a kernel change.
- Headless X11 (Xvfb) only, no window manager, no Wayland driver, no input automation; GUI apps were
  shown to open and render, not to be used.
- TCG emulation: timings are ~10–50× slower than KVM or real hardware; wineboot (56 s) dominates.
- The rootfs build needs sudo; image lives in `kernel/boot/work/` (git-ignored).

## Smoke test proposal (for the test suite, which owns `testing/smoke/suite.toml`)

I did not edit `suite.toml`. Proposed entry:

```toml
[[test]]
name = "boot.qemu.wine-7zip"
cmd = "test -e kernel/boot/work/bzImage-wcos && kernel/boot/wine-boot-test.sh kernel/boot/work/bzImage-wcos"
requires = ["qemu-system-x86_64", "mmdebstrap", "sudo"]
expect_stdout = ["wine-boot-test: 6 passed, 0 failed", "7zr checksum verify PASS"]
tags = ["slow", "compat", "boot", "app-corpus"]
timeout = 1800
```

## Round 2 (Dec 14, 2026, 21:34-21:37 America/Toronto): per-app checks, binfmt_misc, 10-app corpus

Commit b4d1fa8. The rootfs was rebuilt with the unedited `build-rootfs.sh` (8 s, 8261 MB sparse, 2.2 GB on disk) and
`wine-boot-test.sh` ran once on the rebuilt 7.3.9-wcos kernel (fd19ecf): **`wine-boot-test: 6 passed, 0 failed (154s)`**,
and the guest printed **`WCOS-WINE: summary 15 passed, 0 failed`**. Log: `kernel/boot/work/boot-wine.log`.

| Check (guest marker `WCOS-WINE: CHECK ...`) | What it proves |
|---|---|
| disk-space | at least `wcos.minfree` MB (default 1024) free on /, else `FATAL low disk` and stop before wineboot |
| 7zr-add-extract-verify | 32-bit 7zr.exe 7z round trip, SHA-256 of all files match |
| 7za-x64-zip-add-extract-verify | 64-bit 7za.exe (from 7z2606-extra.7z) zip round trip, SHA-256 match |
| 7z-x64-installed-add-extract-verify | installed 64-bit 7z.exe 7z round trip, SHA-256 match (plus the existing `t`) |
| binfmt-wine-direct-exec | `./7zr.exe l ...` runs with no `wine` prefix through `:wine:M::MZ::/usr/bin/wine:` |
| binfmt-order-newest-wins | with the wine entry disabled, the older peloader-style `wcos-pe` MZ entry runs instead |
| plink-version, curl-version-and-file-download, sqlite3-db-file, nasm-assemble, jq-add, ripgrep-count | each console app does a real task with a checked result |
| notepad-window-and-text | `wcos-wintext.exe` (our helper, public Win32 API) finds "hello.txt - Notepad" and reads the Edit control text, which equals the file |
| notepad-close | WM_CLOSE closes Notepad and the process exits |
| putty-config-window | "PuTTY Configuration" window (class PuTTYConfigBox) appears and closes on WM_CLOSE |

### binfmt_misc: which handler wins

`fs/binfmt_misc.c` in 7.3.9 inserts each enabled entry at the **head** of the list (`hlist_add_head_rcu`) and
`search_binfmt_handler()` returns the **first** match, so for two MZ magic entries the **most recently registered** one
wins. The guest test registers the peloader-style entry first and Wine second, so Wine runs every PE. Disabling the
wine entry (`echo 0 > /proc/sys/fs/binfmt_misc/wine`) makes the wcos-pe entry run, which proves both coexist.
Policy: in images with Wine, register `wcos-pe` (if at all) before `wine`. The M0 initramfs has no Wine, so its
`wcos-pe` entry is the only one there. Today the test script does the registration. For permanent registration,
see the kernel-side request in the compatibility-layer report (wcos-guest-init or /etc/binfmt.d).

### Corpus

`compat/apps/corpus.toml` pins 10 apps (URL + SHA-256, archive members pinned too). All 10 passed their check in the
21:37 run. `fetch-apps.sh` verifies everything and builds `wcos-wintext.exe` with mingw-w64.
`compat/apps/tests/test_corpus.py` checks the corpus offline (official hosts, pins, guest coverage, script syntax).

## Round 3 (Dec 14, 2026, evening America/Toronto): Notepad++ prepared, not yet run in QEMU

No QEMU was used for this round. Wine is not installed on the box, so nothing here has been run under Wine yet.

### Pins (Notepad++ 8.9.9.1, released 2026-11-11 20:22 EST)

Source: https://notepad-plus-plus.org/downloads/v8.9.9.1/, which links to the GitHub release
`github.com/notepad-plus-plus/notepad-plus-plus/releases/download/v8.9.9.1/`. Licence: GPL-3.0-or-later.

| Item | SHA-256 |
|---|---|
| `npp.8.9.9.1.portable.x64.zip` (x64 portable) | `cbcefa34677e10fe6dd19802f7d6b3b9860cd6de62afeaae7680e09c51b47779` |
| x64 `notepad++.exe` | `5518ad65f576b993c48da1878bda83a62f7a101d246aefab472379ca8800390c` |
| `npp.8.9.9.1.portable.zip` (32-bit portable) | `7b48fceec762e80c2bc781a59739403f7af8b6136ed0ffc369a2680c535ab78a` |
| 32-bit `notepad++.exe` | `2565e422748177dc53a47b780c5c66c4cb6d4a7bbf893f28c17b171f23874af1` |

Both zip hashes match the official `npp.8.9.9.1.checksums.sha256`. That list and the x64 zip have detached
GPG signatures that verify as "Good signature" from "Notepad++ <don.h@free.fr>", key
`14BC E436 2749 B2B5 1F8C 7122 6C42 9F1D 8D84 F46E` (from https://notepad-plus-plus.org/gpg/nppGpgPub.asc).

Each portable zip unpacks to 221 files (x64: 27.7 MB, 32-bit: 26.6 MB). The per-file SHA-256 lists are committed
in `compat/apps/manifests/`. The four plugin DLLs are `plugins/Config/nppPluginList.dll`,
`plugins/NppConverter/NppConverter.dll`, `plugins/NppExport/NppExport.dll` and `plugins/mimeTools/mimeTools.dll`.
There is also `updater/GUP.exe`. **There is no SciLexer.dll, Scintilla.dll or Lexilla.dll**: in 8.9.9.1 the editor
component is linked into `notepad++.exe`. So the "ships its own DLLs" part is the plugin DLLs.

Layout: the whole folder goes to `/opt/wcos/appdirs/notepadpp-x64` (32-bit: `notepadpp-x86`), which Windows sees as
`Z:\opt\wcos\appdirs\notepadpp-x64`. The portable zip ships `doLocalConf.xml`, which makes Notepad++ keep its settings in the app folder (it would
have to be writable). `fetch-apps.sh` therefore removes it from the installed copy after verifying the folder
(`install_remove` in `corpus.toml`), so settings go to `%APPDATA%` in the Wine prefix and the folder can be
read-only (see `LAUNCHER.md`, section 13; not yet run under Wine).

`fetch-apps.sh` extracts each folder into `<cache>/appdirs/<install_dir>/` and checks every file against the
manifest, the `notepad++.exe` hash and the plugin count. The cache and apps dirs can be overridden with
`WCOS_APPS_CACHE` and `WCOS_APPS_DIR`.

### Static PE report (`wcos-peload --coverage --json`, host, no execution)

The "shim" column counts imports implemented by our 14-function M0 prototype. It does not measure Wine.

| File | Format | Imports | DLLs imported | M0 shim |
|---|---|---|---|---|
| x64 `notepad++.exe` | PE32+ | 633 | COMCTL32, SHLWAPI, SHELL32, dbghelp, VERSION, CRYPT32, WINTRUST, SensApi, WININET, IMM32, MSIMG32, UxTheme, dwmapi, KERNEL32, USER32, GDI32, COMDLG32, ADVAPI32, ole32, OLEAUT32, bcrypt (21) | 12 |
| x64 `plugins/Config/nppPluginList.dll` | PE32+ | 74 | KERNEL32 | 9 |
| x64 `plugins/NppConverter/NppConverter.dll` | PE32+ | 117 | SHLWAPI, KERNEL32, USER32 | 10 |
| x64 `plugins/NppExport/NppExport.dll` | PE32+ | 99 | KERNEL32, USER32, GDI32, COMDLG32, SHLWAPI | 9 |
| x64 `plugins/mimeTools/mimeTools.dll` | PE32+ | 82 | KERNEL32, USER32 | 9 |
| x64 `updater/GUP.exe` | PE32+ | 298 | IPHLPAPI, WS2_32, WLDAP32, CRYPT32, Secur32, COMCTL32, SHLWAPI, WINTRUST, SensApi, KERNEL32, USER32, GDI32, ADVAPI32, SHELL32, ole32, OLEAUT32, ncrypt (17) | 11 |
| 32-bit `notepad++.exe` | PE32 | 627 | same 21 DLLs as x64 | 12 |
| 32-bit plugins (4) | PE32 | 71 / 114 / 92 / 79 | same as the x64 plugins | 9 / 10 / 9 / 9 |
| 32-bit `updater/GUP.exe` | PE32 | 293 | same 17 DLLs as x64 | 11 |

The x64 `notepad++.exe` also has TLS, LoadConfig and Security (Authenticode) directories, and no delay-load imports.

### Guest checks (written, not run in QEMU)

`kernel/boot/guest/wcos-wine-tests.sh` section 8 runs only if `/opt/wcos/appdirs/notepadpp-x64/notepad++.exe` exists.

| Check | Passes when |
|---|---|
| `notepadpp-window` | `notepad++.exe -multiInst -nosession Z:\tmp\npp\npp-hello.txt` opens a window of class `Notepad++` titled `npp-hello.txt - Notepad++` |
| `notepadpp-scintilla-text` | `wcos-wintext` reads the Scintilla control with SCI_GETTEXTLENGTH/SCI_GETTEXT (2183/2182) and the text equals the file (CR removed, LF shown as `\n`) |
| `notepadpp-save-as` | after typing the marker `WCOS-SAVEAS-MARKER `, Ctrl+Alt+S (Save As), the typed path `Z:\tmp\npp\npp-saveas.txt` and Enter write a file containing the marker. If that file is missing, the check falls back to Ctrl+S and looks for the marker in the original file. The detail text says which path was used |
| `notepadpp-close` | after a Ctrl+S, WM_CLOSE closes the window and no `notepad++` process remains within 30 s |

If the folder is absent, all four print `WCOS-WINE: CHECK <name> SKIP - ...` and are not counted. The summary then
reads `WCOS-WINE: summary 15 passed, 0 failed, 4 skipped`, which still contains the substring that
`boot.qemu.wine-7zip` expects. Once the folder is present and all four pass, it becomes
`WCOS-WINE: summary 19 passed, 0 failed`.

Verified without QEMU: a host dry run with stub `wine`/`Xvfb` commands under dash. With the folder absent, it printed
the 4 SKIP lines and `, 4 skipped` after the summary. With the folder present, it ran all four checks, which failed
as expected because the stub does not run anything. `wcos-wintext` builds with mingw-w64 without warnings.

Not verified: everything under real Wine. That covers the window title format, whether SCI_GETTEXT works across
processes (Notepad++ may use Scintilla's direct-pointer interface, which does not work across processes), the
SendInput key sequences for Save As, and the close behaviour.


## Round 4 (Dec 15, 2026, America/Toronto): SumatraPDF pinned (02:14-02:16), then passed in the QEMU guest (02:24)

ADR 0006 (decision 6) lists "a simple browser or PDF reader if feasible" after Notepad++, 7-Zip, PuTTY and WinSCP.
SumatraPDF was picked: small (one 20 MB exe), portable, GPL, no installer, no browser engine. The first part of this round
(02:14-02:16) was host-only: pinning, static PE parse, offline tests, a stubbed dry run of the guest block. After Kernel rebuilt
rootfs-wine with SumatraPDF, one Compat QEMU slot (02:24:16-02:28:53, software emulation, tcg) ran the guest checks, and
`sumatrapdf-open-close` passed. See "Guest run" at the end of this round.

### Pin (SumatraPDF 3.6.1, released 2026-04-06 per the zip's file date and the vendor's version history)

| Item | Value |
|---|---|
| Official page | https://www.sumatrapdfreader.org/download-free-pdf-viewer (64-bit, "Portable (.zip)") |
| Pinned URL | `https://www.sumatrapdfreader.org/dl/rel/3.6.1/SumatraPDF-3.6.1-64.zip` (HTTP 307 to files.sumatrapdfreader.org, the vendor's own download host) |
| Zip SHA-256 | `98b33a518d42986856d225064b0cd2d3643ecf78cbf84ab873d26cc51877a544` (10,031,830 bytes) |
| Member | `SumatraPDF-3.6.1-64.exe`, SHA-256 `719f689b34f47be8ca105ce8484948474dafde0e106bab599e4a89326070c3d0` (20,292,984 bytes, PE32+ x64, GUI) |
| Installed as | `/opt/wcos/apps/SumatraPDF.exe` (flat, like the other single-exe apps; fetch-apps.sh writes it to `kernel/boot/work/apps/`) |
| License | GPL-3.0 (COPYING). The vendor's AUTHORS file says src/base and src/mui are BSD, and that MuPDF's AGPL-3.0 section 13 applies to the program as well. WCOS neither modifies nor links it; it is shipped as a pinned third-party binary under the corpus rules. |

The vendor publishes no checksum file, so the SHA-256 is a trust-on-first-use pin: two separate downloads from the official URL
gave the same bytes, over TLS. It is not a vendor-signed hash. The 32-bit zip URL for 3.6.1 returns 404 on the vendor host,
so the 64-bit build is the pinned one. The ARM64 and installer builds are not pinned.

### Why it should work, and what could still break

Static parse with `wcos-peload --coverage --json` (host, no execution): PE32+ x64 GUI, 13 imported DLLs (COMCTL32, UxTheme,
KERNEL32, USER32, GDI32, WINSPOOL, COMDLG32, ADVAPI32, SHELL32, ole32, OLEAUT32, dwmapi, CRYPT32), 595 imports and 139 delay-load
imports (gdiplus, MSIMG32, SHLWAPI, urlmon, UIAutomationCore, WININET), TLS present, 21,288 relocations. These are all DLLs
Wine ships; whether Wine's versions satisfy every function is exactly what the guest run decides. The guest run below shows
that the exe starts and opens a PDF under Wine 10.0 in the guest. The `wcos-peload` "implemented" counts (0 here) only say what WCOS's own loader implements, not what Wine does.
`PE_COVERAGE_REPORT.md` has since been regenerated (Dec 15, 2026, about 03:45 ET) and now includes SumatraPDF.exe.

Settings: portable mode writes `SumatraPDF-settings.txt` next to the exe, which is read-only and root-owned in the guest. The check
passes the documented `-appdata <dir>` option with a directory under /tmp, and pre-seeds `CheckForUpdates = false` there so the test
makes no update-check request (the guest has no network anyway). The docs also list a DisableCrashReports setting (newer docs, version not
confirmed for 3.6.1); it is not set, and the guest has no network.

### Guest check (written in this round, run in QEMU later the same night)

`kernel/boot/guest/wcos-wine-tests.sh`, section 10, after the WinSCP block. One counted check:

| Check | Passes when |
|---|---|
| `sumatrapdf-open-close` | as wcos-app, `SumatraPDF.exe -appdata Z:\tmp\sumatra\appdata Z:\tmp\sumatra\wcos-sumatra-test.pdf` opens the test PDF; `wcos-wintext` finds a visible top-level window titled `wcos-sumatra-test.pdf - SumatraPDF`; `sumatrapdf.png` is kept; WM_CLOSE (after waiting for the window to be enabled, re-sent once) ends the process within 15 s. Pass needs all three, and it is never a kill. |

The test PDF is generated by the script at test time (a 593-byte, one-page file with the text "WCOS PDF test page" and an exact xref
table, produced by `mkpdf()`). No PDF is committed and none comes from a third party. `test_corpus.py` runs `mkpdf()` under dash and
checks the header, the startxref pointer, all five object offsets, the stream length, and that poppler's `pdfinfo` reads one page
without warnings.

Expected detail line on a pass:
`WCOS-WINE: CHECK sumatrapdf-open-close PASS (<n>s) - generated test PDF 593 bytes; wintext rc=0 title-ok=1 class='<class>' title-path-prefix='' title='wcos-sumatra-test.pdf - SumatraPDF'; close rc=0 close-retry=<0|1>; SumatraPDF process exited without a kill`.
If the process stays up, the check fails with `process still running (killed afterwards ...)`, the window list, the app output tail and a
`sumatrapdf-close-final.png` screenshot. Without `SumatraPDF.exe` in the rootfs it prints `CHECK sumatrapdf-open-close SKIP` and is not counted.

Summary expectation: with Notepad++, psftp, WinSCP and SumatraPDF all present (19 + 4 + 1), `boot.qemu.wine-7zip`
should now see `WCOS-WINE: summary 24 passed, 0 failed` (was 23). Testing owns the expect in `testing/smoke/suite.toml`.

### Guest run (Dec 15, 2026, 02:24:16-02:28:53 America/Toronto, tcg)

One run, on one image: `kernel/boot/work/rootfs-wine.ext4`, SHA-256
`07526b5aea2ccf776ee0ad84093723e347040e8e32b3a87724e4b8f4ef380323` (built by Kernel from HEAD `6170e48`), under QEMU software
emulation (tcg, no KVM). Results: `testing/results/20261215-022416-box-fb69`. Guest console lines:

```
PHASE1-NONROOT: uid 1001 PASS
WCOS-WINE: CHECK winscp-close PASS (23s) - exit-path=dialog-then-wm_close; steps: dialog-close(rc=0) wm_close(rc=0); close-retry=0; WinSCP process exited without a kill
WCOS-WINE: CHECK sumatrapdf-open-close PASS (13s) - generated test PDF 593 bytes; wintext rc=0 title-ok=1 class='SUMATRA_PDF_FRAME' title-path-prefix='' title='wcos-sumatra-test.pdf - SumatraPDF'; close rc=0 close-retry=0; SumatraPDF process exited without a kill
WCOS-WINE: summary 24 passed, 0 failed
```

What this confirms: the 64-bit SumatraPDF 3.6.1 exe starts under Wine 10.0 in the guest and opens the generated PDF; the window
title is `wcos-sumatra-test.pdf - SumatraPDF` (`title-ok=1`), so the guessed `<file name> - SumatraPDF` format holds; the window
class is `SUMATRA_PDF_FRAME` (logged, not gated); the first WM_CLOSE ended the process (`close rc=0 close-retry=0`), with no
dialog in the way, and the process exited without a kill.

Limits: this is a single run on tcg. It has not been repeated, and it has not run under KVM. The smoke harness recorded FAIL for
this run only because its `boot.qemu.wine-7zip` expect still asked for `summary 23 passed, 0 failed` at the time; the guest
summary line itself is 24 passed, 0 failed. Testing owns that expect in `testing/smoke/suite.toml`.

Before the run, the host-only checks were: `dash -n` and `bash -n` on the script; a stubbed dry run of the block (fake `wine`, `wineserver`, `xwd`) in four
modes: pass (check PASS, 1 s), process that never exits (FAIL after 15 s, "still running"), wrong window title (FAIL, `title-ok=0`),
exe absent (SKIP, 0 counted); `test_corpus.py` including the end-to-end `fetch-apps.sh` run with the pinned zip in a scratch cache.

## Round 5 (Dec 16, 2026, 15:46-16:05 America/Toronto): age 1.4.0 pinned as the sixth corpus app and passed in the QEMU guest

- App: age 1.4.0, `age.exe` (x64 console), from the official release
  https://github.com/FiloSottile/age/releases/download/v1.4.0/age-v1.4.0-windows-amd64.zip. Zip SHA-256
  `127128b0b996b289f83515cf623665c720260cbfbb3546fbf5954e5f50b7b45f` matches the digest GitHub publishes for the asset;
  member `age/age.exe` SHA-256 `9524968f96e3295ff5366c722aa60270e6833f3e4f6886660558fba34fc377a7`.
- Why: it is a Go binary (go1.27.0, CGO_ENABLED=0), the first Go runtime in the corpus, and it has a scriptable
  encrypt/decrypt round trip. Licence BSD-3-Clause.
- Guest check `age-encrypt-decrypt-verify` in `kernel/boot/guest/wcos-wine-tests.sh`: version banner, a throwaway X25519
  identity made at test time, encrypt, decrypt, `cmp`. It prints SKIP when `age.exe` is not in the rootfs.
- Run: because the box has no sudo, a copy of rootfs-wine 07526b5a was modified with `debugfs -w` (age.exe added, guest
  script replaced). Copy SHA-256 `26a909d379b54d5fda375c3f81c1aa640a2fc5e0c66074b30fb3558a8c59b1b1`. tcg, 15:50-15:57 ET.
  Result: `WCOS-WINE: CHECK age-encrypt-decrypt-verify PASS (13s)`, `WCOS-WINE: summary 25 passed, 0 failed`.
  Details: [AGE_GUEST_RUN_20261216.md](AGE_GUEST_RUN_20261216.md).
- Not yet done: a rootfs built by `kernel/boot/build-rootfs.sh` that includes age.exe (needs sudo, Kernel-owned script;
  `fetch-apps.sh` already puts age.exe in `kernel/boot/work/apps/`, and `install-guest.sh` copies every `*.exe` there,
  so no script change should be needed). After that rebuild the summary is 25 passed, and Testing's
  `boot.qemu.wine-7zip` expect (`summary 24 passed, 0 failed`) needs updating.
