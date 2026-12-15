# Wine bring-up on the WCOS kernel (QEMU)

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

CompatBot independently diagnosed fixes 1 and 2: [WINE_NTDLL_DIAGNOSIS.md](WINE_NTDLL_DIAGNOSIS.md).

| # | Symptom | Root cause | Fix |
|---|---|---|---|
| 1 | Every Wine command printed `wine: could not load ntdll.so: (null)`; wineboot rc=1 | The minimal rootfs had **no `mount` binary** (mmdebstrap `--variant=apt` omits util-linux `mount`), so the guest init could not mount `/proc`. Wine's loader needs `/proc/self/exe` etc. Also explains the empty memory figure in the first boots. | Added `mount,util-linux` to the package list. A `wcos.diag=1` boot then showed both the 32- and 64-bit loaders working. |
| 2 | wineboot rc=53, `wineserver: could not save registry branch to system.reg : No space left on device` (reported by TestBot too) | Image sized at rootfs×1.3+512 MB (3.2 GB, ~1 GB free); prefix creation with 32-bit and 64-bit system directories plus installs ran out of space | Image now = rootfs + 6 GiB headroom, sparse (8.2 GB apparent, ~2.2 GB on host disk). Guest prints `df -h` / `df -i` before tests. |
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

## Smoke test proposal (for TestBot, who owns `testing/smoke/suite.toml`)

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

Commit f4b505f. The rootfs was rebuilt with the unedited `build-rootfs.sh` (8 s, 8261 MB sparse, 2.2 GB on disk) and
`wine-boot-test.sh` ran once on the rebuilt 7.3.9-wcos kernel (4dfc4a0): **`wine-boot-test: 6 passed, 0 failed (154s)`**,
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
see the KernelBot ask in the CompatBot report (wcos-guest-init or /etc/binfmt.d).

### Corpus

`compat/apps/corpus.toml` pins 10 apps (URL + SHA-256, archive members pinned too). All 10 passed their check in the
21:37 run. `fetch-apps.sh` verifies everything and builds `wcos-wintext.exe` with mingw-w64.
`compat/apps/tests/test_corpus.py` checks the corpus offline (official hosts, pins, guest coverage, script syntax).
