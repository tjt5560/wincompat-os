# WCOS mini PC bundle and runner (Linux / WSL2)
<!-- SPDX-License-Identifier: MPL-2.0 -->

Transfer bundle and a bash runner so the WCOS boot test (`kernel/boot/boot-test.sh`) and the Wine
boot test (`kernel/boot/wine-boot-test.sh`) can run on the test mini PC (hostname `test-pc`) inside
**WSL2**, using Linux QEMU with KVM through nested virtualization, or TCG if KVM is not available.
The shared-box TCG path stays the reference.

> **ON HOLD: `run-wcos.ps1` and `setup-check.ps1` (Windows / WHPX).**
> Windows Smart App Control blocks QEMU for Windows (its unsigned DLLs), see
> docs/MINI_PC_TESTING.md (update 21:53). These two PowerShell scripts were written for that route
> and are **on hold and untested** (committed only so the work is not lost). They are not part of the bundle. Do not use
> them unless the coordinator revives the Windows route. The earlier stdout contract drafted for
> `run-wcos.ps1` is superseded by the `run-wcos.sh` contract below.

## Files

| File | Purpose |
|---|---|
| `make-bundle.sh` | builds `kernel/minipc/work/bundle/` (git-ignored) from `kernel/boot/work/` |
| `run-wcos.sh` | Linux/WSL2 runner: `--test boot\|wine`, `--accel auto\|kvm\|tcg` (default auto) |
| `.gitignore` | ignores `work/` (bundle, unpacked rootfs, logs in `work/results/`) |
| `run-wcos.ps1`, `setup-check.ps1` | ON HOLD (see above), untested, not in the bundle |

## Bundle contents (`kernel/minipc/work/bundle/`)

| File | What |
|---|---|
| `bzImage-wcos` | copy of the real kernel behind the `kernel/boot/work/bzImage-wcos` symlink |
| `initramfs.cpio.gz` | WCOS initramfs |
| `rootfs-wine.ext4.zst` | Debian + Wine rootfs, compressed with `zstd -T0 -10` (about 8.66 GB apparent, 2.3 GB allocated, about 550 MB compressed) |
| `results.tar` | blank 64 MiB results disk, as `wine-boot-test.sh` prepares before each run |
| `SHA256SUMS` | sums of the bundled files plus the unpacked `rootfs-wine.ext4` |
| `MANIFEST.txt` | kernel version and build, git HEAD, sizes, SHA-256, date |
| `run-wcos.sh`, `README.md` | runner and this file |

Total bundle size on disk: about 542 MB. No outer zip/tar is made, to avoid duplicating it on the
shared disk; copy the folder. zstd is used because it is fast and standard on Linux/WSL2
(`sudo apt-get install zstd qemu-system-x86` in the WSL2 distro if missing).

Build on the box:

    kernel/minipc/make-bundle.sh
    cd kernel/minipc/work/bundle && sha256sum -c SHA256SUMS --ignore-missing

`make-bundle.sh` fails if a boot artifact changes while it copies. It never runs QEMU.

## Copy to the mini PC and run (WSL2)

WSL2 is not set up on the mini PC yet, and whether nested KVM works there is unverified. Once WSL2
with a Linux distro exists, copy `kernel/minipc/work/bundle/` from the box into the WSL2 filesystem
(for example `~/wcos/bundle`, not `/mnt/c`, for speed), then in WSL2:

    cd ~/wcos/bundle
    sha256sum -c SHA256SUMS --ignore-missing
    ./run-wcos.sh --test boot
    ./run-wcos.sh --test wine
    # force software emulation:
    ./run-wcos.sh --test boot --accel tcg

For KVM, `/dev/kvm` must be readable and writable by the user (nested virtualization enabled for
WSL2; user in the `kvm` group). `--accel auto` picks kvm when that is true, otherwise tcg.
Logs go to `<bundle>/../results/` when the script runs from inside the bundle, or to
`kernel/minipc/work/results/` when run from the repo. Copy them back to the box under
`kernel/minipc/work/results/` (git-ignored) for smoke.py `--import-log`.

## What run-wcos.sh does

- Verifies `SHA256SUMS` (`sha256sum -c --ignore-missing`). For wine, unpacks
  `rootfs-wine.ext4.zst` with zstd if the unpacked image is missing, then checks the unpacked hash.
- Never writes into the bundle: for wine it copies the clean bundle `results.tar` to
  `<results>/wine-<stamp>.results.tar` for each run and gives QEMU that copy, so `SHA256SUMS` stays
  valid for the next run.
- Live log: if `/mnt/c/WCOS-VM/logs/live.log` (or `--live-log PATH`) already exists, appends
  `=== <test> start <ISO-8601 time> runner=minipc-<accel> ===` and tees the run output into it
  (append only; never creates, truncates or deletes it). `--live-log none` disables it.
- Refuses to start (exit 2) while another `qemu-system` process runs on the same host (decided
  from the output of `pgrep -a qemu-system`, not its exit code, because pgrep in WSL returned 0 with
  no output);
  `--wait-idle SEC` waits instead. It never kills other processes.
- Runs the same QEMU command lines as the box scripts: `-machine q35,accel=<kvm|tcg> -cpu max
  -smp 4 -nographic -no-reboot`; boot adds `-kernel bzImage-wcos -initrd initramfs.cpio.gz -append
  "console=ttyS0 panic=-1 loglevel=4"`; wine adds `-snapshot`, the rootfs virtio drive, the results
  virtio drive (`snapshot=off`) and the rootfs `-append`. Defaults: boot 512M / 300 s, wine 3G /
  3000 s. `-cpu max` is kept as on the box; with kvm, `--cpu host` is an option if needed.
- Checks the same markers:
  - boot: `WCOS-INIT: started on kernel`, `cpus <smp>` at end of line, `Hello from a Windows PE executable`, `hello_min.exe exit=42`, `WCOS-BOOT-OK`.
  - wine: extracts `results.tar` with tar into `wine-results-<stamp>/` and checks
    `WCOS-GUEST: kernel 7.3.9-wcos`, `WCOS-WINE: wine-10`, `WCOS-WINE: 7zr add rc=0`,
    `WCOS-WINE: 7zr extract rc=0`, `WCOS-WINE: 7zr checksum verify PASS`, `WCOS-WINE: done`.

## Output and log contract (for Testing / smoke.py --import-log)

All output goes to stdout and is tee'd into the saved log
(`<results>/<test>-<stamp>.log`, copied to `<test>-latest.log`). The log therefore contains:

1. `run-wcos: ...` diagnostic lines (hash results, QEMU command line, accelerator choice).
2. The guest serial console, unchanged, including `WCOS-INIT:`, `WCOS-BOOT-OK`, `WCOS-GUEST:`,
   `WCOS-WINE: ...` and the guest's `WCOS-WINE: summary N passed, M failed` line.
3. The host summary line: `boot-test: N passed, M failed` or
   `wine-boot-test: N passed, M failed (Ss)`.
4. As the **last non-empty line**:

       WCOS-RUN: test=<boot|wine> accel=<kvm|tcg> exit=<code> secs=<n>

`secs` is the QEMU run time only, in whole seconds, excluding SHA-256 verification and rootfs
unpacking. The log is plain text (the guest serial stream contains CR and terminal escape
sequences, as the box logs do; smoke.py treats CRLF as LF).

Exit codes (also in `exit=`):

| Code | Meaning |
|---|---|
| 0 | pass: all markers found, no timeout |
| 1 | marker check failed |
| 2 | setup error: bad arguments, bundle or QEMU missing, SHA-256 mismatch, rootfs missing, another QEMU running, `--accel kvm` without usable /dev/kvm |
| 3 | QEMU timed out and was killed |
| 4 | QEMU itself failed (could not start or accelerator failed) and produced no guest output |

Argument errors found before the log exists (missing or invalid `--test`, unknown option) exit 2,
print to stderr and have no `WCOS-RUN` line. `--help` exits 0.

## Caveats

- KVM timings on the mini PC are not comparable with TCG timings on the box; label them separately
  (Testing's `--runner` labels, commit d214970).
- The trailer says `accel=kvm` or `accel=tcg`. The smoke importer accepts extra keys and known
  accelerator names include kvm (LABEL_ACCELS in smoke.py), but this was not tested with an import.
- `-snapshot` puts QEMU's temporary overlay in `$TMPDIR` (usually `/tmp`).
- Nested KVM in WSL2 on this PC is unverified.
