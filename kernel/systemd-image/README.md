# WCOS systemd UEFI guest image (kernel/systemd-image/)

A systemd-based guest that boots **our own kernel** (`kernel/boot/work/bzImage-wcos`, Linux 7.3.9,
config committed in fd19ecf) the way M2 will boot: OVMF (UEFI) → systemd-boot → kernel (EFI stub,
no initramfs, no modules) → systemd as PID 1. It is the prerequisite from ADR-0004 and
ARCHITECTURE.md for supervision, the hardware watchdog, pstore and (later) A/B boot counting.

## Files
| File | What |
|---|---|
| `build-image.sh` | mmdebstrap (Debian trixie from deb.debian.org) + systemd, systemd-sysv, udev, systemd-boot-efi, dbus; GPT raw image `work/wcos-systemd.img` (1666 MB apparent, ~210 MB on disk): ESP (FAT32, 128 MB) + root ext4 (1.5 GB). Needs sudo. |
| `run-uefi-qemu.sh` | q35, TCG, `-cpu max`, `-smp ${QEMU_SMP:-4}`, `-m 2G`, OVMF_CODE_4M (read-only) + per-run OVMF_VARS copy, `-device i6300esb`, serial to `$QEMU_LOG`, `-nographic`, timeout (`QEMU_TIMEOUT`, 900 s). Every run uses a fresh qcow2 overlay in `work/run-*/`, so the base image is never modified. |
| `systemd-boot-test.sh` | Boots once and checks 12 markers; prints `systemd-boot-test: N passed, M failed`. Log: `work/systemd-boot-test.log`. |
| `pstore-test.sh` | Stretch: pstore round trip (sysrq-c panic → warm reboot in the same QEMU → `dmesg-ramoops` record found). Log: `work/pstore-test.log`. |
| `guest/` | `wcos-selftest` (+ `.service`), `wcos-heartbeat.service`, `10-wcos-watchdog.conf`; `wcos.slice`, `wcos-app.sysusers.conf` (uid/gid 1001), `wcos.tmpfiles.conf`; boot firewall `wcos-firewall.service` + `wcos-firewall-boot` + `firewall-last-resort.nft` + `network-pre.target` drop-in `10-wcos-firewall-required.network-pre.conf` + live check `wcos-fw-live`; boot assessment `wcos-boot-check` (+ `.service`). |
| `ab-rollback-test.sh` | A/B rollback test (`MODE=bootcheck` or `watchdog`): builds `work/wcos-systemd-abtest.img` and boots it with reboots in one QEMU; expects 3 failed tries on slot A, then slot B booted and blessed. **Written, not run yet.** |
| `tests/test_units.py`, `tests/test_bless.py` | static checks (no QEMU): slice, account uid parity, firewall ordering and fail-closed paths, loader entries, bless wiring. |

## Usage
```sh
kernel/systemd-image/build-image.sh        # ~15 s with a warm apt cache (work/apt-cache)
kernel/systemd-image/systemd-boot-test.sh  # ~15 s boot under TCG on the shared box
kernel/systemd-image/pstore-test.sh        # ~40 s, two boots
```
`build-image.sh` reuses `work/rootfs` (marked `.complete`); `REBUILD_ROOTFS=1` reruns mmdebstrap.
Everything it writes is under `work/` (git-ignored); `work/` totals about 430 MB.

## Boot layout
- ESP: `/EFI/BOOT/BOOTX64.EFI` (systemd-boot, removable-media path, so empty OVMF vars boot it),
  two kernel slots `/EFI/wcos/bzImage-wcos-a` and `-b` (same kernel for now), `/loader/loader.conf`
  (`default wcos-*`, `timeout 0`), `/loader/entries/wcos-a+3.conf` (version 2) and `wcos-b+3.conf`
  (version 1), same `sort-key`, so slot A is the default.
- Both entries use **boot counting** (`+3` tries). systemd-boot renames the booted entry
  (`wcos-a+2-1.conf`, ...). `wcos-boot-check.service` is RequiredBy `boot-complete.target`
  (firewall unit active with a ruleset, `wcos.slice` active); when it passes,
  `systemd-bless-boot.service` (package `systemd-boot`, pulled in by its generator) renames the
  entry to `wcos-a.conf` (good). If slot A uses up its tries (`wcos-a+0-3.conf`), systemd-boot sorts
  it last and boots slot B. Both slots share the one root partition (a second root does not fit
  the 3 GB image limit).
- Apps: `wcos.slice` (system manager), one `app-<id>.scope` per app directly below it; account
  `wcos-app` (uid/gid 1001, sysusers.d). Firewall: `wcos-firewall.service` before
  `network-pre.target` (Security's `wcos_fw` + policy; fallback, then last-resort inbound deny, then
  links down; `network-pre.target` Requires it, so any network manager waits for it; Debian's `nftables.service` is masked and the unit Conflicts= it). The live ruleset is checked with `nft -j list chain inet wcos_fw input` (hook input, priority 0, policy drop) by `wcos-fw-live`. Security's scan broker files are installed via
  `kernel/boot/install-security.sh` (broker unit bus-activated, not enabled).
- Root partition: GPT type "Linux root (x86-64)", fixed PARTUUID `4f68bce3-0000-4000-8000-0000000000a1`,
  `root=PARTUUID=…`. ESP mounted at `/efi`.
- Cmdline: `console=ttyS0,115200 root=PARTUUID=… rootfstype=ext4 rw rootwait panic=5 loglevel=4
  memmap=1M$0x60000000 ramoops.mem_address=0x60000000 ramoops.mem_size=0x100000
  ramoops.record_size=0x20000 ramoops.ecc=1 pstore.backend=ramoops`.
  The ramoops region is 1 MiB at 1.5 GiB: inside q35's low RAM with `-m 2G`, away from OVMF's
  allocations near the top of low RAM. `pstore.backend=ramoops` keeps efi-pstore (also built in)
  from taking the single pstore backend slot.
- systemd: `RuntimeWatchdogSec=30s` on `/dev/watchdog0` (i6300esb), `RebootWatchdogSec=2min`.

## What the test verifies (from the serial log)
1. systemd-boot loaded the kernel (EFI variable `LoaderInfo` = `systemd-boot 257.x`, entry `wcos.conf`)
2. the kernel is ours (`uname -r` = 7.3.9-wcos)
3. PID 1 is systemd
4. `nproc` = 4
5. `multi-user.target` active
6. / 7. `/sys/kernel/security/lsm` contains `landlock` and `bpf`
8. `/sys/fs/pstore` mounted and ramoops registered as the pstore backend
9. `/dev/watchdog` + `/dev/watchdog0` exist and systemd's RuntimeWatchdog is 30 s
10. `kill -9` of wcos-heartbeat's MainPID → systemd restarts it with a new PID and NRestarts +1
11. `WCOS-SYSTEMD-OK`
12. the guest powered off cleanly

`pstore-test.sh` additionally verifies a sysrq-c panic is written to ramoops and found after
the warm reboot (systemd-pstore moves it to `/var/lib/systemd/pstore/dmesg-ramoops-0`; the test
checks the record contains "Kernel panic - not syncing: sysrq triggered crash").

## Not verified / known gaps
- A watchdog-triggered reset (PID 1 hang) is not tested; only that the device exists and systemd arms it.
- A/B rollback (`ab-rollback-test.sh`, both modes), the firewall unit order against
  `network-pre.target`, and blessing on a normal boot have not been booted yet.
- `/sys/class/watchdog/watchdog0/{identity,state,timeout}` are empty: `CONFIG_WATCHDOG_SYSFS` is not set.
- No Wine in this image, so no binfmt_misc registration for Wine here (the Wine rootfs is kernel/boot/).
- Runs without KVM (TCG); timings above are from the shared box.
