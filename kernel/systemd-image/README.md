# WCOS systemd UEFI guest image (kernel/systemd-image/)
<!-- SPDX-License-Identifier: MPL-2.0 -->

A systemd-based guest that boots **our own kernel** (`kernel/boot/work/bzImage-wcos`, Linux 7.3.9,
config committed in fd19ecf) the way M2 will boot: OVMF (UEFI) → systemd-boot → kernel (EFI stub,
no initramfs, no modules) → systemd as PID 1. It is the prerequisite from ADR-0004 and
ARCHITECTURE.md for supervision, the hardware watchdog, pstore and (later) A/B boot counting.

## Files
| File | What |
|---|---|
| `build-image.sh` | mmdebstrap (Debian trixie from deb.debian.org) + systemd, systemd-sysv, udev, systemd-boot-efi, dbus; GPT raw image `work/wcos-systemd.img` (1666 MB apparent, ~210 MB on disk): ESP (FAT32, 128 MB) + root ext4 (1.5 GB). Needs sudo. |
| `run-uefi-qemu.sh` | q35, TCG, `-cpu max`, `-smp ${QEMU_SMP:-4}`, `-m 2G`, OVMF_CODE_4M (read-only) + per-run OVMF_VARS copy, `-device i6300esb`, serial to `$QEMU_LOG`, `-nographic`, timeout (`QEMU_TIMEOUT`, 900 s). Every run uses a fresh qcow2 overlay in `work/run-*/`, so the base image is never modified. |
| `systemd-boot-test.sh` | Boots once and checks 13 markers; prints `systemd-boot-test: N passed, M failed`. Log: `$QEMU_LOG` (default `work/systemd-boot-test.log`, serialized with `flock` on `$LOG.lock`). |
| `pstore-test.sh` | Stretch: pstore round trip (sysrq-c panic → warm reboot in the same QEMU → `dmesg-ramoops` record found). Log: `$QEMU_LOG` (default `work/pstore-test.log`, serialized with `flock` on `$LOG.lock`). |
| `guest/` | `wcos-selftest` (+ `.service`), `wcos-heartbeat.service`, `10-wcos-watchdog.conf`; `wcos.slice`, `wcos-app.sysusers.conf` (uid/gid 1001), `wcos.tmpfiles.conf`; boot firewall `wcos-firewall.service` + `wcos-firewall-boot` + `firewall-last-resort.nft` + `network-pre.target` drop-in `10-wcos-firewall-required.network-pre.conf` + live check `wcos-fw-live`; boot assessment `wcos-boot-check` (+ `.service`). |
| `ab-rollback-test.sh` | A/B rollback test (`MODE=bootcheck` or `watchdog`): builds `work/wcos-systemd-abtest.img` and boots it with reboots in one QEMU; expects 3 failed tries on slot A, then slot B booted and blessed. **Written, not run yet.** |
| `host-watch.py` | started by `run-uefi-qemu.sh`: writes `<serial log>.host` if the host paused or its clock moved, or if the guest was silent for 15 s (QEMU's CPU use and thread states). Keep this file with the serial log when a boot stalls |
| `late-efi-test.sh` | the EFI partition appears late (130 s) or never: a healthy boot is still marked good in the first case; in the second, the health check passes and a separate `WCOS-EFI: ERROR` is logged. A third case stops QEMU for 95 s during the start; that boot must be marked good too. Three boots, not root |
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
  entry to `wcos-a.conf` (good). Just before that, `wcos-efi-ready` mounts `/efi`
  again and waits up to 300 s if a slow start gave up on it. If slot A uses up its tries (`wcos-a+0-3.conf`), systemd-boot sorts
  it last and boots slot B. Both slots share the one root partition (a second root does not fit
  the 3 GB image limit).
- Apps: `wcos.slice` (system manager), one `app-<id>.scope` per app directly below it; account
  `wcos-app` (uid/gid 1001, sysusers.d). Firewall: `wcos-firewall.service` before
  `network-pre.target` (Security's `wcos_fw` + policy; fallback, then last-resort inbound deny, then
  links down; `network-pre.target` Requires it, so any network manager waits for it; Debian's `nftables.service` is masked and the unit Conflicts= it). The live ruleset is checked with `nft -j list chain inet wcos_fw input` (hook input, priority 0, policy drop) by `wcos-fw-live`. Security's scan broker files are installed via
  `kernel/boot/install-security.sh` (broker unit bus-activated, not enabled). `set_status_gids.py` then writes the
  number of the `wcos-users` group to `status_gids` in `broker.json`, so that file differs from Security's copy on purpose.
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
    (`WCOS-SELFTEST: heartbeat restarted pid=A->B restarts=N->M in S.mmms restart_ms=<n> seen_ms=<n>`)
11. supervision timing (testing M1 criterion 13, "SIGKILL restores a supervised service within
    2 s"): `WCOS-SELFTEST: supervision heartbeat restart_ms=<n> limit_ms=2000 PASS`. The self-test
    polls every 0.1 s for up to 10 s. `restart_ms` is systemd's own `ExecMainStartTimestampMonotonic`
    of the new main process minus the kill time read from `/proc/uptime` just before the kill
    (centisecond resolution, rounded in the unfavourable direction), so polling latency is not
    counted. `seen_ms` is the wall-clock time from just before the kill until the poll saw the new
    PID (an upper bound, printed for reference). If systemd gives no plausible timestamp the gate
    falls back to `seen_ms`. `restart_ms > 2000` prints `... FAIL` and adds `heartbeat-restart-slow`
    to `WCOS-SYSTEMD-FAIL`; no restart within 10 s prints `restart_ms=none ... FAIL` and adds
    `heartbeat-not-restarted`. The guest shell is dash and Debian coreutils (fractional `sleep`,
    `date +%s%N`) are present; `test_gate.py` covers the pass, slow and no-restart paths offline.
12. `WCOS-SYSTEMD-OK`
13. the guest powered off cleanly

**Restart-delay budget for real services.** Recovery time is roughly `RestartSec` plus a few tens of
ms of systemd work, so a service can only meet the 2 s criterion if its `RestartSec` is well under
2 s. `wcos-heartbeat.service` uses `Restart=always RestartSec=1`. Services that must meet criterion 13
(for example the security broker, which currently has `Restart=on-failure` and `RestartSec=2s`, so
it would take over 2 s) need `RestartSec` of about 1 s or less, and `Restart=always` if a clean exit
must also come back. A service that is killed repeatedly is rate-limited by `StartLimitIntervalSec` /
`StartLimitBurst` (defaults: 5 starts in 10 s), which this test (one kill) does not reach.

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
- Installer allow-list gap: the desktop graphics packages in `DESKTOP_GFX_PKGS` (`build-image.sh`) are not in `installer/package_allowlist.toml`, because the installer only parses `PKGS=` and `WINE_PKGS=`. Add them when the installer work resumes.

## systemd security check (2026-12-21)
Both guest images (`wcos-systemd.img`, `wcos-systemd-wine.img`) contain Debian systemd
`257.13-1~deb13u1`, read from the package database inside each image. That was also the newest
version in trixie; trixie-security, trixie-updates and trixie-proposed-updates had none.

| Issue | In 257.13? | In our images |
|---|---|---|
| oomd process kill, CVE-2026-15059 | Yes; Debian lists trixie as vulnerable, no DSA planned | Not exposed: `systemd-oomd` is not installed |
| homed privilege escalation, CVE-2026-16742 | Yes; Debian lists trixie as vulnerable, no DSA planned | Not exposed: `systemd-homed` is not installed |
| machined process kill, CVE-2026-15060 | No; Debian lists trixie as not affected | `systemd-machined` is not installed |
| PID 1 / networkd stall by a local user, GHSA-3jgj-3phh-hx5j (low) | Yes: affects < 261, and the 257.13 source has no `ListUnitsByNames` limit | PID 1 is present; not tested in the guest |
| Memory growth from nested JSON, GHSA-5rm9-cc37-35gq (low) | Yes: affects >= 243, and the 257.13 parser has no stack limit | Shared systemd code is present; not tested in the guest |

Do not add `systemd-oomd`, `systemd-homed` or `systemd-container` to `PKGS` in `build-image.sh`
without repeating this check.

## Firewall unit and the self-test verdict
- `wcos-firewall.service` runs with `ProtectSystem=strict`, which makes `/var` and `/run` read-only.
  It therefore sets `ReadWritePaths=-/var/lib/wcos/fw -/run/wcos`: Security's `wcos_fw` writes its
  snapshots in `/var/lib/wcos/fw`, and `wcos-firewall-boot` writes `/run/wcos/firewall.state`.
  Both directories are created by `wcos.tmpfiles.conf`, and the unit runs after
  `systemd-tmpfiles-setup.service`. The `-` prefix means a missing directory does not stop the unit.
  Security's slot 3 boot found this bug: without these paths the policy apply failed with EROFS, no
  state file was written, and `wcos-boot-check` failed.
- `wcos-selftest` prints `WCOS-SYSTEMD-FAIL` instead of `WCOS-SYSTEMD-OK` when
  `wcos-boot-check.service` failed or the journal has a `WCOS-BOOTCHECK: FAIL` line, when
  `/run/wcos/firewall.state` is missing, when the live ruleset check (`rules-nft-j`) is not `ok`, or
  when `systemd-bless-boot status` is not `good`. The rollback-test image (`wcos.abtest=` on the
  kernel command line) keeps the old behaviour, because a failed boot check is expected there.

## Test-only guest-unit injection
Slot runs can add units and scripts to the guest for one boot without patching a copy of the image:
```sh
# DIR is laid out like the guest root
mkdir -p extra/usr/local/sbin extra/etc/systemd/system
cp mytest extra/usr/local/sbin/mytest && cp mytest.service extra/etc/systemd/system/
kernel/systemd-image/systemd-boot-test.sh --extra-units extra
kernel/systemd-image/run-uefi-qemu.sh --extra-units extra [image]    # or WCOS_EXTRA_UNITS=extra
```
- The harness packs DIR into a small ext4 disk in the run directory (`work/run-*/extra-units.img`,
  git-ignored, deleted with the run) with `mkfs.ext4 -d`, so no root is needed. It attaches the disk
  read-only as virtio-blk with serial `wcosextra`. The base image and its overlay are not modified.
- In the guest, `wcos-extra-units.service` (started early, before `sysinit.target`) does nothing
  unless a disk with serial `wcosextra` is present. When the disk is present, it mounts the disk read-only, copies
  the files onto `/` as root with their modes kept, runs `systemctl daemon-reload`, and starts each
  copied `*.service`, `*.socket`, `*.timer` or `*.path` with `--no-block`. Its messages are prefixed
  `WCOS-EXTRA:` on the serial console.
- Order extra units with their own `After=`/`Before=`. To capture results after the boot check and
  blessing, use `After=boot-complete.target systemd-bless-boot.service`. To finish before the
  self-test powers the guest off, add `Before=wcos-selftest.service`: the self-test then waits for
  the extra unit. An extra unit that runs long should not block `multi-user.target` unless that is
  intended.
- Without `--extra-units` no disk is attached, so the production boot is unchanged apart from the
  no-op helper.
- Not booted yet: the injection hook has only static and host-side tests so far.

## 0.1 status
Action 0.1 (docs/NEXT_ACTIONS.md) asks for a systemd-based UEFI (OVMF) QEMU guest image with
`-smp 4`, then one supervised-service kill/restart test: SIGKILL a supervised service, and it is
restarted within 2 s (testing M1 criterion 13).

| 0.1 part | Where it is implemented | Checked by |
|---|---|---|
| UEFI (OVMF) boot | `run-uefi-qemu.sh`: q35 with OVMF_CODE_4M (read-only) + per-run OVMF_VARS; ESP `/EFI/BOOT/BOOTX64.EFI` = systemd-boot | marker 1: `loader=systemd-boot 257.x` read from the EFI variable `LoaderInfo` |
| systemd as PID 1 | Debian trixie image from `build-image.sh` (systemd, systemd-sysv) | marker 3: `/proc/1/comm` = systemd |
| `-smp 4` | `run-uefi-qemu.sh`: `-smp ${QEMU_SMP:-4}` | marker 4: `nproc` = 4 |
| supervised service SIGKILLed | `guest/wcos-heartbeat.service` (`Restart=always`, `RestartSec=1`); `guest/wcos-selftest` sends `kill -9` to its MainPID | marker 10: new MainPID, NRestarts +1, unit active again |
| restarted within 2 s | `guest/wcos-selftest`: `restart_ms` = systemd's `ExecMainStartTimestampMonotonic` of the new main process minus `/proc/uptime` read just before the kill (gate 2000 ms); `seen_ms` (poll-observed, upper bound) is printed too | marker 11: `supervision heartbeat restart_ms=<n> limit_ms=2000 PASS` |

Verified on the shared box (TCG, no KVM), Dec 16, 2026, 4:04-4:05 PM ET, suite entry
`boot.qemu.systemd-image` run through the harness
(`python3 testing/smoke/smoke.py --tags slow --only boot.qemu.systemd-image`), three times:
- run 1, 4:04 PM ET, HEAD 53326a9: `restart_ms=1319 seen_ms=1716`, `supervision heartbeat restart_ms=1319 limit_ms=2000 PASS`, `systemd-boot-test: 13 passed, 0 failed`, harness PASS (26.40 s)
- run 2, 4:04 PM ET, HEAD ca55118: `restart_ms=1136 seen_ms=1336`, `supervision heartbeat restart_ms=1136 limit_ms=2000 PASS`, `systemd-boot-test: 13 passed, 0 failed`, harness PASS (18.94 s)
- run 3, 4:04 PM ET, HEAD ca55118: `restart_ms=1162 seen_ms=1353`, `supervision heartbeat restart_ms=1162 limit_ms=2000 PASS`, `systemd-boot-test: 13 passed, 0 failed`, harness PASS (20.63 s)

HEAD moved from 53326a9 to ca55118 during run 1 only by a journal commit; nothing under
`kernel/systemd-image/` changed. The harness recorded the tree as dirty from other teams'
uncommitted files (WORKBOARD, pc-runner queue, security scanner-proto); `kernel/systemd-image/`
had no uncommitted changes. Image: `work/wcos-systemd.img` built Dec 15, 10:40 AM ET, sha256
`574684c1...5027`; its `wcos-selftest` and `wcos-heartbeat.service` are byte-identical to `guest/`,
and the later `build-image.sh` commits only touch the opt-in `WCOS_WINE=1` variant, so it was not
rebuilt. Each run printed `loader=systemd-boot 257.13-1~deb13u1 entry=wcos-a.conf`, `pid1=systemd`,
`nproc=4`, `WCOS-BOOTCHECK: OK` and `WCOS-SYSTEMD-OK`.
Static checks (no QEMU): `test_bless.py` 41/0, `test_gate.py` 40/0, `test_units.py` 55/0 (one
skip: systemd-analyze verify needs a rootfs and sudo), `test_wine_image.py` 50/0 (image check skipped).

Limits: only `wcos-heartbeat.service` is killed here. Criterion 13 names each supervised service
(shell panel, settings, search, security broker and workers, firewall manager); those are covered
as they arrive (the security broker's restart is checked by `boot.qemu.slot3-security`). The kill
is `kill -9` from the self-test; the runs show the new PID and NRestarts +1, but systemd's own
"killed by signal" message is not printed at the default log level. Results are TCG only.

## Headless virtio-gpu / DRM / evdev probe (Phase 3 exit #1)
`virtio-gpu-test.sh` boots a throwaway `qcow2` overlay of `work/wcos-systemd.img`
with zero `sudo` under QEMU `-display none -vga none -device virtio-gpu-pci -device virtio-keyboard-pci -device virtio-tablet-pci`
and injects `wcos-graphics-probe.service` via `wcos-extra-units`. It verifies:
- `/dev/dri/card0` character device (major 226) bound to `virtio-pci`
- KMS connector probe (`echo detect > /sys/class/drm/card0-*/status`, needed when `CONFIG_DRM_FBDEV_EMULATION` is unset) reporting `status=connected` with non-empty modes (e.g. `card0-Virtual-1`, 26 modes, `1280x800`)
- `evdev` input nodes (`/dev/input/event*`, major 13) with QEMU Virtio input devices
- `/proc/config.gz` confirming `CONFIG_DRM=y`, `CONFIG_DRM_VIRTIO_GPU=y`, `CONFIG_DRM_VIRTIO_GPU_KMS=y`, `CONFIG_INPUT_EVDEV=y`, and `CONFIG_VIRTIO_INPUT=y`

Offline unit tests: `python3 kernel/systemd-image/tests/test_virtio_gpu.py`.

## Hardware preflight & GPU-tier classifier (`wcos-hwcheck.py`)
`wcos-hwcheck.py` inspects host or guest hardware and classifies every PCI display adapter against the GPU tiers in `docs/kernel/GPU_DRIVER_PACKAGING.md`:
- CPU baseline (`x86-64-v2` flags, `avx2`, `vmx`/`svm`)
- RAM and storage against `PHASES.md` targets (4 GiB RAM / 64 GiB storage; `--vm-mode` relaxes thresholds for the compact QEMU test image)
- Firmware mode (`uefi` vs `bios`) and UEFI `SecureBoot` EFI variable
- TPM2 (`/dev/tpmrm0` and `/sys/class/tpm/tpm*/tpm_version_major`)
- `evdev` input nodes (`/dev/input/event*`)
- PCI GPU vendor/device classification (`virtio-gpu` -> `virtual-kms`, `bochs` -> `virtual-basic`, Intel `i915`/`xe`, AMD `amdgpu`/`radeon`, NVIDIA Turing+ `nvidia-open-wcos`, Maxwell/Pascal/Volta `nvidia-580-wcos`, Fermi/Kepler & Tesla `Desktop-only` without `340.xx`, unknown -> `Unsupported`)

Supports human-readable output, `--json`, `--strict`, and `--sysfs`/`--proc`/`--dev` overrides for synthetic fixture testing.

- Offline unit tests: `python3 kernel/systemd-image/tests/test_wcos_hwcheck.py`
- Zero-`sudo` live QEMU check on `work/wcos-systemd.img`: `bash kernel/systemd-image/hwcheck-test.sh`
- Guest image wiring: `build-image.sh` installs `wcos-hwcheck.py` to `/usr/bin/wcos-hwcheck`, `guest/wcos-hwcheck-boot` to `/usr/libexec/wcos/wcos-hwcheck-boot`, and enables hardened `guest/wcos-hwcheck.service` (writes `/run/wcos/hwcheck.json` non-blockingly at boot).
