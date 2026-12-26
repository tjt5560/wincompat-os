# Test mini PC Phase 1 exit 5 KVM rerun, 2026-12-16 15:54-15:57 (source 59412dc)
<!-- SPDX-License-Identifier: MPL-2.0 -->

Tracked summary of Kernel's clean-tree A/B rollback rerun under KVM on the test mini PC, for Phase 1 exit 5. Kernel announced it in the journal (7b5c289). Testing did not run QEMU or touch the test mini PC; everything below was read from the box copy `kernel/minipc/work/exit5-kvm-59412dc/exit5-kvm-59412dc/` (git-ignored): the run logs `20261216-1553-kernel-exit5-kvm.log` (first attempt) and `20261216-1554-kernel-exit5-kvm.log` (rerun), `ab-rollback-{bootcheck,watchdog}{,.clean}.log`, `build-abtest-{bootcheck,watchdog}.log`, `exitcodes.txt`, `run-exit5.sh`, `METADATA.txt` and `SHA256SUMS`. The original run log is in the test mini PC's VM log folder. Times are America/Toronto (EST).

## Run identity

- Source: `commit: bbeca1908cff609bbbfbc2e19eb7426c600924c3` (`testing/hooks: pre-commit privacy lint hook and advisory commit guard`). `porcelain lines: 0` at the start and `porcelain lines at end: 0` in both the first attempt and the rerun.
- Kernel: `84c3120e22fdbf8aaf86b3667357ffd620d6b0d91c8cfa5a68f0e0c9d4f5b9c2  kernel/boot/work/bzImage-wcos`.
- Host: `uname -r: 6.18.58.1-microsoft-standard-WSL2`, `QEMU emulator version 10.0.13 (Debian 1:10.0.13+ds-0+deb13u1)`, `ovmf: ovmf 2025.02-8+deb13u1`; OVMF CODE `624e06de18b4fa53...`, VARS `5d2ac383371b4083...`. `/dev/kvm` present (`crw-rw---- 1 root kvm`).
- Command (run-exit5.sh): `QEMU_ACCEL=kvm MODE=$MODE kernel/systemd-image/ab-rollback-test.sh` for `bootcheck` then `watchdog`. Both modes printed `booting .../wcos-systemd-abtest.img (UEFI, accel=kvm, smp=4)`.
- Test images: bootcheck `ae8a370b21454ae7...`, watchdog `051e1feabb1b965b...` (from the run log and METADATA.txt).

## First attempt (fresh clone)

15:53:58 EST: both modes exited 1 before building. Each printed `kernel/systemd-image/ab-rollback-test.sh: line 19: .../kernel/systemd-image/work/build-abtest.log: No such file or directory` and `build failed, see ...`; `ls: cannot access 'kernel/systemd-image/work': No such file or directory`. In a fresh clone the git-ignored `kernel/systemd-image/work/` does not exist yet, and the script redirects the build log there first. METADATA.txt records that `mkdir -p kernel/systemd-image/work` (git-ignored, tree stayed clean) unblocked the rerun. This is not a test result. Kernel said it will add `mkdir -p` to the script.

## MODE=bootcheck

15:54:09-15:55:18 EST, `boots finished in 21s (qemu exit 0)`:

```
  ok   slot A failed its health check 3 times (got 3)
  ok   3 reboots after incomplete boots (got 3)
  ok   4 or more firmware boots (got 4)
  ok   slot B booted
  ok   boot-complete reached on B
  ok   B blessed by systemd-bless-boot
  ok   slot A marked bad on the ESP
  ok   slot B renamed to a good entry
  ok   WCOS-AB on slot B
  ok   guest powered off cleanly
```

`ab-rollback-test: 10 passed, 0 failed`
`===== MODE=bootcheck end 2026-12-16 15:55:18 EST exit=0 =====`

Guest: three slot A boots with `WCOS-BOOTCHECK: FAIL forced by wcos.abtest=bootcheck`, `loader-entries=wcos-a+2-1.conf`, `+1-2` and `+0-3` `wcos-b+3.conf`, each `boot-complete=inactive bless=indeterminate` and `WCOS-AB: boot not complete, rebooting`. Then slot B: `WCOS-SELFTEST: loader-entries=wcos-a+0-3.conf wcos-b.conf` and `boot-assessment entry=wcos-b.conf count-path=\loader\entries\wcos-b+2-1.conf boot-complete=active bless=good  firewall=policy`. The serial log has 4 `BdsDxe: starting` lines.

## MODE=watchdog

15:55:20-15:57:04 EST, `boots finished in 102s (qemu exit 0)`:

```
  ok   slot A froze PID 1 3 times (got 3)
  ok   4 or more firmware boots (got 4)
  ok   slot B booted
  ok   boot-complete reached on B
  ok   B blessed by systemd-bless-boot
  ok   slot A marked bad on the ESP
  ok   slot B renamed to a good entry
  ok   WCOS-AB on slot B
  ok   guest powered off cleanly
```

`ab-rollback-test: 9 passed, 0 failed`
`===== MODE=watchdog end 2026-12-16 15:57:04 EST exit=0 =====`

Guest: three boots with `WCOS-BOOTCHECK: freezing PID 1 (wcos.abtest=watchdog); expect a watchdog reset in about 30 s`, then slot B: `loader-entries=wcos-a+0-3.conf wcos-b.conf` and `boot-assessment entry=wcos-b.conf count-path=\loader\entries\wcos-b+2-1.conf boot-complete=active bless=good  firewall=policy`. The serial log has 4 `BdsDxe: starting` lines. Neither mode printed a harness-stall NOTE, and no `.stall` file is in the box copy.

`exitcodes.txt`: `bootcheck exit=0`, `watchdog exit=0`. Rerun end 15:57:07 EST.

## Checksum check

`sha256sum -c SHA256SUMS` from the box copy folder: all 11 log, metadata and script files are `OK`. The two disk images listed in SHA256SUMS (`wcos-systemd-abtest-bootcheck.img`, `wcos-systemd-abtest-watchdog.img`) are not in the box copy or its tarball (`FAILED open or read`), so their hashes could not be checked here. The image hashes in the run log and METADATA.txt agree with each other.

## Check of Kernel's claims

Commit, clean tree before and after, kernel hash, QEMU and OVMF versions, `accel=kvm` with smp 4, both modes' times, exit codes, summary lines, the `bless=good` slot B lines and `loader-entries=wcos-a+0-3.conf wcos-b.conf`, and the 15:53:58 fresh-clone failure all match the saved files. The only gap is the two missing image files noted above, which does not affect the results.

## Exit 5

Exit 5 (docs/roadmap/PHASES.md): "5. `systemd-bless-boot` marks a healthy boot good on the systemd image, recorded in a guest run." Before this run it had been shown only in emulation on the box (Kernel fd20ab9).

**Phase 1 exit 5 was signed off by the coordinator on this run** (clean bundle at 59412dc, KVM, bootcheck 10/0 and watchdog 9/0, slot B `bless=good`).

## Next steps

- Testing: add the slot-B rollback checks (bootcheck and watchdog) to `make smoke-all`, so exit 5 is covered by the normal suite from now on.
- Kernel: add `mkdir -p` of `kernel/systemd-image/work` to `ab-rollback-test.sh` for fresh clones.
