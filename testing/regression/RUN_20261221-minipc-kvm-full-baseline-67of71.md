# Test PC full non-root KVM smoke baseline, 2026-12-21 (Dec 19 Wine image)
<!-- SPDX-License-Identifier: MPL-2.0 -->

**Baseline only, not the Phase 2 sign-off run.** The `wcos-systemd-wine.img` used here predates the security broker
installer fix. Sign-off needs the rebuilt image. Times are America/Toronto (EST).

Result: **67 passed, 1 failed, 3 skipped** (71 tests). The failure came from how the job folder was set up (see below).
Separately, the newer app set passed 44 of 44 checks in each of 3 boots, including both 32-bit DB Browser checks.

## Run identity

- Command, as non-root user `wcos` (uid 1000): `QEMU_ACCEL=kvm python3 testing/smoke/smoke.py --tags all --runner minipc-kvm --require-non-root`
- Run ID `20261221-223120-minipc-kvm-c453`, 22:31:20 to 22:42:15, commit `575814e`, clean tree, 12 CPUs.
- Logs are git-ignored, on the shared box under `testing/evidence/20261221-223120-minipc-kvm-c453/`.

| Input | SHA-256 (same before and after the run, except the overlay, hashed before only) |
|---|---|
| `wcos-systemd-wine.img` | `2334b266d23420f4f7fcc17137cd245003a5063a901872437745ec6ea180d5a1` |
| `wcos-systemd.img` | `41064f79abaca7d3a197839b827d76feb0b36a67cd4cf15d04eb00595a86374c` |
| `rootfs-wine.ext4` | `ccb315dcb23dc71553a4b99e0cdc7d91076f0cd8f6a10a94402eaec030bb5493` |
| `bzImage-wcos` | `84c3120e22fdbf8aaf86b3667357ffd620d6b0d91c8cfa5a68f0e0c9d4f5b9c2` |
| app overlay disk | `99f88718c4b7909528f02943356649d5b9cfe9461303dde3f0eca8b8c6370a61` |

## The failure and the skips

- `kernel.sysext.gpu-unit` failed: `CONFIG_DRM_SIMPLEDRM not found in linux-7.3.9 Kconfig`. The job folder had a
  `linux-7.3.9` directory holding only `.config`, and the test searches any directory of that name for Kconfig files.
  With that directory moved aside, the same test passed on the same machine (`20261222-001834-minipc-kvm-94c9`:
  `test_gpu_sysext: 7 passed, 0 failed`). In that rerun the Kconfig lookup itself does not happen. It does happen on
  the shared box, which has the full source, and passes there (`20261222-001827-box-a185`).
- Skipped: `shell.mockup.render` (Playwright not installed), `testing.fuzz-tools.python` (no fuzz virtualenv),
  `kernel.baseline.report-check` (no local measurement file).

## DB Browser for SQLite under KVM

The suite's own `boot.qemu.wine-7zip` test boots `rootfs-wine.ext4`, which has only the older app set (`25 passed, 0 failed`)
and no DB Browser. So these checks ran separately after the suite: same root filesystem and kernel, plus Compat's
read-only overlay disk with the newer apps and test script (not yet committed), 4 CPUs, 2 GB, KVM, 3 boots in a row.
The same overlay under software emulation on the shared box gave 42 passed, 2 failed, both of them DB Browser checks.
Three clean boots do not prove the crash can only happen under emulation.

| Boot | Guest summary | Log SHA-256 |
|---|---|---|
| 1 | `WCOS-WINE: summary 44 passed, 0 failed` | `7f80d4288ce64e0bcc0a0450744a61146921a4f02a4530d214adc495c9eb2eb2` |
| 2 | `WCOS-WINE: summary 44 passed, 0 failed` | `4cdd035a1a7ee733316ddac63a0999e9e82e7727d4abdc53c522e05cb475d18b` |
| 3 | `WCOS-WINE: summary 44 passed, 0 failed` | `564b42ab88fec4f271c7252e02497ac4ee345cedb41e2e305b655965d85dd88c` |

```text
boot 1: WCOS-WINE: CHECK sqlitebrowser-x86-window PASS (2s) - DB Browser for SQLite (x86 Qt5) opened sample.db: class='Qt5152QWindowIcon' title='DB Browser for SQLite - Z:\tmp\db4s\sample.db' dlg-rc=0
boot 1: WCOS-WINE: CHECK sqlitebrowser-x86-close PASS (0s) - close rc=0 close-retry=0; DB Browser for SQLite (x86) exited without a kill
boot 2: WCOS-WINE: CHECK sqlitebrowser-x86-window PASS (1s) - DB Browser for SQLite (x86 Qt5) opened sample.db: class='Qt5152QWindowIcon' title='DB Browser for SQLite - Z:\tmp\db4s\sample.db' dlg-rc=0
boot 2: WCOS-WINE: CHECK sqlitebrowser-x86-close PASS (1s) - close rc=0 close-retry=0; DB Browser for SQLite (x86) exited without a kill
boot 3: WCOS-WINE: CHECK sqlitebrowser-x86-window PASS (2s) - DB Browser for SQLite (x86 Qt5) opened sample.db: class='Qt5152QWindowIcon' title='DB Browser for SQLite - Z:\tmp\db4s\sample.db' dlg-rc=0
boot 3: WCOS-WINE: CHECK sqlitebrowser-x86-close PASS (0s) - close rc=0 close-retry=0; DB Browser for SQLite (x86) exited without a kill
```

## Suite output

```text
PASS  peloader.unit+asan+cli                  4.48s
PASS  peloader.run.hello_min                  0.00s
PASS  peloader.run.hello_min.relocated        0.00s
PASS  peloader.run.msgbox                     0.00s
PASS  peloader.coverage.hello_crt             0.00s
SKIP  shell.mockup.render                     0.05s  SKIP: shell mockup render: Playwright for Python is not installed
PASS  kernel.config.fragment                  0.08s
PASS  boot.qemu.distro-kernel                 2.12s
PASS  boot.qemu.wcos-kernel                   1.72s
PASS  security.scanner-proto                 98.93s
PASS  peloader.fuzz.asan-ubsan                1.09s
PASS  boot.qemu.wine-7zip                    36.39s
PASS  testing.ci.unit                        23.97s
PASS  testing.tsan                            1.96s
PASS  testing.change-gate.head~1              0.03s
PASS  peloader.fuzz.libfuzzer                11.91s
SKIP  testing.fuzz-tools.python               0.01s  SKIP: python-fuzz: .venv-fuzz not found (run 'make fuzz-tools')
PASS  compat.corpus                           0.24s
PASS  compat.wintext-repro                    1.00s
PASS  compat.launcher-unit                   12.20s
PASS  compat.launcher-scan-step               1.14s
PASS  compat.launcher-scan-step-dbus          3.32s
PASS  compat.launcher-launch-scan             4.43s
PASS  compat.launcher-notready               10.94s
PASS  compat.compat-center                    0.20s
PASS  compat.wayland-readiness                0.08s
PASS  kernel.minipc.run-wcos-unit             5.27s
PASS  kernel.initramfs.no-stale-ko            0.06s
PASS  kernel.boot.console-check               0.04s
PASS  kernel.boot.initrd-line                 0.04s
PASS  kernel.boot.wine-prefix-template        0.07s
PASS  kernel.systemd-image.nonroot-prebuilt    0.13s
PASS  kernel.preview.package-vm               1.44s
PASS  kernel.preview.gpu-sysext-unit          1.16s
PASS  testing.preview.image-contents-unit     0.68s
PASS  testing.preview.broker-install          1.03s
PASS  kernel.baseline.hardware                0.07s
PASS  kernel.systemd-image.wine-image-unit    0.04s
PASS  kernel.systemd-image.wine-prefix-template    0.02s
PASS  security.firewall-guest-build           2.34s
PASS  boot.qemu.systemd-image                 5.61s
PASS  boot.qemu.slot3-security               55.28s
PASS  boot.qemu.slot3-security.kvm           24.89s
PASS  boot.qemu.pstore                       13.64s
PASS  boot.qemu.fwcheck                      27.32s
PASS  repo.privacy-lint                       1.49s
PASS  phase1.nonroot                          0.01s
PASS  phase1.launcher-scopes                 13.25s
PASS  phase1.boot-firewall                   35.33s
PASS  kernel.ab-rollback.bootcheck           20.47s
PASS  kernel.ab-rollback.watchdog           101.74s
PASS  boot.qemu.launch-scan.standin          10.39s
PASS  boot.qemu.launch-scan.7zip             11.48s
PASS  testing.rust-check                     19.19s
PASS  testing.rust-fuzz.libfuzzer            43.84s
PASS  security.rust-verifier.parity           8.23s
PASS  kernel.systemd-image.power-loss-unit    0.19s
PASS  boot.qemu.power-loss                    8.40s
PASS  kernel.systemd-image.service-supervision-unit    0.21s
PASS  boot.qemu.service-supervision           9.79s
PASS  kernel.systemd-image.virtio-gpu-unit    0.20s
PASS  boot.qemu.virtio-gpu                    5.58s
PASS  kernel.systemd-image.hwcheck-unit       0.37s
PASS  boot.qemu.hwcheck                       5.55s
FAIL  kernel.sysext.gpu-unit                  0.39s  exit 1 != 0; missing output ' passed, 0 failed'; forbidden output 'FAILED'; forbidden output 'Traceback'
PASS  kernel.config.check-verity-sig-unit     0.37s
PASS  kernel.boot.build-kernel-unit           0.18s
PASS  kernel.systemd-image.build-image-sysext-unit    0.44s
PASS  testing.smoke.trend-report              2.01s
SKIP  kernel.baseline.report-check            0.00s  SKIP: kernel/baseline/work/baseline-box-guest-meminfo.json missing (git-ignored measurement)
PASS  testing.smoke.suite-lint                0.05s
smoke: 67 passed, 1 failed, 3 skipped  -> testing/results/20261221-223120-minipc-kvm-c453  [runner minipc-kvm, accel kvm]
```
