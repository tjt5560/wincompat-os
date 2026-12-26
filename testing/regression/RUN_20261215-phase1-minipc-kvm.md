# Phase 1 runs on the test mini PC under KVM, 2026-12-15 17:52-18:12 (source 549386a)
<!-- SPDX-License-Identifier: MPL-2.0 -->

Tracked summary of Kernel's Phase 1 runs on the test mini PC (runner label `minipc-kvm`, KVM). Source commit `549386a` (`SOURCE_COMMIT` in the bundle). Testing did not run QEMU or touch the test mini PC; everything below was read from the saved files on the shared box under `kernel/minipc/work/phase1/results/` (git-ignored): `kernel10-run1..10/`, `7zip3-run1..3/`, `smokeall/`, `smokeall-first-attempt-QEMU_ACCEL-kvm/` and `pc-logs/`. Times are America/Toronto (EST).

Artifacts checked by the setup step in every PC log: `bzImage-wcos 84c3120e`, `rootfs-wine.ext4 07526b5a`, `wcos-systemd.img 574684c1`; `checkout: 549386a (0 changed files)`. The suite file sha256 in each summary is `719a591ab61c...`.

## (A) `boot.qemu.wcos-kernel`, 10 runs

**First attempt, 17:53:12-17:53:18: 0/10.** PC log `pc-logs/20261215-1752-kernel-kernel10.log`, every run the same:
```
FAIL  boot.qemu.wcos-kernel                   0.05s  exit 1 != 0; missing output 'boot-test: 5 passed, 0 failed'; missing output 'via binfmt_misc'; missing output '/dev/ntsync present'; missing output 'initramfs.cpio.gz sha256 '
...
PHASE1-SUMMARY kernel10: 0/10 passed; failed runs: 1 2 3 4 5 6 7 8 9 10
```
Each run took 0.03-0.05 s, far too short for a boot. The per-run result folders of this attempt were **not kept**: the rerun reused the names `kernel10-run1..10`, and those folders now hold the passing rerun (run ids `20261215-175352-...` onwards). Only the PC log records the 0/10 attempt. That log does not print the underlying error, so the cause (Kernel: the `file` package missing in WSL, so no initramfs was built) is Kernel's account and cannot be confirmed from the saved files. The durations and the missing `initramfs.cpio.gz sha256` line fit "no boot was attempted", and nothing points to a WCOS flake.

**Rerun, 17:53:52-17:54:12: 10/10 PASS.** Kernel says it installed the missing tool and reran once.

| run | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 |
|---|---|---|---|---|---|---|---|---|---|---|
| seconds | 2.55 | 1.82 | 1.86 | 1.83 | 1.79 | 1.74 | 1.86 | 1.84 | 1.81 | 1.83 |

Every run: `boot-test: 5 passed, 0 failed`, exit 0, bzImage `84c3120e22fdbf8a...`. Boot time 1.74-2.55 s (Kernel said 1.7-2.6 s).

## (B) `boot.qemu.wine-7zip`, 3 runs, 18:02-18:04

| run | status | seconds | guest lines |
|---|---|---|---|
| 1 | pass | 47.82 | `WCOS-WINE: summary 24 passed, 0 failed`, `PHASE1-NONROOT: uid 1001 PASS`, `accel=kvm` |
| 2 | pass | 45.86 | same |
| 3 | pass | 45.48 | same |

3/3 PASS at 24/0, bzImage `84c3120e...`, rootfs `07526b5aea2ccf77...`.

## Exit 1

Coordinator decision: **Exit 1 is met.** The 0/10 attempt was a missing tool on the host, not a product failure. Both attempts and the fix are recorded above.

## (C) `make smoke-all` on the test mini PC

| attempt | time | command env | result |
|---|---|---|---|
| 1 | 17:54:34-18:00:36 | `WCOS_QEMU_ACCEL=kvm QEMU_ACCEL=kvm make smoke-all` | 30 passed, 5 failed, 1 skipped, 1 timed out (of 37) |
| 2 | 18:04:45-18:12:13 | `WCOS_RUNNER=minipc-kvm WCOS_QEMU_ACCEL=kvm make smoke-all` | 31 passed, 4 failed, 1 skipped, 1 timed out (of 37) |

The extra failure in attempt 1 is `boot.qemu.slot3-security`: `FAIL boot.qemu.slot3-security 25.48s missing output 'limit_ms=8000'; missing output 'virt=tcg'`. The exported `QEMU_ACCEL=kvm` leaked into this TCG entry (`boot.qemu.systemd-image` also booted with `accel=kvm` in attempt 1 and `accel=tcg` in attempt 2). In attempt 2 slot3 passed in 61.68 s with `virt=tcg`.

Attempt 2, not passing:

| entry | status | exact lines |
|---|---|---|
| `security.scanner-proto` | timeout, 120.02 s | `timeout after 120s; missing output 'security.scanner-proto smoke OK'; missing output 'WCOS_EICAR_Test_File'; missing output 'firewall_unit OK'; missing output 'dbus_broker OK'`. In the log: `FAIL: test_policy_enforced_by_dbus_daemon ... AssertionError: Exception not raised`, `Ran 27 tests in 3.451s / FAILED (failures=1)`, `FAIL: test_real_kernel_in_user_net_namespace`, `FAIL: test_generated_rulesets_pass_nft_check`, `Ran 95 tests ... FAILED (failures=2)`. `fuzz_manifest OK: seed 1214, 5398 inputs in 60.0 s`. |
| `security.firewall-guest-build` | fail | `FAIL nft -c rejects allow.nft: ... Error: Could not process rule: No such file or directory` / `socket cgroupv2 level 2 "system.slice/cron.service" ...` (6 such FAIL lines); `test_guest_build: 46 passed, 6 failed` |
| `peloader.fuzz.asan-ubsan` | fail, exit 2 | `src/loader.c:129:5: runtime error: null pointer passed as argument 1, which is declared to never be null`, `#0 ... in pe_load src/loader.c:129`, `#1 ... in LLVMFuzzerTestOneInput tests/fuzz_pe.c:83` |
| `peloader.fuzz.libfuzzer` | fail, exit 1 | `fuzz.sh: FAILED: sanitizer/libFuzzer error in log`, `Done 370991 runs in 11 second(s)`. The saved copy does not contain the sanitizer message itself. |
| `compat.launcher-unit` | fail, exit 1 | `FAIL: dry-run succeeds:`, `File ".../compat/launcher/tests/test_launcher.py", line 100, in <module>`, `KeyError: 'id'` |
| `shell.mockup.render` | skip, exit 77 | `SKIP: shell mockup render: Playwright for Python is not installed` |

Differences from Kernel's handoff: none in the counts. Kernel's list names both `security.scanner-proto` timeout and the four failures, which matches attempt 2.

### Environment notes

- smoke-all ran as root on the test mini PC. The PC run script works under `/root/wcos-vm/phase1`, and Security and Compat both report the root runner. The root runner is why `compat.launcher-unit` hit `KeyError: 'id'`: the helper refuses to run apps as uid 0, so the dry-run plan has no `id`. Reproduced on the box at HEAD before Compat's fix by running `test_launcher.py` as root in a scratch copy: same `KeyError: 'id'` at line 100, exit 1. As a normal user on the box the entry passes.
- Compat fixed this in `8ae14ac`: under root, `test_launcher.py` now exits 77 (SKIP) with the uid-zero reason. So on the PC `compat.launcher-unit` will show as SKIP, not PASS. Real coverage of the launcher unit tests needs smoke to run as a normal user. The coordinator accepts the SKIP on the PC as long as the reason is shown.
- Tonight's smoke-all rerun on the PC stays as root, so it can be compared with this run.

### Triage

- **Security failures** (`security.firewall-guest-build`, and the firewall and D-Bus parts of `security.scanner-proto`): Security's diagnosis is that these are test bugs on their side. The WSL `/sys/fs/cgroup` is not a pure cgroup2 mount, so the nft check cannot resolve those cgroup paths; the kernel feature itself is not missing. The D-Bus policy test fails when run as root. Security is fixing it in `security/`: the cgroup tests skip unless `/sys/fs/cgroup` is cgroup2fs, the D-Bus policy test skips when run as root, and `fuzz_manifest` gets a fixed time limit. No suite.toml guard was added for these entries. `security.scanner-proto` stays as it is until Security finishes.
- **`compat.launcher-unit`**: a PC environment difference (root), not a commit gap. `test_launcher.py` at `549386a` and at HEAD before `8ae14ac` had the same line 100. Fixed by Compat in `8ae14ac` (SKIP as root).
- **UBSan and libFuzzer**: Compat treats these as real bugs. Compat's fix `8ae14ac` relocates or refuses a preferred base below 64 KiB. It is only proven on a root runner: the box cannot map page 0, so the new `test_pe_dirs` checks pass with or without the fix. Unverified until the PC rerun.
- **`shell.mockup.render`**: skips cleanly and states its reason: `SKIP: shell mockup render: Playwright for Python is not installed`.

## Suite change: slot3 TCG pin

`boot.qemu.slot3-security` now runs `QEMU_ACCEL=tcg kernel/systemd-image/systemd-boot-test.sh --extra-units $U`, so an exported `QEMU_ACCEL` cannot change its accelerator. The KVM entry `boot.qemu.slot3-security.kvm` already sets `QEMU_ACCEL=kvm` itself. The entry was not run (it is not in fast); `make smoke` on a clean worktree of HEAD with this change: `smoke: 26 passed, 0 failed, 0 skipped`.

Other systemd-image entries (`boot.qemu.systemd-image`, `pstore`, `fwcheck`, `ab-rollback`) do not pin the accelerator either. They do not expect `virt=tcg`, so the leak did not fail them, but they ran under KVM in attempt 1.

## Exit 6

Coordinator decision: **Exit 6 is not met**, and there is no annotated pass. Exit 6 wording (roadmap): "`make smoke` 0 failed on a clean tree, on the build machine and the test PC". Attempt 2 has 4 failed and 1 timed out. Entries that need a host capability the test mini PC lacks may SKIP with a stated reason instead of failing; real failures still count. After Security's and Compat's fixes land, the PC smoke-all needs a rerun.

Box check: `make smoke` on the shared worktree at `88bb18c` (with this suite change): `smoke: 26 passed, 0 failed, 0 skipped` (`testing/results/20261215-182547-box-df69`), `test_pe: 29 checks, 0 failures`. An earlier shared-worktree run at 18:14 was 25 passed, 1 failed, because `testing.tsan` got `test_pe: 38 checks, 0 failures` from Compat's then-uncommitted `test_pe.c` checks; Compat moved those checks to `test_pe_dirs.c` in `8ae14ac`.

## New WINE image

Kernel rebuilt the WINE=1 image from `a451c75` (strip Wine PE debug info, `mkfs.ext4 -m 1`). New sha256 `8e5d43abbf12dcbde525daf4089bf611d04ea46eee6e8d72449380d950b10248`, replacing `3be4c3d0`. **Awaiting Compat's box launch-scan rerun.** Kernel reports `test_wine_image` 64/0 on the image and 50/0 on the host, and that the image has not been booted in QEMU yet. Checked on the box: host-mode `env -u WCOS_WINE_IMAGE python3 kernel/systemd-image/tests/test_wine_image.py` prints `test_wine_image: 50 passed, 0 failed`, so the `kernel.systemd-image.wine-image-unit` expect (50/0) still matches.

## Phase 2 item

Added to `testing/M1_SPEC.md`: "PC smoke-all as a normal user (non-root)". Running as root hides the uid-zero launcher cases and the page-0 mapping cases, so both modes need covering later.

Follow-up: smoke-all rerun as root on the test mini PC at 18:37 (d632c4e), 33 passed, 2 failed, 2 skipped; Exit 6 still not met: see `RUN_20261215-1837-minipc-smokeall-root-rerun.md`.

Follow-up: smoke-all rerun 2 as root on the test mini PC at 18:58 (665fba1), 33 passed, 2 failed, 2 skipped; Exit 6 not met: see `RUN_20261215-1858-minipc-smokeall-root-rerun2.md`.

Follow-up: smoke-all rerun 3 as root on the test mini PC at 19:31 (e155d27), 35 passed, 0 failed, 3 skipped; Exit 6 met: see `RUN_20261215-1931-minipc-smokeall-root-rerun3.md`.
