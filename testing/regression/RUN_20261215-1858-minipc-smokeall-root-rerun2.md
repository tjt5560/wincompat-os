# Test mini PC smoke-all rerun 2 as root, 2026-12-15 18:58-19:06 (source 665fba1)
<!-- SPDX-License-Identifier: MPL-2.0 -->

Tracked summary of Kernel's second `make smoke-all` rerun on the test mini PC as root, run id `20261215-185900-minipc-kvm-76b1` (runner label `minipc-kvm`). Testing did not run QEMU or touch the test mini PC; everything below was read from the box copy `kernel/minipc/work/phase1-rerun2/` (git-ignored): `rerun2-pc-logs/20261215-1858-kernel-setup.log`, `rerun2-pc-logs/20261215-1858-kernel-smokeall.log`, and `smokeall/` (`summary.json`, `junit.xml`, per-entry logs). Times are America/Toronto (EST). Previous rerun: [RUN_20261215-1837-minipc-smokeall-root-rerun.md](RUN_20261215-1837-minipc-smokeall-root-rerun.md). First run: [RUN_20261215-phase1-minipc-kvm.md](RUN_20261215-phase1-minipc-kvm.md).

## Run identity

- Source: `checkout: 665fba1 (0 changed files)`; `summary.json` `git: 665fba1`, `git_full: 225e6cee62e585de90fe92c8f39bb6af58aa1095`, `dirty: false`. `ea34187` (Security's nft socket probe) is an ancestor of `665fba1`.
- Images: setup and smoke-all logs `ok bzImage-wcos 84c3120e`, `ok rootfs-wine.ext4 07526b5a`, `ok wcos-systemd.img 574684c1`; `phase1.boot-firewall.log` records systemd image `574684c1cfe87c23...`.
- Command: `WCOS_RUNNER=minipc-kvm WCOS_QEMU_ACCEL=kvm make smoke-all`. PC log start 18:58:44; `summary.json` started 18:59:00, finished 19:06:26.
- Host diagnostics as in the 1837 rerun: `cgroup2fs`, cgroup2 mount with `nsdelegate`, `ModuleNotFoundError: No module named 'cryptography'`, `id -u` = 0.

## Result

`smoke: 33 passed, 2 failed, 2 skipped  -> testing/results/20261215-185900-minipc-kvm-76b1  [runner minipc-kvm, accel kvm]`

`PHASE1-SUMMARY smokeall: rc=2 33 passed, 2 failed, 2 skipped, 0 timeout`; `summary.json` counts `pass 33, fail 2, skip 2, timeout 0`; JUnit `tests="37" failures="2" errors="0" skipped="2" time="445.57"`. All agree.

## Before and after (1837 rerun -> rerun 2)

| entry | 1837 rerun (d632c4e) | rerun 2 (665fba1) | change |
|---|---|---|---|
| `security.firewall-guest-build` | fail, `test_guest_build: 46 passed, 6 failed` | pass, 2.54 s, `test_guest_build: 45 passed, 0 failed, 1 skipped` | fixed by Security's probe skip (`ea34187`) |
| `security.scanner-proto` | fail, 105.23 s, `missing output 'firewall_unit OK'`; firewall `Ran 100 tests`, `FAILED (failures=3)` | fail, 106.08 s, `missing output 'firewall_unit OK'`; firewall `Ran 104 tests in 1.116s`, `FAILED (failures=1, skipped=2)` | still fails, different test |
| `testing.ci.unit` | pass, 7.57 s | fail, 7.30 s, `exit 2 != 0; missing output 'OK'` | **new failure, Testing's own test** |
| `shell.mockup.render` | skip (Playwright) | skip (Playwright) | unchanged |
| `compat.launcher-unit` | skip (root) | skip (root) | unchanged |
| other 32 entries | pass | pass | unchanged |

## Failures

`testing.ci.unit` (Testing):
```
FAIL: test_column_separate_dir_log_and_record (test_appdb.LaunchScan.test_column_separate_dir_log_and_record)
AssertionError: '... log `testing/evidence/20261215-182452-box-f2f3/`; record `...` |' not found in '| a | x64 |  | pass | a-one PASS, a-two PASS | pass; image 1234abcd; first launch 61.2 s; log `testing/evidence/20261215-182452-box-f2f3/` (not on this box); record `testing/regression/RUN_20261215-1824-box-tcg-7zip-launchscan-PASS-8e5d43ab.md` |'
Ran 92 tests in 7.177s
FAILED (failures=1)
```
The test, written by Testing in `056f823`, assumed the git-ignored `testing/evidence/20261215-182452-box-f2f3/` folder exists, which is true only on the shared box. Fixed in `7c4f122` (tests resolve paths in a temp fixture root). `665fba1` does not contain the later KVM tests from `9394b52`; on a clean checkout those also failed in `test_kvm_pass` for the same reason, and `7c4f122` fixes that too.

`security.scanner-proto` (Security):
```
FAIL: test_literal_path_failure_fails_not_skips (__main__.Cgroup2DetectionTests.test_literal_path_failure_fails_not_skips)
  File ".../security/firewall/tests/test_firewall.py", line 1363, in test_literal_path_failure_fails_not_skips
    self.assertEqual(res.skipped, [])
AssertionError: Lists differ: [(<__main__.NftSyntaxTests testMethod=test[759 chars]p2')] != []
...
Ran 104 tests in 1.116s
FAILED (failures=1, skipped=2)
```
The skipped element carries the probe reason: `host nft/kernel cannot compile 'socket cgroupv2' (probe: level 1 "dev-hugepages.mount": /dev/stdin:3:3-25: Error: Could not process rule: No such file or directory); likely cause: the host kernel lacks the nft socket expression (CONFIG_NFT_SOCKET); on the test PC that was confirmed; ...`. Line 33 of the log: `note nft cannot compile the control rule 'meta l4proto tcp accept' (Error: forced control failure (WCOS_TEST_NFT_PROBE_FAIL=control)); not skipping; ...`.

`fuzz_manifest`: `fuzz_manifest OK (1762 inputs in 20.0 s, 88/s, stopped at the 20 s cap before 30000 inputs)`, with `fuzz_manifest WARN: 88 inputs/s is below the 1000/s floor`.

## Pass with skip

`security.firewall-guest-build`: `PASS  security.firewall-guest-build  2.54s`, ending `test_guest_build: 45 passed, 0 failed, 1 skipped`. The skip line:
```
  skip nft -c: host nft/kernel cannot compile 'socket cgroupv2' (probe: level 1 "dev-hugepages.mount": /dev/stdin:3:3-25: Error: Could not process rule: No such file or directory; level 2 "system.slice/cron.service": /dev/stdin:3:3-25: Error: Could not process rule: No such file or directory); likely cause: the host kernel lacks the nft socket expression (CONFIG_NFT_SOCKET); on the test PC that was confirmed; ...
```

## Skips

- `shell.mockup.render`: `SKIP: shell mockup render: Playwright for Python is not installed`
- `compat.launcher-unit`: summary reason `exit 77 (skip exit code)`; log `test_launcher: SKIP: running as root; the helper refuses run_as uid 0 (checked), so the invoker-mode cases need an unprivileged user`

## Check of Kernel's claims

All checked claims match the saved files, with these notes:
- The smoke-all PC log starts at 18:58:44; `summary.json` records the smoke run start as 18:59:00. Both finish at 19:06:26.
- `testing.ci.unit` ran 92 tests because `665fba1` predates `9394b52`.

## Exit 6

Exit 6 (roadmap): "`make smoke` 0 failed on a clean tree, on the build machine and the test PC". Rerun 2 has 2 failed, so **Exit 6 is not met**. Of the two failures, **one is Testing's own** (`testing.ci.unit`, fixed in `7c4f122`) and **one is Security's** (`security.scanner-proto`, `test_literal_path_failure_fails_not_skips`).

Follow-up: smoke-all rerun 3 as root on the test mini PC at 19:31 (e155d27), 35 passed, 0 failed, 3 skipped; Exit 6 met: see `RUN_20261215-1931-minipc-smokeall-root-rerun3.md`.
