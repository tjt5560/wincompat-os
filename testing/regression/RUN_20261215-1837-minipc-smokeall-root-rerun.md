# Test mini PC smoke-all rerun as root, 2026-12-15 18:37-18:45 (source d632c4e)
<!-- SPDX-License-Identifier: MPL-2.0 -->

Tracked summary of Kernel's `make smoke-all` rerun on the test mini PC as root, run id `20261215-183808-minipc-kvm-a4bb` (runner label `minipc-kvm`). Testing did not run QEMU or touch the test mini PC; everything below was read from the box copy `kernel/minipc/work/phase1-rerun/` (git-ignored): `rerun-pc-logs/20261215-1837-kernel-setup.log`, `rerun-pc-logs/20261215-1837-kernel-smokeall.log`, and `smokeall/` (`summary.json`, `junit.xml`, per-entry logs, `diag3.txt`). Times are America/Toronto (EST). Previous run: [RUN_20261215-phase1-minipc-kvm.md](RUN_20261215-phase1-minipc-kvm.md), smoke-all attempt 2 (31 passed, 4 failed, 1 skipped, 1 timed out).

## Run identity

- Source: `checkout: d632c4e (0 changed files)` in both PC logs; `summary.json` `git: d632c4e`, `git_full: 53ce01a62cba871d870a8987b8b340225b0f2082`, `dirty: false`. `8ae14ac`, `973b7b1` and `fae394f` are ancestors of `d632c4e`.
- Images: setup log `ok bzImage-wcos 84c3120e`, `ok rootfs-wine.ext4 07526b5a`, `ok wcos-systemd.img 574684c1`. `summary.json` records bzImage `84c3120e22fdbf8a...` and rootfs `07526b5aea2ccf77...`; `phase1.boot-firewall.log` records the systemd image `574684c1cfe87c23...`. (The systemd image is not in `summary.json` `images`.)
- Command: `WCOS_RUNNER=minipc-kvm WCOS_QEMU_ACCEL=kvm make smoke-all`. Started 18:38:08, finished 18:45:35. Suite sha256 `d1c708b5b025d4f3...`.

## Result

`smoke: 33 passed, 2 failed, 2 skipped  -> testing/results/20261215-183808-minipc-kvm-a4bb  [runner minipc-kvm, accel kvm]`

`summary.json` counts `pass 33, fail 2, skip 2, timeout 0`; JUnit `tests="37" failures="2" errors="0" skipped="2" time="447.38"`. All agree.

| entry | first run (18:04, 549386a) | rerun (18:38, d632c4e) | change |
|---|---|---|---|
| `security.scanner-proto` | timeout, 120.02 s | fail, 105.23 s, `missing output 'firewall_unit OK'` | no longer times out; still fails |
| `security.firewall-guest-build` | fail, `test_guest_build: 46 passed, 6 failed` | fail, `exit 1 != 0; missing output 'guest-build-count: OK'`; `test_guest_build: 46 passed, 6 failed` | unchanged |
| `peloader.fuzz.asan-ubsan` | fail, exit 2 (UBSan) | pass, 1.01 s | fixed (`8ae14ac`) |
| `peloader.fuzz.libfuzzer` | fail, exit 1 | pass, 12.03 s | fixed (`8ae14ac`) |
| `compat.launcher-unit` | fail, `KeyError: 'id'` | skip, exit 77 | now skips as root (`8ae14ac`) |
| `shell.mockup.render` | skip (Playwright) | skip (Playwright) | unchanged |
| `boot.qemu.slot3-security` | pass, 61.68 s | pass, 63.50 s, `accel=tcg`, `virt=tcg` | still passes on TCG |
| other 30 entries | pass | pass | unchanged |

Fixes that held: peloader asan-ubsan (`fuzz_pe: 19 seeds, 30000 mutated inputs ... no sanitizer findings`) and libfuzzer (`fuzz.sh: libFuzzer OK (10s, no crash/leak/timeout artifacts)`) pass; the D-Bus root skip works (`Ran 27 tests in 3.409s`, `OK (skipped=1)`); `fuzz_manifest` no longer times out (`fuzz_manifest OK (1744 inputs in 20.0 s, 87/s, stopped at the 20 s cap before 30000 inputs)`, with `fuzz_manifest WARN: 87 inputs/s is below the 1000/s floor`); slot3 passes on TCG (`systemd-boot-test: 13 passed, 0 failed`, `WCOS-SEC: summary 13 passed, 0 failed`).

## Skips

- `shell.mockup.render`: `SKIP: shell mockup render: Playwright for Python is not installed`
- `compat.launcher-unit`: summary reason `exit 77 (skip exit code)`; log: `test_launcher: SKIP: running as root; the helper refuses run_as uid 0 (checked), so the invoker-mode cases need an unprivileged user`

## Failures

`security.scanner-proto` (exit 0, but `firewall_unit OK` missing). In the log:
```
FAIL: test_nft_syntax_check_runs_on_real_cgroup2 (__main__.Cgroup2DetectionTests.test_nft_syntax_check_runs_on_real_cgroup2)
FAIL: test_real_kernel_in_user_net_namespace (__main__.NetnsTests.test_real_kernel_in_user_net_namespace)
AssertionError: nft -c (real kernel) rejected: wcos_fw: nft rejected the ruleset: /dev/stdin:24:3-25: Error: Could not process rule: No such file or directory
		socket cgroupv2 level 1 "non-systemd" ...
FAIL: test_generated_rulesets_pass_nft_check (__main__.NftSyntaxTests.test_generated_rulesets_pass_nft_check)
AssertionError: 1 != 0 : default-allow: nft -c rejected the ruleset: /dev/stdin:24:3-25: Error: Could not process rule: No such file or directory
		socket cgroupv2 level 1 "dev-hugepages.mount" ...
Ran 100 tests in 0.543s
FAILED (failures=3)
```

`security.firewall-guest-build`: six FAIL lines, for `allow.nft`, `deny.nft`, `denyunset.nft`, `wsallow.nft`, `wstest.nft` and `fallback.nft`, each `Error: Could not process rule: No such file or directory`, followed by:
```
		socket cgroupv2 level 2 "system.slice/cron.service" limit rate 5/second burst 10 packets counter log prefix "WCOS-FW-OUT-DENY wineserver " comment "out:wineserver:deny:log"
...
test_guest_build: 46 passed, 6 failed
```

**Mismatch with Kernel's claim:** Kernel says both FAILs are on `socket cgroupv2 level 1 "init.scope"`. That string appears 3 times in `security.scanner-proto.log` (the generated-ruleset failures, alongside `"dev-hugepages.mount"`, `"dev-mqueue.mount"` and `"non-systemd"`), and **0 times** in `security.firewall-guest-build.log`, whose six rejected rules are all `socket cgroupv2 level 2 "system.slice/cron.service"`. The error text itself is the same in both.

## Host diagnostics (PC log, 18:38:07)

```
$ stat -f -c %T /sys/fs/cgroup
cgroup2fs
$ grep cgroup /proc/self/mounts
cgroup2 /sys/fs/cgroup cgroup2 rw,nosuid,nodev,noexec,relatime,nsdelegate 0 0
$ python3 -c "import cryptography"
ModuleNotFoundError: No module named 'cryptography'
$ id -u
0
```
`diag3.txt` also records the test PC's WSL kernel release and `nftables v1.1.3`. Kernel's guess that this kernel and nft version cause the rejection is **not confirmed** by the saved files; no saved output shows why nft rejects the rule.

## The cgroup2 assumption was wrong

Security's fix `973b7b1` skips the cgroup nft checks unless `/sys/fs/cgroup` is cgroup2fs, and Testing's `fae394f` made `security.firewall-guest-build` accept that skip form (`45 passed, 0 failed, 1 skipped`). Both rested on the theory that the test PC lacks a cgroup2 mount. Testing's journal line at 6:36 PM ET described it as "a machine [that] has no cgroup2 mount". The rerun shows `cgroup2fs`, so the skip never triggered: the mount is cgroup2, yet nft still rejects the `socket cgroupv2` rules. The theory was wrong, and the expect change in `fae394f` does not cover this failure. Testing recorded that theory without checking it on the PC.

## Cause theories

- Security says its cgroup2-mount theory was wrong (see above).
- New theory, **unconfirmed**: the test PC's WSL kernel lacks the nft socket expression or its cgroupv2 key. Kernel will check `CONFIG_NFT_SOCKET` and `modprobe nft_socket`. No saved output from this run confirms or rules this out.
- The test PC has no Python `cryptography` module (`ModuleNotFoundError` above), so the openssl fallback is used. The log shows `fuzz_manifest WARN: 87 inputs/s is below the 1000/s floor ... the openssl CLI fallback spawns a process per signature and verification`. The coordinator describes this as about 90 inputs/s; the log says 87/s. This is confirmed as the slow path, but it did not fail the run.

## Exit 6

Exit 6 (roadmap): "`make smoke` 0 failed on a clean tree, on the build machine and the test PC". The rerun has 2 failed, so **Exit 6 is NOT met**.

Coordinator decision: Exit 6 is not recorded with failures in it. Testing waits for Security's probe-based skip. Kernel reruns after Compat's KVM 7-Zip run, if that can start by 21:15; otherwise the rerun happens first thing in tomorrow's window.

Follow-up: smoke-all rerun 2 as root on the test mini PC at 18:58 (665fba1), 33 passed, 2 failed, 2 skipped; Exit 6 not met: see `RUN_20261215-1858-minipc-smokeall-root-rerun2.md`.

Follow-up: smoke-all rerun 3 as root on the test mini PC at 19:31 (e155d27), 35 passed, 0 failed, 3 skipped; Exit 6 met: see `RUN_20261215-1931-minipc-smokeall-root-rerun3.md`.
