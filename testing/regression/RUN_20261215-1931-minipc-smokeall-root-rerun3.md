# Test mini PC smoke-all rerun 3 as root, 2026-12-15 19:31-19:39 (source e155d27)
<!-- SPDX-License-Identifier: MPL-2.0 -->

Tracked summary of Kernel's third `make smoke-all` rerun on the test mini PC as root, run id `20261215-193140-minipc-kvm-9bab` (runner label `minipc-kvm`). Testing did not run QEMU or touch the test mini PC; everything below was read from the box copy `kernel/minipc/work/phase1-rerun3/` (git-ignored): `rerun3-pc-logs/20261215-1930-kernel-setup.log`, `rerun3-pc-logs/20261215-1931-kernel-smokeall.log`, and `smokeall/` (`summary.json`, `junit.xml`, per-entry logs). Times are America/Toronto (EST). Previous runs: [rerun 2](RUN_20261215-1858-minipc-smokeall-root-rerun2.md), [1837 rerun](RUN_20261215-1837-minipc-smokeall-root-rerun.md), [Phase 1 record](RUN_20261215-phase1-minipc-kvm.md).

## Run identity

- Source: `checkout: e155d27 (0 changed files)`; `summary.json` `git: e155d27`, `git_full: c38decb8f29b9fabcd88c9ef187fbf6edac0b325`, `dirty: false`, `dirty_files: []`.
- Images: setup and smoke-all logs `ok bzImage-wcos 84c3120e`, `ok rootfs-wine.ext4 07526b5a`, `ok wcos-systemd.img 574684c1`; `summary.json` bzImage `84c3120e22fdbf8a...`, rootfs `07526b5aea2ccf77...`; `phase1.boot-firewall.log` systemd image `574684c1cfe87c23...`.
- Command: `WCOS_RUNNER=minipc-kvm WCOS_QEMU_ACCEL=kvm make smoke-all`. PC log start 19:31:23; `summary.json` started 19:31:40, finished 19:39:10. `qemu after: []`.
- Host diagnostics as before: `cgroup2fs`, cgroup2 mount with `nsdelegate`, `ModuleNotFoundError: No module named 'cryptography'`, `id -u` = 0.

## Result

`smoke: 35 passed, 0 failed, 3 skipped  -> testing/results/20261215-193140-minipc-kvm-9bab  [runner minipc-kvm, accel kvm]`

`PHASE1-SUMMARY smokeall: rc=0 35 passed, 0 failed, 3 skipped, 0 timeout`; `summary.json` counts `pass 35, fail 0, skip 3, timeout 0`; JUnit `tests="38" failures="0" errors="0" skipped="3" time="450.62"`. All agree.

## Status by entry (rerun 2 -> rerun 3)

| entry | rerun 2 (665fba1) | rerun 3 (e155d27) | change |
|---|---|---|---|
| `security.scanner-proto` | fail, 106.08 s | pass, 106.30 s | fixed (Security `3b8f611`) |
| `testing.ci.unit` | fail, 7.30 s | pass, 7.46 s | fixed (Testing `7c4f122`) |
| `security.firewall-guest-build` | pass, 2.54 s | pass, 2.52 s | unchanged |
| `testing.tsan` | pass, 2.17 s | pass, 2.20 s | unchanged |
| `shell.mockup.render` | skip | skip | unchanged |
| `compat.launcher-unit` | skip | skip | unchanged |
| `testing.rust-check` | not in suite | skip, 0.10 s | new entry (Rust gates, `c4a3e1a`) |
| other 31 entries | pass | pass | unchanged |

## Checked PASS lines

- `security.scanner-proto`: `PASS  security.scanner-proto  106.30s`; firewall unit tests `Ran 104 tests in 1.056s`, `OK (skipped=2)`; `firewall_unit OK`, `security.scanner-proto smoke OK`.
- `testing.ci.unit`: `PASS  testing.ci.unit  7.46s`; `Ran 96 tests in 7.353s`, `OK`.
- `security.firewall-guest-build`: `PASS  security.firewall-guest-build  2.52s`; `test_guest_build: 45 passed, 0 failed, 1 skipped`, `guest-build-count: OK`. Skip line: `skip nft -c: host nft/kernel cannot compile 'socket cgroupv2' (probe: level 1 "dev-hugepages.mount": ...; level 2 "system.slice/cron.service": ...); likely cause: the host kernel lacks the nft socket expression (CONFIG_NFT_SOCKET); ...`.
- `testing.tsan`: `PASS  testing.tsan  2.20s`; `cli_tests: 26 passed, 0 failed`, `tsan: PASS`.

## Skips

- `shell.mockup.render`: `SKIP: shell mockup render: Playwright for Python is not installed`
- `compat.launcher-unit`: exit 77; log `test_launcher: SKIP: running as root; the helper refuses run_as uid 0 (checked), so the invoker-mode cases need an unprivileged user`
- `testing.rust-check`: exit 77; log `SKIP: rust-check: no Rust crates found`

## testing.rust-check skip

Designed behaviour: `e155d27` contains no `Cargo.toml` (`git ls-tree -r e155d27` finds none). With `--smoke` and no crates, `testing/ci/rust_check.py` prints `SKIP: rust-check: no Rust crates found` and exits 77, which smoke reports as SKIP. The coordinator confirmed this skip is fine until crates are committed; once the first crate lands, `testing.rust-check` must be a required pass.

What happens once a `Cargo.toml` exists (checked in `rust_check.py`, unchanged between `e155d27` and HEAD):
- If crates are found and cargo, rustfmt, clippy or cargo-deny is missing or broken, or `docs/LICENSE_ALLOWLIST.md` is missing, it prints `FAIL: rust-check: ...` and exits 1, in both modes. So a missing toolchain cannot hide behind a SKIP once crates exist.
- The only exit-77 path in `--smoke` without `--libfuzzer` is "no Rust crates found".
- Discovery skips the directories `target`, `vendor`, `.git`, `__pycache__`, `node_modules`, symlinked directories and git-ignored directories. A `Cargo.toml` that exists only in such a place would not count, and the entry would still SKIP as "no Rust crates found".
- `testing.rust-check` does not set `skip_exit_code = false`, so any exit 77 from the command is a SKIP.
- `testing.rust-fuzz.libfuzzer` can SKIP with `SKIP: rust-fuzz: no Rust fuzz targets found (no <crate>/fuzz/ crate)` even when crates exist, but it is tagged `rust-fuzz` and is not run by `make smoke` or `make smoke-all`.

## Check of Kernel's claims

Counts, git hash, dirty flag, images, the four PASS lines and the three skips with their reasons all match the saved files. One timing note: the PC log starts at 19:31:23, while `summary.json` records the smoke run starting at 19:31:40. Both finish at 19:39:10.

## Exit 6

Exit 6 (docs/roadmap/PHASES.md): "6. `make smoke` passes with 0 failed on a clean tree, on both the box (TCG) and the test PC."

- Test PC: rerun 3 at `e155d27`, clean tree (`dirty: false`), `make smoke-all` 35 passed, 0 failed, 3 skipped, rc=0.
- Box (TCG): clean worktree at `e155d27`, `make smoke` `smoke: 24 passed, 0 failed, 2 skipped` (`testing/results/20261215-192439-box-1442`, dirty false). The two skips were missing build artifacts in a fresh checkout (`.venv-fuzz`, initramfs).

**Exit 6 is met.** The coordinator confirmed Exit 6 is met at `e155d27`. The three test PC skips are capability or design skips with stated reasons (Playwright not installed, root runner, no Rust crates yet), not failures.

Other conditions: Exit 6 itself has no further condition in this wording. Phase 1 as a whole still lists exit 1 (KVM repeat runs) separately in PHASES.md; that is outside Exit 6. Follow-up for later: when the first Rust crate is committed, `testing.rust-check` must pass rather than skip.
