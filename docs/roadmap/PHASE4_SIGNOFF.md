# Phase 4 sign-off record — SIGNED OFF (Coordinator, 2026-12-23)
<!-- SPDX-License-Identifier: MPL-2.0 -->

**Status:** **SIGNED OFF (Coordinator, 2026-12-23, America/Toronto) — all 7/7 Phase 4 exit criteria
PASS** (`testing/smoke/phase4_signoff_check.py --run-dir testing/results/phase4-run-20261223-0121` returns
`PHASE4-SIGNOFF: PASS (7/7 exits)` after `6cd20e0`). Exits 1–6 passed in guest on desktop image `bcc4044e`, and Exit 7
(`make smoke`) passed cleanly with **81 passed, 0 failed, 0 skipped, 0 timed out** at `78a6cb4`
(`testing/results/20261223-081954-box-b3d8`).

The criteria are copied in short form from [PHASES.md](PHASES.md), section "Phase 4", which stays the authority.

## What is being signed off

- **Tested desktop image SHA-256 (`WCOS_DATA=0`):** `bcc4044e8a3004a83a9b2e1227f75cb0dfd9f7e06964d8fa2c6b474e4e838c66`
  (includes `libcrypto.so.3` Ed25519 verification in `definitions.py`, `wcos-shell-d585a36`, and `wcos-explorer-6e9b219`).
- **Related DN-0006 images tested (`WCOS_DATA=1`):** `3cb306b13e46d7ad4664ff64afbe93dccaa5e059ef289b3d4c9da1fa86f3aebc`
  (`mounts`, `grow-8gib`, `full-by-size`, `full-by-inodes` PASS) and rebuilt `a2433315c842aacf74ebde8779f9065865189ac7e00ee32cd155cf43f794fad5`
  (`damaged-partition`, `missing-partition`, `persist-reboot-rollback` **3/3 PASS** with `qemu_rc=0` after `4227d0c`).
- **Scope:** Security IPC over D-Bus, fail-closed scanning (including Wine scan hook), YARA + SHA-256 detection
  (EICAR generated at test time + synthetic samples; ClamAV stays deferred per ADR-0006 #3), seccomp-sandboxed
  unprivileged engine worker, A/B automatic rollback, anonymous update checks with opt-out, and a clean `make smoke`.
  `wcos-open-gate.service` (DN-0005) stays staged disabled by default until DN-0006 + all 24 corpus apps pass.

## Exit criteria

| # | Criterion | Evidence today (`testing/results/phase4-run-20261223-0121/`) | Still missing for sign-off |
|---|---|---|---|
| 1 | Fail-closed smoke check passes: scanner crash, rules that fail to load, and IPC loss each leave the file blocked (Testing M1 §3a) | **PASS in guest (3/3)** on `bcc4044e` (`exits124.log`): `exit1_bad_rules_fail_closed`, `exit1_ipc_loss_fail_closed`, `exit1_worker_crash_fail_closed` all PASS | None |
| 2 | D-Bus smoke checks pass for broker, CLI, and scan-hook calls | **PASS in guest (3/3)** on `bcc4044e` (`exits124.log`): `exit2_cli_clean_and_eicar` (`clean_rc=0 eicar_rc=1`), `exit2_dbus_broker_and_status` (`clean=clean eicar=malicious engine=ready defs=local-4a0785c809f6a5cf err=none`), `exit2_scan_hook_clean_and_eicar` (`clean_rc=0 eicar_rc=126`) | None for Exit 2 (extra desktop-status cases A7/A8/L7/L11/L16 queued separately in `desktop_status_guest_test.py`) |
| 3 | EICAR (plain, in zip/7z/cab) and 100% of synthetic detection samples are detected, with zero false positives on files shipped in the image | **PASS in guest (3/3)** on `bcc4044e` (`exit3.log`): `exit3_eicar_plain_and_archives` (7/7), `exit3_synthetic_samples_100pct` (4/4), `exit3_zero_fp_shipped_files` (370 scanned, 0 skipped, 0 FP, 0 errors) | None |
| 4 | Engine worker runs unprivileged under seccomp, shown in the guest | **PASS in guest (1/1)** on `bcc4044e` (`exits124.log`): `exit4_worker_unprivileged_and_seccomp` (`uids=[65534]*4`, `gids=[65534]*4`, `NoNewPrivs=1`, `Seccomp=2`, `CapEff=0000000000000000`, `slice=system.slice`, `PrivateTmp=yes`) | None |
| 5 | A/B rollback test passes: a corrupted slot B boots slot A automatically | **PASS in guest (2/2)** (`exit5.log`): `kernel.ab-rollback.bootcheck` PASS (`101.10 s`, `testing/results/20261223-022750-box-4c14`) and `kernel.ab-rollback.watchdog` PASS (`162.14 s`, `testing/results/20261223-022931-box-8aca`) | None |
| 6 | Update-check test shows no personal data in the request, and no request at all after opt-out | **PASS in guest (7/7)** on `bcc4044e` (`exit6.log` / `exit6/serial.log`): `anonymous-request-bytes`, `cross-environment-identical`, `manual-timer-silent`, `opt-out-zero-requests`, `setting-unreadable-fails-closed`, `shipped-default-silent`, `systemd-units-present` all PASS | None |
| 7 | `make smoke` passes with 0 failed | **PASS (81/81)** (`smoke_exit7.log`, `testing/results/20261223-081954-box-b3d8` at `78a6cb4`): `81 passed, 0 failed, 0 skipped, 0 timed out` (`phase4_signoff_check.py` returns `PHASE4-SIGNOFF: PASS (7/7 exits)` after `6cd20e0`) | None |

## Known limits, whatever the result

- ClamAV remains deferred (ADR-0006 #3); detection uses YARA + SHA-256 with EICAR generated at test time and
  synthetic samples only (no live malware without owner approval).
- Real-time `fanotify` open gate (DN-0005) stays off by default until DN-0006 app-data partition and all 24 pinned
  corpus apps pass with it enabled.

## Where each criterion stands

| # | State |
|---|---|
| 1 | Passed in guest on `bcc4044e` (3/3 fail-closed checks) |
| 2 | Passed in guest on `bcc4044e` (3/3 broker, CLI, and scan-hook checks) |
| 3 | Passed in guest on `bcc4044e` (3/3 checks: EICAR 7/7, synthetic 4/4, 370 shipped files / 0 FP) |
| 4 | Passed in guest on `bcc4044e` (unprivileged `65534` + `Seccomp=2` + `NoNewPrivs=1`) |
| 5 | Passed in guest (2/2: `kernel.ab-rollback.bootcheck` `101.10 s` + `kernel.ab-rollback.watchdog` `162.14 s`) |
| 6 | Passed in guest on `bcc4044e` (7/7 update-privacy checks with `libcrypto.so.3` Ed25519) |
| 7 | Passed (`81 passed, 0 failed, 0 skipped, 0 timed out` in `testing/results/20261223-081954-box-b3d8` at `78a6cb4`; `phase4_signoff_check.py` `PASS (7/7 exits)`) |
