# Phase 4 sign-off record (DRAFT — pending Exit 2 & Exit 6 guest reruns)

**Status:** Updated 2026-12-23 (America/Toronto). Not signed off yet. Host-side unit tests for the scanner,
fail-closed scan hook, D-Bus broker contract, A/B rollback scripts, and update-check privacy harness are in
`testing/smoke/suite.toml`. Guest runs on `7b5e6e22` and `d15b88bb` already pass Exits 1, 3, and 4 plus Exit 7
(`79/79` fast smoke); Exit 2 (`exit2_dbus_broker_and_status`) and Exit 6 (`anonymous-request-bytes`,
`cross-environment-identical`) await a final rerun once Security's fixes land.

The criteria are copied in short form from [PHASES.md](PHASES.md), section "Phase 4", which stays the authority.

## What is being signed off

- **Latest tested desktop image SHA-256:** `d15b88bb176c24f457b2854dfc46c312c7b614bc0b2ccd40bae7a5ce05f92646`
  (`WCOS_DATA=0`, `wcos-shell-d585a36` + `wcos-explorer-80e2030`, built from `a53b09f`); prior Exit 3 run on
  `7b5e6e221e41bf4d4ee48dc15cf5ef1e16c7487ebd8fd7a080f4a3d2459f6492`. Final sign-off SHA-256 will be filled in
  once Exits 1–7 all pass on the same image/commit.
- **Scope:** Security IPC over D-Bus, fail-closed scanning (including Wine scan hook), YARA + SHA-256 detection
  (EICAR generated at test time + synthetic samples; ClamAV stays deferred per ADR-0006 #3), seccomp-sandboxed
  unprivileged engine worker, A/B automatic rollback, anonymous update checks with opt-out, and a clean `make smoke`.
  `wcos-open-gate.service` (DN-0005) stays staged disabled by default until DN-0006 + all 24 corpus apps pass.

## Exit criteria

| # | Criterion | Evidence today | Still missing for sign-off |
|---|---|---|---|
| 1 | Fail-closed smoke check passes: scanner crash, rules that fail to load, and IPC loss each leave the file blocked (Testing M1 §3a) | **PASS in guest** on `d15b88bb` (`testing/results/phase4-run-20261222-2337/exits124.log`): `exit1_bad_rules_fail_closed`, `exit1_ipc_loss_fail_closed`, `exit1_worker_crash_fail_closed` all PASS | Reconfirm on final sign-off image alongside Exit 2 |
| 2 | D-Bus smoke checks pass for broker, CLI, and scan-hook calls | **2/3 PASS in guest** on `d15b88bb` (`exit2_cli_clean_and_eicar` PASS `clean_rc=0 eicar_rc=1`, `exit2_scan_hook_clean_and_eicar` PASS `clean_rc=0 eicar_rc=126`); host contract tests PASS | Fix `exit2_dbus_broker_and_status` Variant JSON serialization in `guest_phase4_exits.py` and rerun in QEMU; close open broker cases (A7, A8, L16, guest L11) |
| 3 | EICAR (plain, in zip/7z/cab) and 100% of synthetic detection samples are detected, with zero false positives on files shipped in the image | **3/3 PASS in guest** on `7b5e6e22` (`testing/results/phase4-run-20261222-2226/`): `exit3_eicar_plain_and_archives` (7/7), `exit3_synthetic_samples_100pct` (4/4), `exit3_zero_fp_shipped_files` (369 scanned, 0 FP, 0 errors) | Reconfirm on final sign-off image if shipped files change |
| 4 | Engine worker runs unprivileged under seccomp, shown in the guest | **PASS in guest** on `d15b88bb`: `exit4_worker_unprivileged_and_seccomp` PASS (`uids=[65534]*4`, `gids=[65534]*4`, `NoNewPrivs=1`, `Seccomp=2`, `CapEff=0000000000000000`, `slice=system.slice`, `PrivateTmp=yes`) | Reconfirm on final sign-off image |
| 5 | A/B rollback test passes: a corrupted slot B boots slot A automatically | Host audit PASS (`test_bless.py` 44/44 with `WCOS_DATA=1` in `2e04b57`); `kernel.ab-rollback.bootcheck` and `kernel.ab-rollback.watchdog` in `suite.toml` | Rerun both A/B rollback guest tests on the Phase 4 sign-off image |
| 6 | Update-check test shows no personal data in the request, and no request at all after opt-out | **5/7 PASS in guest** on `d15b88bb` (`testing/results/phase4-run-20261222-2337/exit6/serial.log`, zero guest `openssl`), plus `NETWORK-QUIET: PASS` on `7b5e6e22` | Fix `anonymous-request-bytes` and `cross-environment-identical` (`rc=2 state=failed` despite `exact=True`/`identical=True`) and rerun `update_privacy_test.py` to 7/7 PASS |
| 7 | `make smoke` passes with 0 failed | Clean-tree fast smoke at `38fc040`: **79 passed, 0 failed, 0 skipped** (`testing/results/20261222-232816-box-4ec7`) | Final clean-tree `make smoke` at the sign-off commit (`0 failed`) |

## Known limits, whatever the result

- ClamAV remains deferred (ADR-0006 #3); detection uses YARA + SHA-256 with EICAR generated at test time and
  synthetic samples only (no live malware without owner approval).
- Real-time `fanotify` open gate (DN-0005) stays off by default until DN-0006 app-data partition and all 24 pinned
  corpus apps pass with it enabled.

## Where each criterion stands

| # | State |
|---|---|
| 1 | Passed in guest on `d15b88bb` (3/3 fail-closed checks); will reconfirm on final sign-off image |
| 2 | Open — 2/3 guest checks pass on `d15b88bb`; awaiting `exit2_dbus_broker_and_status` fix and rerun |
| 3 | Passed in guest on `7b5e6e22` (3/3 checks, 369 shipped files / 0 FP); will reconfirm on final sign-off image |
| 4 | Passed in guest on `d15b88bb` (unprivileged `65534` + `Seccomp=2` + `NoNewPrivs=1`); will reconfirm on final sign-off image |
| 5 | Open — host audit 44/44 PASS; awaiting guest rerun of `kernel.ab-rollback.*` on sign-off image |
| 6 | Open — 5/7 guest checks pass on `d15b88bb`; awaiting Ed25519 verify fix and 7/7 rerun |
| 7 | Ready — 79/79 fast smoke PASS at `38fc040`; will rerun at final sign-off commit |
