# Phase 5 A/B Slot Anti-Downgrade & Boot-Health Rollback Policy
<!-- SPDX-License-Identifier: MPL-2.0 -->

`security/scanner-proto/ab_slot_policy.py` is the standalone, host-only, fail-closed policy verifier for WCOS Phase 5 A/B root-slot updates and automatic rollback. It ties directly into `security/scanner-proto/installer_image_verify.py` (Ed25519-signed image manifests + ADR-0005 privacy defaults + TOCTOU-safe FD handoff) and matches the `systemd-repart` slot labels and UUIDs in `installer/repart.d/20-root-a.conf` (`wcos-root-a`) and `30-root-b.conf` (`wcos-root-b`).

## Core Invariants

1. **Zero network egress and no raw device writes:** `ab_slot_policy.py` imports no networking modules and never opens `/dev/*` block devices.
2. **Slot states:** Each slot (`a`, `b`) is in one of `empty`, `active`, `trial`, `good`, or `bad`.
   - Exactly one slot is `boot_slot` (`active` or `trial`).
   - Whenever `boot_slot` is `trial`, the peer slot **must** be `good` (`no_fallback` otherwise), guaranteeing a verified fallback before any trial boot starts.
   - Non-trial slots always have `tries_left == 0`.
3. **Monotonic signed-epoch anti-downgrade:**
   - Every image staged into an A/B slot must carry a positive integer `security_epoch` inside its Ed25519-signed `manifest.json` (`WCOS-INSTALLER-IMAGE-v1\0` domain).
   - Staging rejects any candidate with `security_epoch < min_security_epoch` or `security_epoch < active_slot.security_epoch` (`downgrade_blocked`), and rejects equal epochs unless `allow_same_epoch_reinstall=True` is explicitly passed (still never below `min_security_epoch`).
   - Staging is blocked while a `trial` boot is still in progress (`trial_in_progress`) so the known-good fallback slot is never overwritten.
   - `min_security_epoch` stays at the fallback floor during `trial` (so rollback remains valid) and ratchets to `max(min_security_epoch, trial.security_epoch)` only on `commit_boot_healthy()`.
4. **Automatic rollback on failed trial boots:**
   - `record_boot_attempt()` decrements `tries_left` by 1 on each trial boot (`3 -> 2 -> 1 -> 0` for the default 3-boot budget).
   - If the trial slot never calls `commit_boot_healthy()` and reaches `tries_left == 0` on the next boot attempt, `record_boot_attempt()` automatically marks the trial slot `bad`, promotes the `good` fallback slot to `active`, and returns `rollback_to_fallback`.
   - `record_boot_failure()` performs the same rollback immediately when an explicit early-boot health check fails.
5. **TOCTOU-safe bundle staging:** `stage_verified_bundle()` verifies the Ed25519 signature, ADR-0005 privacy defaults, and streaming SHA-256 via `installer_image_verify.verify_and_open_verified_image()`, then enforces A/B policy and closes the read-only FD immediately on any policy error.

## CLI

```sh
python3 security/scanner-proto/ab_slot_policy.py validate-state --state state.json
python3 security/scanner-proto/ab_slot_policy.py stage --state state.json --out next.json --bundle bundle/ --keys keys/
python3 security/scanner-proto/ab_slot_policy.py boot-attempt --state next.json --out booted.json
python3 security/scanner-proto/ab_slot_policy.py commit-healthy --state booted.json --out healthy.json
python3 security/scanner-proto/ab_slot_policy.py fail-trial --state booted.json --out rolledback.json --reason health_check_failed
python3 security/scanner-proto/ab_slot_policy.py check-transition --before state.json --after next.json
```

All subcommands exit `0` on success and `2` on any fail-closed rejection.

## Unit Tests

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -W error::ResourceWarning security/scanner-proto/tests/test_ab_slot_policy.py -v
```
