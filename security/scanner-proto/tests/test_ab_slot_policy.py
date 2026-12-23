#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for Phase 5 A/B slot anti-downgrade and rollback policy."""

from __future__ import annotations

import ast
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
PROTO_DIR = os.path.dirname(TESTS_DIR)
for p in (PROTO_DIR, TESTS_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

import ab_slot_policy as ab
import defs_fixtures as fx
import installer_image_verify as iiv

NETWORK_MODULES = frozenset({
    "socket", "http", "urllib", "ftplib", "smtplib", "imaplib", "poplib",
    "xmlrpc", "ssl", "asyncio", "requests", "httpx", "aiohttp", "websocket",
})


def _open_fd_count() -> int:
    return len(os.listdir("/proc/self/fd"))


def _make_signed_bundle(
    root: str,
    name: str,
    key: fx.TestKey,
    *,
    version: str,
    payload: bytes,
    security_epoch: int | None = 1,
    privacy_defaults: dict | None = None,
) -> tuple[str, dict]:
    bdir = os.path.join(root, name)
    os.makedirs(bdir, exist_ok=True)
    img_name = f"wcos-{version}.img"
    img_path = os.path.join(bdir, img_name)
    with open(img_path, "wb") as f:
        f.write(payload)
    manifest = iiv.build_signed_image_manifest(
        bdir,
        img_name,
        image_version=version,
        key_id=key.key_id,
        sign_fn=key.sign,
        privacy_defaults=privacy_defaults,
        security_epoch=security_epoch,
    )
    return bdir, manifest


class ABSlotPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="wcos-ab-slot-")
        self.root = self.tmp.name
        self.keys_dir = os.path.join(self.root, "keys")
        os.makedirs(self.keys_dir, exist_ok=True)
        self.key = fx.TestKey(use_openssl=True)
        self.addCleanup(self.key.cleanup)
        self.key.write_pub(self.keys_dir)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_end_to_end_signed_staging_commit_and_cli_without_fd_leak(self) -> None:
        fds_before = _open_fd_count()
        _, m10 = _make_signed_bundle(
            self.root, "b10", self.key, version="0.1.0-rc1", payload=b"img-v10" * 128, security_epoch=10
        )
        st = ab.initial_state_from_verified_manifest(m10, active_slot="a")
        self.assertEqual(st["boot_slot"], "a")
        self.assertEqual(st["min_security_epoch"], 10)
        self.assertEqual(st["slots"]["a"]["state"], "active")
        self.assertEqual(st["slots"]["b"]["state"], "empty")

        b11_dir, _ = _make_signed_bundle(
            self.root, "b11", self.key, version="0.1.0-rc2", payload=b"img-v11" * 128, security_epoch=11
        )
        st1, m11, fd = ab.stage_verified_bundle(st, b11_dir, self.keys_dir, trial_boots=3)
        try:
            self.assertEqual(os.lseek(fd, 0, os.SEEK_CUR), 0)
            self.assertEqual(os.read(fd, 16), b"img-v11img-v11im")
        finally:
            os.close(fd)

        self.assertEqual(st1["boot_slot"], "b")
        self.assertEqual(st1["slots"]["a"]["state"], "good")
        self.assertEqual(st1["slots"]["b"]["state"], "trial")
        self.assertEqual(st1["slots"]["b"]["tries_left"], 3)
        # Floor stays at 10 until trial commits healthy so rollback remains valid.
        self.assertEqual(st1["min_security_epoch"], 10)
        self.assertEqual(m11["security_epoch"], 11)

        st2, action = ab.record_boot_attempt(st1)
        self.assertEqual(action, "boot_trial")
        self.assertEqual(st2["slots"]["b"]["tries_left"], 2)

        st3 = ab.commit_boot_healthy(st2)
        self.assertEqual(st3["boot_slot"], "b")
        self.assertEqual(st3["slots"]["b"]["state"], "active")
        self.assertEqual(st3["slots"]["b"]["tries_left"], 0)
        self.assertEqual(st3["slots"]["a"]["state"], "good")
        self.assertEqual(st3["min_security_epoch"], 11)

        # CLI round-trip: save -> validate-state -> stage epoch 12 -> boot-attempt -> commit-healthy -> check-transition
        b12_dir, _ = _make_signed_bundle(
            self.root, "b12", self.key, version="0.1.0-rc3", payload=b"img-v12" * 64, security_epoch=12
        )
        s3_path = os.path.join(self.root, "s3.json")
        s4_path = os.path.join(self.root, "s4.json")
        s5_path = os.path.join(self.root, "s5.json")
        s6_path = os.path.join(self.root, "s6.json")
        ab.save_state_file(s3_path, st3)

        script = os.path.join(PROTO_DIR, "ab_slot_policy.py")
        for args in (
            ["validate-state", "--state", s3_path],
            ["stage", "--state", s3_path, "--out", s4_path, "--bundle", b12_dir, "--keys", self.keys_dir],
            ["check-transition", "--before", s3_path, "--after", s4_path],
            ["boot-attempt", "--state", s4_path, "--out", s5_path],
            ["commit-healthy", "--state", s5_path, "--out", s6_path],
        ):
            r = subprocess.run([sys.executable, script, *args], capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 0, msg=f"{args} failed: {r.stderr}")

        final_st = ab.load_state_file(s6_path)
        self.assertEqual(final_st["boot_slot"], "a")
        self.assertEqual(final_st["slots"]["a"]["state"], "active")
        self.assertEqual(final_st["min_security_epoch"], 12)
        self.assertEqual(_open_fd_count(), fds_before)

    def test_anti_downgrade_missing_epoch_and_trial_lockout(self) -> None:
        fds_before = _open_fd_count()
        _, m10 = _make_signed_bundle(
            self.root, "b10", self.key, version="1.0.0", payload=b"v10", security_epoch=10
        )
        st = ab.initial_state_from_verified_manifest(m10, active_slot="a")

        # 1. Missing security_epoch in signed bundle -> rejected fail-closed, FD closed.
        b_no_ep, _ = _make_signed_bundle(
            self.root, "bnoep", self.key, version="1.0.1", payload=b"vnoep", security_epoch=None
        )
        with self.assertRaises(ab.ABSlotPolicyError) as ctx:
            ab.stage_verified_bundle(st, b_no_ep, self.keys_dir)
        self.assertEqual(ctx.exception.code, "missing_epoch")

        # 2. Older signed epoch (9 < 10) -> downgrade_blocked, FD closed.
        b9, _ = _make_signed_bundle(
            self.root, "b9", self.key, version="0.9.9", payload=b"v9", security_epoch=9
        )
        with self.assertRaises(ab.ABSlotPolicyError) as ctx:
            ab.stage_verified_bundle(st, b9, self.keys_dir)
        self.assertEqual(ctx.exception.code, "downgrade_blocked")

        # 3. Same epoch (10 == 10) -> rejected by default, allowed only with explicit reinstall flag.
        b10_rep, _ = _make_signed_bundle(
            self.root, "b10rep", self.key, version="1.0.0+repair", payload=b"v10r", security_epoch=10
        )
        with self.assertRaises(ab.ABSlotPolicyError) as ctx:
            ab.stage_verified_bundle(st, b10_rep, self.keys_dir)
        self.assertEqual(ctx.exception.code, "downgrade_blocked")

        st_rep, _, fd = ab.stage_verified_bundle(
            st, b10_rep, self.keys_dir, allow_same_epoch_reinstall=True
        )
        os.close(fd)
        self.assertEqual(st_rep["boot_slot"], "b")
        self.assertEqual(st_rep["slots"]["b"]["state"], "trial")

        # 4. Cannot stage another update while a trial boot is still in progress.
        b11, _ = _make_signed_bundle(
            self.root, "b11", self.key, version="1.1.0", payload=b"v11", security_epoch=11
        )
        with self.assertRaises(ab.ABSlotPolicyError) as ctx:
            ab.stage_verified_bundle(st_rep, b11, self.keys_dir)
        self.assertEqual(ctx.exception.code, "trial_in_progress")

        # 5. Tampered bundle rejected before state changes.
        with open(os.path.join(b11, "wcos-1.1.0.img"), "wb") as f:
            f.write(b"tampered")
        with self.assertRaises(ab.ABSlotPolicyError) as ctx:
            ab.stage_verified_bundle(st, b11, self.keys_dir)
        self.assertTrue(ctx.exception.code.startswith("bundle_"))

        self.assertEqual(_open_fd_count(), fds_before)

    def test_automatic_rollback_on_exhausted_trial_boots_and_explicit_failure(self) -> None:
        _, m10 = _make_signed_bundle(
            self.root, "b10", self.key, version="1.0.0", payload=b"v10", security_epoch=10
        )
        _, m11 = _make_signed_bundle(
            self.root, "b11", self.key, version="1.1.0", payload=b"v11", security_epoch=11
        )
        _, m12 = _make_signed_bundle(
            self.root, "b12", self.key, version="1.2.0", payload=b"v12", security_epoch=12
        )
        st = ab.initial_state_from_verified_manifest(m10, active_slot="a")
        st = ab.stage_update(st, m11, trial_boots=3)

        # 3 failed trial boots decrement tries_left: 3 -> 2 -> 1 -> 0
        for expected_remaining in (2, 1, 0):
            st, act = ab.record_boot_attempt(st)
            self.assertEqual(act, "boot_trial")
            self.assertEqual(st["boot_slot"], "b")
            self.assertEqual(st["slots"]["b"]["state"], "trial")
            self.assertEqual(st["slots"]["b"]["tries_left"], expected_remaining)

        # 4th boot sees tries_left == 0 -> automatic rollback to slot 'a'
        st, act = ab.record_boot_attempt(st)
        self.assertEqual(act, "rollback_to_fallback")
        self.assertEqual(st["boot_slot"], "a")
        self.assertEqual(st["slots"]["a"]["state"], "active")
        self.assertEqual(st["slots"]["b"]["state"], "bad")
        self.assertEqual(st["slots"]["b"]["tries_left"], 0)
        self.assertEqual(st["min_security_epoch"], 10)

        # Booting active slot is a stable no-op
        st_active, act = ab.record_boot_attempt(st)
        self.assertEqual(act, "boot_active")
        self.assertEqual(st_active["boot_slot"], "a")

        # Re-staging newer epoch 12 onto 'bad' slot b succeeds (bad -> trial)
        st = ab.stage_update(st, m12, trial_boots=2)
        self.assertEqual(st["boot_slot"], "b")
        self.assertEqual(st["slots"]["b"]["state"], "trial")

        # Explicit health-check failure immediately rolls back to 'a'
        st, act = ab.record_boot_failure(st, reason="security_broker_failed")
        self.assertEqual(act, "rollback_to_fallback")
        self.assertEqual(st["boot_slot"], "a")
        self.assertEqual(st["slots"]["a"]["state"], "active")
        self.assertEqual(st["slots"]["b"]["state"], "bad")

        # record_boot_failure on active slot must fail closed
        with self.assertRaises(ab.ABSlotPolicyError) as ctx:
            ab.record_boot_failure(st)
        self.assertEqual(ctx.exception.code, "not_in_trial")

    def test_state_invariants_and_illegal_transitions_rejected(self) -> None:
        _, m10 = _make_signed_bundle(
            self.root, "b10", self.key, version="1.0.0", payload=b"v10", security_epoch=10
        )
        _, m11 = _make_signed_bundle(
            self.root, "b11", self.key, version="1.1.0", payload=b"v11", security_epoch=11
        )
        base = ab.initial_state_from_verified_manifest(m10, active_slot="a")
        staged = ab.stage_update(base, m11, trial_boots=2)

        # Bad state 1: trial without good fallback
        bad_no_fb = copy.deepcopy(staged)
        bad_no_fb["slots"]["a"]["state"] = "bad"
        with self.assertRaises(ab.ABSlotPolicyError) as ctx:
            ab.validate_ab_state(bad_no_fb)
        self.assertEqual(ctx.exception.code, "no_fallback")

        # Bad state 2: two active slots
        bad_two_active = copy.deepcopy(staged)
        bad_two_active["slots"]["a"]["state"] = "active"
        bad_two_active["slots"]["b"]["state"] = "active"
        bad_two_active["slots"]["b"]["tries_left"] = 0
        with self.assertRaises(ab.ABSlotPolicyError):
            ab.validate_ab_state(bad_two_active)

        # Bad state 3: active slot below min_security_epoch
        bad_floor = copy.deepcopy(base)
        bad_floor["min_security_epoch"] = 12
        with self.assertRaises(ab.ABSlotPolicyError) as ctx:
            ab.validate_ab_state(bad_floor)
        self.assertEqual(ctx.exception.code, "downgrade_blocked")

        # Bad state 4: wrong partition UUID
        bad_uuid = copy.deepcopy(base)
        bad_uuid["slots"]["a"]["uuid"] = "00000000-0000-0000-0000-000000000000"
        with self.assertRaises(ab.ABSlotPolicyError):
            ab.validate_ab_state(bad_uuid)

        # Bad state 5: bool disguised as int for security_epoch
        bad_bool = copy.deepcopy(base)
        bad_bool["min_security_epoch"] = True
        with self.assertRaises(ab.ABSlotPolicyError):
            ab.validate_ab_state(bad_bool)

        # Illegal transition 1: min_security_epoch decreases
        committed = ab.commit_boot_healthy(staged)
        dec_floor = copy.deepcopy(committed)
        dec_floor["min_security_epoch"] = 10
        with self.assertRaises(ab.ABSlotPolicyError) as ctx:
            ab.validate_transition(committed, dec_floor)
        self.assertEqual(ctx.exception.code, "downgrade_blocked")

        # Illegal transition 2: trial -> trial without decrementing tries_left by 1
        same_tries = copy.deepcopy(staged)
        with self.assertRaises(ab.ABSlotPolicyError) as ctx:
            ab.validate_transition(staged, same_tries)
        self.assertEqual(ctx.exception.code, "illegal_transition")

        # Illegal transition 3: empty -> active directly (skipping trial)
        jump_active = copy.deepcopy(base)
        jump_active["slots"]["a"]["state"] = "good"
        jump_active["slots"]["b"] = {
            **ab.SLOT_METADATA["b"],
            "state": "active",
            "security_epoch": 11,
            "image_sha256": m11["image_sha256"],
            "image_version": m11["image_version"],
            "tries_left": 0,
        }
        jump_active["boot_slot"] = "b"
        with self.assertRaises(ab.ABSlotPolicyError) as ctx:
            ab.validate_transition(base, jump_active)
        self.assertEqual(ctx.exception.code, "illegal_transition")

    def test_file_io_hardening_symlinks_fifo_and_duplicate_keys(self) -> None:
        _, m10 = _make_signed_bundle(
            self.root, "b10", self.key, version="1.0.0", payload=b"v10", security_epoch=10
        )
        st = ab.initial_state_from_verified_manifest(m10, active_slot="a")
        real_path = os.path.join(self.root, "state.json")
        ab.save_state_file(real_path, st)

        # Symlink load & save rejected
        link_path = os.path.join(self.root, "link.json")
        os.symlink(real_path, link_path)
        with self.assertRaises(ab.ABSlotPolicyError):
            ab.load_state_file(link_path)
        with self.assertRaises(ab.ABSlotPolicyError):
            ab.save_state_file(link_path, st)

        # FIFO rejected
        fifo_path = os.path.join(self.root, "state.fifo")
        os.mkfifo(fifo_path)
        with self.assertRaises(ab.ABSlotPolicyError):
            ab.load_state_file(fifo_path)

        # Duplicate JSON keys rejected
        dup_path = os.path.join(self.root, "dup.json")
        with open(dup_path, "w", encoding="utf-8") as f:
            f.write('{"format": 1, "format": 1}')
        with self.assertRaises(ab.ABSlotPolicyError):
            ab.load_state_file(dup_path)

    def test_static_zero_network_imports(self) -> None:
        src_path = os.path.join(PROTO_DIR, "ab_slot_policy.py")
        with open(src_path, "r", encoding="utf-8") as f:
            tree = ast.parse(f.read(), filename=src_path)
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported & NETWORK_MODULES, set(), msg=f"forbidden network imports: {imported & NETWORK_MODULES}")


if __name__ == "__main__":
    unittest.main()
