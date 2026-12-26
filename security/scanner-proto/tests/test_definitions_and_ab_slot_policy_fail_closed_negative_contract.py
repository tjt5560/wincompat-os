#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Functional fail-closed negative security contract test for:
- security/scanner-proto/definitions.py
- security/scanner-proto/ab_slot_policy.py

Runs completely offline and non-root under HOME=/nonexistent env -u PYTHONPATH
using temporary directories with zero host-state mutation.
"""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SCANNER_DIR = TESTS_DIR.parent
REPO_ROOT = SCANNER_DIR.parent.parent

for p in (str(SCANNER_DIR), str(TESTS_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import ab_slot_policy as ab  # noqa: E402
import definitions  # noqa: E402
import defs_fixtures as fx  # noqa: E402
import installer_image_verify as iiv  # noqa: E402


def _clean_env() -> dict[str, str]:
    env = dict(os.environ)
    env["HOME"] = "/nonexistent"
    env.pop("PYTHONPATH", None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _tree_snapshot(root: Path) -> set[str]:
    return {str(p.relative_to(root)) for p in root.rglob("*")}


def _verified_manifest(version: str, epoch: int, sha_char: str = "a") -> dict:
    return {
        "format": iiv.IMAGE_MANIFEST_FORMAT,
        "type": iiv.IMAGE_MANIFEST_TYPE,
        "image_version": version,
        "security_epoch": epoch,
        "image_sha256": sha_char * 64,
        "privacy_defaults": {**iiv.REQUIRED_PRIVACY_EXACT, "anonymous_update_checks_default": True},
    }


class DefinitionsAndAbSlotPolicyFailClosedNegativeContractTest(unittest.TestCase):
    def test_definitions_unsigned_tampered_and_malformed_bundles_fail_closed(self) -> None:
        key_good = fx.TestKey()
        key_other = fx.TestKey()
        keys = {key_good.key_id: key_good.pub}

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)

            # Baseline valid signed bundle verifies cleanly
            good_dir = td_path / "good"
            fx.make_set(str(good_dir), key_good, sequence=1)
            verified = definitions.verify_set(str(good_dir), keys)
            self.assertEqual(verified.get("sequence"), 1)

            # 1. Unsigned bundle (no manifest.json.sig)
            unsigned_dir = td_path / "unsigned"
            fx.make_set(str(unsigned_dir), key_good, sequence=2, sign=False)
            snap_before = _tree_snapshot(unsigned_dir)
            with self.assertRaises(definitions.DefinitionsError) as ctx_u1:
                definitions.verify_set(str(unsigned_dir), keys)
            with self.assertRaises(definitions.DefinitionsError) as ctx_u2:
                definitions.verify_set(str(unsigned_dir), keys)
            self.assertEqual(str(ctx_u1.exception), str(ctx_u2.exception))
            self.assertEqual(_tree_snapshot(unsigned_dir), snap_before)

            # 2. Bundle signed by untrusted/unknown key
            wrong_key_dir = td_path / "wrong_key"
            fx.make_set(str(wrong_key_dir), key_other, sequence=2)
            with self.assertRaises(definitions.DefinitionsError):
                definitions.verify_set(str(wrong_key_dir), keys)

            # 3. Tampered manifest.json after signing
            tamper_manifest_dir = td_path / "tamper_manifest"
            fx.make_set(str(tamper_manifest_dir), key_good, sequence=2)
            m_path = tamper_manifest_dir / "manifest.json"
            m_bytes = m_path.read_bytes()
            m_path.write_bytes(m_bytes.replace(b'"sequence": 2', b'"sequence": 9'))
            with self.assertRaises(definitions.DefinitionsError):
                definitions.verify_set(str(tamper_manifest_dir), keys)

            # 4. Tampered payload file after signing (hash mismatch)
            tamper_payload_dir = td_path / "tamper_payload"
            fx.make_set(str(tamper_payload_dir), key_good, sequence=2)
            payload_files = [
                p for p in sorted(tamper_payload_dir.rglob("*"))
                if p.is_file() and p.name not in ("manifest.json", "manifest.json.sig")
            ]
            self.assertGreater(len(payload_files), 0)
            payload_files[0].write_bytes(payload_files[0].read_bytes() + b"\n// tampered\n")
            with self.assertRaises(definitions.DefinitionsError):
                definitions.verify_set(str(tamper_payload_dir), keys)

            # 5. Malformed manifest & signature payloads
            malformed_manifests = (
                b"",
                b"{truncated-json",
                b'{"format": "wcos-defs-v1", "format": "wcos-defs-v1"}',
                b'{"format": "wcos-defs-v1", "sequence": -1}',
                json.dumps({
                    "format": definitions.FORMAT,
                    "engine_api": definitions.ENGINE_API,
                    "version": "2026.12.26.1",
                    "sequence": 1,
                    "created": "2026-12-26T00:00:00Z",
                    "expires": "2027-01-26T00:00:00Z",
                    "files": [
                        {
                            "path": "../escape.yar",
                            "sha256": "0" * 64,
                            "size": 10,
                            "license": "MPL-2.0",
                            "source": "wcos",
                        }
                    ],
                }).encode("utf-8"),
            )
            for bad_manifest in malformed_manifests:
                with self.assertRaises(definitions.DefinitionsError):
                    definitions.parse_manifest(bad_manifest)

            for bad_sig in (b"", b"NOT-WCOS-SIG\n", b"wcos-sig-v1\nkey=deadbeef\n"):
                with self.assertRaises(definitions.DefinitionsError):
                    definitions.parse_sig_file(bad_sig)

    def test_ab_slot_policy_downgrade_and_invalid_transitions_fail_closed(self) -> None:
        base_manifest = _verified_manifest("0.1.0-epoch5", 5, "a")
        state = ab.initial_state_from_verified_manifest(base_manifest, active_slot="a")
        ab.validate_ab_state(state)
        self.assertEqual(state["boot_slot"], "a")
        self.assertEqual(state["min_security_epoch"], 5)

        # 1. Downgrade attempts (lower epoch, same epoch by default, zero/negative epoch)
        for bad_epoch in (4, 1, 0, -3):
            with self.assertRaises(ab.ABSlotPolicyError, msg=f"epoch {bad_epoch} must be rejected"):
                ab.stage_update(state, _verified_manifest(f"0.1.0-e{bad_epoch}", bad_epoch, "b"))

        with self.assertRaises(ab.ABSlotPolicyError, msg="same-epoch reinstall must fail by default"):
            ab.stage_update(state, _verified_manifest("0.1.0-e5-dup", 5, "b"))

        # 2. Invalid trial_boots bounds
        for bad_trials in (0, -1, ab.MAX_TRIAL_BOOTS + 1):
            with self.assertRaises(ab.ABSlotPolicyError):
                ab.stage_update(state, _verified_manifest("0.1.0-e6", 6, "c"), trial_boots=bad_trials)

        # 3. Invalid A/B state transitions
        rolled_back_epoch = copy.deepcopy(state)
        rolled_back_epoch["min_security_epoch"] = 4
        with self.assertRaises(ab.ABSlotPolicyError):
            ab.validate_transition(state, rolled_back_epoch)

        bad_slot_name = copy.deepcopy(state)
        bad_slot_name["boot_slot"] = "c"
        with self.assertRaises(ab.ABSlotPolicyError):
            ab.validate_ab_state(bad_slot_name)

        bad_slot_status = copy.deepcopy(state)
        bad_slot_status["slots"]["a"]["state"] = "corrupted"
        with self.assertRaises(ab.ABSlotPolicyError):
            ab.validate_ab_state(bad_slot_status)

        # 4. Valid upgrade -> trial -> deterministic rollback on exhausted trial boots
        staged = ab.stage_update(state, _verified_manifest("0.1.0-e6", 6, "c"), trial_boots=1)
        ab.validate_transition(state, staged)
        after_boot, boot_action = ab.record_boot_attempt(staged)
        self.assertEqual(boot_action, "boot_trial")
        self.assertEqual(after_boot["boot_slot"], "b")
        rolled_back, fail_action = ab.record_boot_failure(after_boot, reason="smoke_negative_check")
        self.assertIn("rollback", fail_action)
        self.assertEqual(rolled_back["boot_slot"], "a")
        self.assertGreaterEqual(rolled_back["min_security_epoch"], state["min_security_epoch"])

        # 5. Malformed state files & CLI fail-closed check (zero mutation)
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            bad_payloads = {
                "truncated.json": b'{"format":',
                "dup_keys.json": b'{"boot_slot": "a", "boot_slot": "b"}',
                "nan_const.json": b'{"min_security_epoch": NaN}',
                "bad_slot.json": json.dumps(bad_slot_name).encode("utf-8"),
            }
            for fname, raw in bad_payloads.items():
                fp = td_path / fname
                fp.write_bytes(raw)
                with self.assertRaises(ab.ABSlotPolicyError, msg=f"load_state_file must reject {fname}"):
                    ab.load_state_file(str(fp))

                cp1 = subprocess.run(
                    [sys.executable, str(SCANNER_DIR / "ab_slot_policy.py"), "validate", "--state", str(fp)],
                    capture_output=True,
                    text=True,
                    env=_clean_env(),
                    check=False,
                )
                cp2 = subprocess.run(
                    [sys.executable, str(SCANNER_DIR / "ab_slot_policy.py"), "validate", "--state", str(fp)],
                    capture_output=True,
                    text=True,
                    env=_clean_env(),
                    check=False,
                )
                self.assertNotEqual(cp1.returncode, 0, f"ab_slot_policy CLI must reject {fname}")
                self.assertEqual((cp1.returncode, cp1.stdout, cp1.stderr), (cp2.returncode, cp2.stdout, cp2.stderr))
                self.assertEqual(fp.read_bytes(), raw, f"ab_slot_policy CLI mutated {fname}")

        # 6. Shared cross-team guardrails
        self.assertEqual(
            (REPO_ROOT / "security" / "rust-verifier" / "src" / "json.rs").read_bytes(),
            (REPO_ROOT / "shell" / "native" / "src" / "json.rs").read_bytes(),
            "security/rust-verifier/src/json.rs must stay byte-identical to shell/native/src/json.rs",
        )
        suite_toml = (REPO_ROOT / "testing" / "smoke" / "suite.toml").read_text(encoding="utf-8")
        self.assertNotIn("PYTHONPATH=", suite_toml)


if __name__ == "__main__":
    unittest.main()
