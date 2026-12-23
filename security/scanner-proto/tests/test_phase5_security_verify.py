#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for Phase 5 end-to-end security chain verifier & sign-off receipt."""

from __future__ import annotations

import ast
import copy
import hashlib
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

import definitions as defs
import defs_fixtures as fx
import installer_image_verify as iiv
import installer_security_gate as gate
import live_usb_trust as lut
import phase5_security_verify as p5v

NETWORK_MODULES = frozenset({
    "socket", "http", "urllib", "ftplib", "smtplib", "imaplib", "poplib",
    "xmlrpc", "ssl", "asyncio", "requests", "httpx", "aiohttp", "websocket",
})


def _open_fd_count() -> int:
    return len(os.listdir("/proc/self/fd"))


class Phase5SecurityVerifyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="wcos-p5-sec-test-")
        self.root = self.tmp.name
        self.keys_dir = os.path.join(self.root, "keys")
        os.makedirs(self.keys_dir, exist_ok=True)
        self.key = fx.TestKey(use_openssl=True)
        self.addCleanup(self.key.cleanup)
        self.key.write_pub(self.keys_dir)
        self.keys = defs.load_keys(self.keys_dir)
        self.db_cert_sha = hashlib.sha256(b"wcos-test-p5-uefi-db").hexdigest()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _build_chain_fixtures(
        self,
        *,
        name: str = "chain",
        epoch_a: int = 10,
        epoch_b: int = 11,
        tamper_root_a: bool = False,
        tamper_usb_efi: bool = False,
    ) -> dict[str, str]:
        base = os.path.join(self.root, name)
        usb_root = os.path.join(base, "usb")
        bundle_a = os.path.join(base, "bundle-a")
        bundle_b = os.path.join(base, "bundle-b")
        os.makedirs(os.path.join(usb_root, "EFI", "BOOT"), exist_ok=True)
        os.makedirs(os.path.join(usb_root, "payload"), exist_ok=True)
        os.makedirs(bundle_a, exist_ok=True)
        os.makedirs(bundle_b, exist_ok=True)

        img_a = b"WCOS-SLOT-A-IMAGE-BYTES" * 128
        img_b = b"WCOS-SLOT-B-IMAGE-BYTES" * 128

        efi_path = os.path.join(usb_root, "EFI", "BOOT", "BOOTX64.EFI")
        with open(efi_path, "wb") as f:
            f.write(p5v._make_synthetic_pe32plus())
        with open(os.path.join(usb_root, "payload", "wcos-root.img"), "wb") as f:
            f.write(img_a)

        lut.build_signed_live_usb_manifest(
            usb_root,
            release_version="0.2.0-live",
            security_epoch=epoch_a,
            key_id=self.key.key_id,
            sign_fn=self.key.sign,
            db_cert_sha256=self.db_cert_sha,
            artifacts_spec=[
                {"role": "efi_bootloader", "rel_path": "EFI/BOOT/BOOTX64.EFI", "pe_signed": True},
                {"role": "installer_image", "rel_path": "payload/wcos-root.img", "pe_signed": False},
            ],
        )
        if tamper_usb_efi:
            with open(efi_path, "r+b") as f:
                f.seek(0x1D0)
                f.write(b"TAMPERED")

        with open(os.path.join(bundle_a, "wcos-root.img"), "wb") as f:
            f.write(img_a)
        with open(os.path.join(bundle_b, "wcos-root.img"), "wb") as f:
            f.write(img_b)

        iiv.build_signed_image_manifest(
            bundle_a, "wcos-root.img",
            image_version="0.2.0", key_id=self.key.key_id, sign_fn=self.key.sign, security_epoch=epoch_a,
        )
        iiv.build_signed_image_manifest(
            bundle_b, "wcos-root.img",
            image_version="0.2.1", key_id=self.key.key_id, sign_fn=self.key.sign, security_epoch=epoch_b,
        )

        installed_root_a = os.path.join(base, "installed-slot-a.img")
        with open(installed_root_a, "wb") as f:
            f.write((b"X" + img_a[1:]) if tamper_root_a else img_a)

        policy_path = os.path.join(base, "policy.json")
        with open(policy_path, "w", encoding="utf-8") as f:
            json.dump(gate.default_installer_security_policy(), f)

        return {
            "base": base,
            "usb_root": usb_root,
            "bundle_a": bundle_a,
            "bundle_b": bundle_b,
            "installed_root_a": installed_root_a,
            "policy_path": policy_path,
        }

    def test_end_to_end_chain_deterministic_and_secret_free(self) -> None:
        fx_paths = self._build_chain_fixtures(name="good-chain", epoch_a=10, epoch_b=11)
        pol = gate.default_installer_security_policy()
        rk_dir = os.path.join(fx_paths["base"], "rk")
        os.makedirs(rk_dir, exist_ok=True)
        rk_receipt = gate.export_recovery_key(rk_dir, key_bytes=bytes(range(16)))
        out1 = os.path.join(fx_paths["base"], "signoff-1.json")
        out2 = os.path.join(fx_paths["base"], "signoff-2.json")

        fd_before = _open_fd_count()
        r1 = p5v.verify_phase5_security_chain(
            usb_root=fx_paths["usb_root"],
            bundle_a_dir=fx_paths["bundle_a"],
            bundle_b_dir=fx_paths["bundle_b"],
            keys=self.keys,
            policy=pol,
            installed_root_a_path=fx_paths["installed_root_a"],
            recovery_key_fingerprint_sha256=rk_receipt["key_fingerprint_sha256"],
            usb_log_redaction_verified=True,
            out_receipt_path=out1,
        )
        r2 = p5v.verify_phase5_security_chain(
            usb_root=fx_paths["usb_root"],
            bundle_a_dir=fx_paths["bundle_a"],
            bundle_b_dir=fx_paths["bundle_b"],
            keys=self.keys,
            policy=pol,
            installed_root_a_path=fx_paths["installed_root_a"],
            recovery_key_fingerprint_sha256=rk_receipt["key_fingerprint_sha256"],
            usb_log_redaction_verified=True,
            out_receipt_path=out2,
        )
        self.assertEqual(_open_fd_count(), fd_before)

        # Receipts must be byte-identical and secret-free.
        self.assertEqual(r1, r2)
        with open(out1, "rb") as f1, open(out2, "rb") as f2:
            raw1, raw2 = f1.read(), f2.read()
        self.assertEqual(raw1, raw2)
        self.assertEqual(gate.audit_installer_log_no_secrets(raw1.decode("utf-8")), [])

        self.assertEqual(r1["schema"], p5v.SIGNOFF_RECEIPT_SCHEMA)
        self.assertEqual(r1["status"], "PASS")
        self.assertTrue(r1["zero_network_egress"])
        ab = r1["ab_chain"]
        self.assertEqual(ab["slot_a_epoch"], 10)
        self.assertEqual(ab["slot_b_epoch"], 11)
        self.assertEqual(ab["healthy_commit_active_slot"], "b")
        self.assertEqual(ab["healthy_commit_min_epoch"], 11)
        self.assertTrue(ab["downgrade_blocked"])
        self.assertEqual(ab["early_failure_rollback_slot"], "a")
        self.assertEqual(ab["early_failure_slot_b_state"], "bad")
        self.assertEqual(ab["early_failure_min_epoch"], 10)
        self.assertEqual(ab["exhausted_counter_rollback_slot"], "a")
        self.assertEqual(ab["exhausted_counter_slot_b_state"], "bad")
        self.assertEqual(ab["exhausted_counter_min_epoch"], 10)

    def test_fail_closed_rejections_across_chain(self) -> None:
        pol = gate.default_installer_security_policy()

        # 1. Tampered live-USB EFI fails closed at live_usb_handoff.
        bad_usb = self._build_chain_fixtures(name="bad-usb", tamper_usb_efi=True)
        with self.assertRaises(p5v.Phase5SecurityVerifyError) as ctx:
            p5v.verify_phase5_security_chain(
                usb_root=bad_usb["usb_root"],
                bundle_a_dir=bad_usb["bundle_a"],
                bundle_b_dir=bad_usb["bundle_b"],
                keys=self.keys,
                policy=pol,
                installed_root_a_path=bad_usb["installed_root_a"],
            )
        self.assertEqual(ctx.exception.stage, "live_usb_handoff")

        # 2. Tampered installed Slot A root fails closed at live_usb_handoff.
        bad_root = self._build_chain_fixtures(name="bad-root", tamper_root_a=True)
        with self.assertRaises(p5v.Phase5SecurityVerifyError) as ctx:
            p5v.verify_phase5_security_chain(
                usb_root=bad_root["usb_root"],
                bundle_a_dir=bad_root["bundle_a"],
                bundle_b_dir=bad_root["bundle_b"],
                keys=self.keys,
                policy=pol,
                installed_root_a_path=bad_root["installed_root_a"],
            )
        self.assertEqual(ctx.exception.stage, "live_usb_handoff")

        # 3. Downgrade Slot B (epoch_b < epoch_a) fails closed at slot_b_stage.
        bad_epoch = self._build_chain_fixtures(name="bad-epoch", epoch_a=10, epoch_b=9)
        with self.assertRaises(p5v.Phase5SecurityVerifyError) as ctx:
            p5v.verify_phase5_security_chain(
                usb_root=bad_epoch["usb_root"],
                bundle_a_dir=bad_epoch["bundle_a"],
                bundle_b_dir=bad_epoch["bundle_b"],
                keys=self.keys,
                policy=pol,
                installed_root_a_path=bad_epoch["installed_root_a"],
            )
        self.assertEqual(ctx.exception.stage, "slot_b_stage")

        # 4. Telemetry enabled in policy fails closed at policy stage.
        good = self._build_chain_fixtures(name="bad-policy")
        bad_pol = copy.deepcopy(pol)
        bad_pol["privacy"]["telemetry_enabled"] = True
        with self.assertRaises(p5v.Phase5SecurityVerifyError) as ctx:
            p5v.verify_phase5_security_chain(
                usb_root=good["usb_root"],
                bundle_a_dir=good["bundle_a"],
                bundle_b_dir=good["bundle_b"],
                keys=self.keys,
                policy=bad_pol,
                installed_root_a_path=good["installed_root_a"],
            )
        self.assertEqual(ctx.exception.stage, "policy")

    def test_cli_self_check_verify_and_zero_network_imports(self) -> None:
        src_path = os.path.join(PROTO_DIR, "phase5_security_verify.py")
        with open(src_path, "r", encoding="utf-8") as f:
            tree = ast.parse(f.read(), filename=src_path)
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported & NETWORK_MODULES, set())

        # self-check CLI
        sc_out = os.path.join(self.root, "self-check-receipt.json")
        res = subprocess.run(
            [sys.executable, src_path, "self-check", "--out-receipt", sc_out],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("PHASE5-SECURITY-CHAIN: PASS", res.stdout)
        with open(sc_out, "r", encoding="utf-8") as f:
            sc_data = json.load(f)
        self.assertEqual(sc_data["schema"], p5v.SIGNOFF_RECEIPT_SCHEMA)
        self.assertTrue(sc_data["live_usb"]["usb_log_redaction_verified"])

        # verify CLI
        fx_paths = self._build_chain_fixtures(name="cli-verify", epoch_a=20, epoch_b=21)
        v_out = os.path.join(fx_paths["base"], "verify-receipt.json")
        res = subprocess.run(
            [
                sys.executable, src_path, "verify",
                "--usb-root", fx_paths["usb_root"],
                "--bundle-a", fx_paths["bundle_a"],
                "--bundle-b", fx_paths["bundle_b"],
                "--keys", self.keys_dir,
                "--policy", fx_paths["policy_path"],
                "--installed-root-a", fx_paths["installed_root_a"],
                "--out-receipt", v_out,
            ],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("PHASE5-SECURITY-CHAIN: PASS", res.stdout)

        # Refuses /dev output path with exit 2.
        res_bad = subprocess.run(
            [sys.executable, src_path, "self-check", "--out-receipt", "/dev/null"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(res_bad.returncode, 2)


if __name__ == "__main__":
    unittest.main()
