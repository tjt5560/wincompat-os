#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for Phase 5 installer security & encryption policy gate."""

from __future__ import annotations

import ast
import copy
import hashlib
import json
import os
import stat
import struct
import subprocess
import sys
import tempfile
import unittest

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
PROTO_DIR = os.path.dirname(TESTS_DIR)
for p in (PROTO_DIR, TESTS_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

import ab_slot_policy as abp
import definitions as defs
import defs_fixtures as fx
import installer_image_verify as iiv
import installer_security_gate as gate
import live_usb_trust as lut

NETWORK_MODULES = frozenset({
    "socket", "http", "urllib", "ftplib", "smtplib", "imaplib", "poplib",
    "xmlrpc", "ssl", "asyncio", "requests", "httpx", "aiohttp", "websocket",
})


def _open_fd_count() -> int:
    return len(os.listdir("/proc/self/fd"))


def _make_synthetic_pe32plus(*, body: bytes = b"WCOS-EFI") -> bytes:
    pe_off = 0x80
    buf = bytearray(0x200)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, pe_off)
    buf[pe_off : pe_off + 4] = b"PE\x00\x00"
    struct.pack_into("<H", buf, pe_off + 20, 240)
    opt_off = pe_off + 24
    struct.pack_into("<H", buf, opt_off, 0x20B)
    struct.pack_into("<I", buf, opt_off + 108, 16)
    buf[0x1D0 : 0x1D0 + len(body)] = body
    cert_off = len(buf)
    cert_payload = b"SYNTHETIC-PKCS7-BLOB" * 4
    cert_blob = struct.pack("<IHH", 8 + len(cert_payload), 0x0200, 0x0002) + cert_payload
    struct.pack_into("<II", buf, opt_off + 112 + (4 * 8), cert_off, len(cert_blob))
    buf.extend(cert_blob)
    return bytes(buf)


class InstallerSecurityGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="wcos-inst-sec-")
        self.root = self.tmp.name
        self.keys_dir = os.path.join(self.root, "keys")
        os.makedirs(self.keys_dir, exist_ok=True)
        self.key = fx.TestKey(use_openssl=True)
        self.addCleanup(self.key.cleanup)
        self.key.write_pub(self.keys_dir)
        self.keys = defs.load_keys(self.keys_dir)
        self.db_cert_sha = hashlib.sha256(b"wcos-test-uefi-db-cert").hexdigest()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _build_signed_handoff_fixtures(
        self,
        *,
        name: str = "handoff",
        epoch: int | None = 5,
        image_bytes: bytes = b"WCOS-ROOTFS-PAYLOAD-V1" * 256,
        usb_image_bytes: bytes | None = None,
    ) -> dict[str, str]:
        base = os.path.join(self.root, name)
        usb_root = os.path.join(base, "usb")
        bundle_dir = os.path.join(base, "bundle")
        os.makedirs(os.path.join(usb_root, "EFI", "BOOT"), exist_ok=True)
        os.makedirs(os.path.join(usb_root, "payload"), exist_ok=True)
        os.makedirs(bundle_dir, exist_ok=True)

        efi_rel = "EFI/BOOT/BOOTX64.EFI"
        with open(os.path.join(usb_root, efi_rel), "wb") as f:
            f.write(_make_synthetic_pe32plus())

        usb_img_rel = "payload/wcos-root.img"
        with open(os.path.join(usb_root, usb_img_rel), "wb") as f:
            f.write(image_bytes if usb_image_bytes is None else usb_image_bytes)

        lut.build_signed_live_usb_manifest(
            usb_root,
            release_version="0.2.0-live",
            security_epoch=epoch if epoch is not None else 1,
            key_id=self.key.key_id,
            sign_fn=self.key.sign,
            db_cert_sha256=self.db_cert_sha,
            artifacts_spec=[
                {"role": "efi_bootloader", "rel_path": efi_rel, "pe_signed": True},
                {"role": "installer_image", "rel_path": usb_img_rel, "pe_signed": False},
            ],
        )

        bundle_img = "wcos-root.img"
        with open(os.path.join(bundle_dir, bundle_img), "wb") as f:
            f.write(image_bytes)

        manifest = iiv.build_signed_image_manifest(
            bundle_dir,
            bundle_img,
            image_version="0.2.0",
            key_id=self.key.key_id,
            sign_fn=self.key.sign,
            security_epoch=epoch,
        )

        installed_root = os.path.join(base, "installed-slot-a.img")
        with open(installed_root, "wb") as f:
            f.write(image_bytes)

        slot_state_path = os.path.join(base, "ab-state.json")
        if epoch is not None:
            state = abp.initial_state_from_verified_manifest(manifest, active_slot="a")
            abp.save_state_file(slot_state_path, state)

        policy_path = os.path.join(base, "policy.json")
        with open(policy_path, "w", encoding="utf-8") as f:
            json.dump(gate.default_installer_security_policy(), f)

        return {
            "base": base,
            "usb_root": usb_root,
            "bundle_dir": bundle_dir,
            "installed_root": installed_root,
            "slot_state_path": slot_state_path,
            "policy_path": policy_path,
        }

    def test_encryption_policy_luks2_tpm2_and_opt_out(self) -> None:
        pol = gate.default_installer_security_policy()
        validated = gate.validate_installer_security_policy(pol)
        self.assertTrue(validated["encryption"]["enabled"])
        self.assertEqual(validated["encryption"]["format"], "luks2")
        self.assertEqual(validated["encryption"]["kdf"], "argon2id")

        # Optional TPM2 auto-unlock with PCR 7 succeeds.
        p_tpm = copy.deepcopy(pol)
        p_tpm["encryption"]["tpm2_auto_unlock"] = True
        p_tpm["encryption"]["tpm2_pcrs"] = [0, 7]
        v_tpm = gate.validate_installer_security_policy(p_tpm)
        self.assertTrue(v_tpm["encryption"]["tpm2_auto_unlock"])
        self.assertEqual(v_tpm["encryption"]["tpm2_pcrs"], [0, 7])

        # TPM2 without PCR 7 fails closed.
        p_bad_tpm = copy.deepcopy(pol)
        p_bad_tpm["encryption"]["tpm2_auto_unlock"] = True
        p_bad_tpm["encryption"]["tpm2_pcrs"] = [0, 2]
        with self.assertRaises(gate.InstallerSecurityGateError) as ctx:
            gate.validate_installer_security_policy(p_bad_tpm)
        self.assertEqual(ctx.exception.reason, "encryption_tpm2_missing_pcr7")

        # Silent disable of encryption fails; explicit opt-out with reason succeeds.
        p_no_enc = copy.deepcopy(pol)
        p_no_enc["encryption"]["enabled"] = False
        p_no_enc["encryption"]["recovery_key_export"] = False
        with self.assertRaises(gate.InstallerSecurityGateError) as ctx:
            gate.validate_installer_security_policy(p_no_enc)
        self.assertEqual(ctx.exception.reason, "encryption_disabled_without_opt_out")

        p_no_enc["encryption"]["explicit_unencrypted_opt_out"] = True
        p_no_enc["encryption"]["opt_out_reason"] = "lab benchmark image"
        v_no_enc = gate.validate_installer_security_policy(p_no_enc)
        self.assertFalse(v_no_enc["encryption"]["enabled"])

        # Reject weak format, weak KDF, forbidden ESP encryption, and raw secret keys.
        for mutate, expected_reason in [
            (lambda d: d["encryption"].__setitem__("format", "luks1"), "encryption_format_invalid"),
            (lambda d: d["encryption"].__setitem__("kdf", "pbkdf2"), "encryption_kdf_invalid"),
            (lambda d: d["encryption"].__setitem__("key_size_bits", 256), "encryption_key_size_invalid"),
            (lambda d: d["encryption"].__setitem__("target_partitions", ["wcos-data", "WCOS-ESP"]), "encryption_target_forbidden"),
            (lambda d: d["encryption"].__setitem__("passphrase", "hunter2"), "secret_in_policy"),
        ]:
            bad = copy.deepcopy(pol)
            mutate(bad)
            with self.assertRaises(gate.InstallerSecurityGateError) as ctx:
                gate.validate_installer_security_policy(bad)
            self.assertEqual(ctx.exception.reason, expected_reason)

    def test_updates_privacy_and_local_account_policy(self) -> None:
        pol = gate.default_installer_security_policy()

        # Default updates_enabled=True passes.
        v = gate.validate_installer_security_policy(pol)
        self.assertTrue(v["updates"]["updates_enabled"])
        self.assertTrue(v["updates"]["anonymous_only"])

        # Disabling updates requires explicit_opt_out=True.
        p_upd = copy.deepcopy(pol)
        p_upd["updates"]["updates_enabled"] = False
        with self.assertRaises(gate.InstallerSecurityGateError) as ctx:
            gate.validate_installer_security_policy(p_upd)
        self.assertEqual(ctx.exception.reason, "updates_disabled_without_opt_out")

        p_upd["updates"]["explicit_opt_out"] = True
        p_upd["updates"]["opt_out_reason"] = "air-gapped machine"
        v_upd = gate.validate_installer_security_policy(p_upd)
        self.assertFalse(v_upd["updates"]["updates_enabled"])
        self.assertTrue(v_upd["updates"]["explicit_opt_out"])

        # Reject non-anonymous updates, non-empty server URL, telemetry, and online account flags.
        for mutate, expected_reason in [
            (lambda d: d["updates"].__setitem__("anonymous_only", False), "updates_not_anonymous"),
            (lambda d: d["updates"].__setitem__("update_server_url", "https://updates.example"), "updates_server_url_forbidden"),
            (lambda d: d["privacy"].__setitem__("telemetry_enabled", True), "privacy_violation"),
            (lambda d: d["privacy"].__setitem__("default_search_engine", "duckduckgo"), "privacy_violation"),
            (lambda d: d["privacy"].__setitem__("installer_network_egress", "allow"), "privacy_violation"),
            (lambda d: d["account"].__setitem__("account_type", "online"), "account_type_forbidden"),
            (lambda d: d["account"].__setitem__("online_account_required", True), "online_account_flag_forbidden"),
            (lambda d: d["account"].__setitem__("email_requested", True), "online_account_flag_forbidden"),
            (lambda d: d["account"].__setitem__("username", "root"), "account_username_invalid"),
            (lambda d: d["account"].__setitem__("email", "user@example.com"), "secret_in_policy"),
        ]:
            bad = copy.deepcopy(pol)
            mutate(bad)
            with self.assertRaises(gate.InstallerSecurityGateError) as ctx:
                gate.validate_installer_security_policy(bad)
            self.assertEqual(ctx.exception.reason, expected_reason)

    def test_recovery_key_export_and_secret_free_logs(self) -> None:
        out_dir = os.path.join(self.root, "usb-export")
        os.makedirs(out_dir, exist_ok=True)
        fixed_bytes = bytes(range(16))
        expected_key = gate.format_recovery_key(fixed_bytes)

        receipt = gate.export_recovery_key(out_dir, key_bytes=fixed_bytes)
        self.assertEqual(receipt["mode"], "0600")
        self.assertFalse(receipt["secret_logged"])
        self.assertEqual(receipt["key_fingerprint_sha256"], gate.recovery_key_fingerprint(expected_key))
        # Receipt must never contain the raw recovery key.
        self.assertNotIn(expected_key, json.dumps(receipt))

        exported_file = receipt["exported_path"]
        mode = stat.S_IMODE(os.stat(exported_file).st_mode)
        self.assertEqual(mode, 0o600)
        with open(exported_file, "r", encoding="utf-8") as f:
            contents = f.read()
        self.assertIn(f"recovery_key={expected_key}", contents)

        # Refuse /dev, symlinked dir, and path traversal filename.
        with self.assertRaises(gate.InstallerSecurityGateError) as ctx:
            gate.export_recovery_key("/dev")
        self.assertEqual(ctx.exception.reason, "forbidden_path")

        sym_dir = os.path.join(self.root, "sym-export")
        os.symlink(out_dir, sym_dir)
        with self.assertRaises(gate.InstallerSecurityGateError) as ctx:
            gate.export_recovery_key(sym_dir)
        self.assertEqual(ctx.exception.reason, "io_error")

        with self.assertRaises(gate.InstallerSecurityGateError) as ctx:
            gate.export_recovery_key(out_dir, filename="../escape.txt")
        self.assertEqual(ctx.exception.reason, "invalid_filename")

        # Secret-free log audit passes on clean log and rejects leaks.
        clean_log = f"LUKS2 formatted wcos-data; recovery fingerprint={receipt['key_fingerprint_sha256']}\n"
        self.assertEqual(gate.audit_installer_log_no_secrets(clean_log), [])

        dirty_key_log = f"DEBUG exported recovery key {expected_key}\n"
        self.assertIn("recovery_key_literal", gate.audit_installer_log_no_secrets(dirty_key_log))

        dirty_pass_log = "luks_passphrase=my-super-secret\n"
        self.assertIn("luks_secret_kv", gate.audit_installer_log_no_secrets(dirty_pass_log))

    def test_signed_live_usb_to_installed_root_handoff(self) -> None:
        fx_paths = self._build_signed_handoff_fixtures(name="good-handoff", epoch=5)
        pol = gate.default_installer_security_policy()
        slot_state = abp.load_state_file(fx_paths["slot_state_path"])
        out_receipt = os.path.join(fx_paths["base"], "trust-handoff.json")

        fd_before = _open_fd_count()
        receipt = gate.verify_live_usb_to_root_handoff(
            fx_paths["usb_root"],
            fx_paths["bundle_dir"],
            self.keys,
            pol,
            installed_root_path=fx_paths["installed_root"],
            slot_state=slot_state,
            out_receipt_path=out_receipt,
        )
        self.assertEqual(_open_fd_count(), fd_before)
        self.assertEqual(receipt["schema"], gate.HANDOFF_RECEIPT_SCHEMA)
        self.assertEqual(receipt["security_epoch"], 5)
        self.assertEqual(receipt["target_slot"], "a")
        self.assertTrue(receipt["privacy_verified"])
        self.assertTrue(receipt["local_account_only"])
        self.assertTrue(os.path.isfile(out_receipt))

        # Tampered installed root byte fails closed.
        tampered_root = os.path.join(fx_paths["base"], "tampered-root.img")
        with open(fx_paths["installed_root"], "rb") as f:
            raw = bytearray(f.read())
        raw[0] ^= 0xFF
        with open(tampered_root, "wb") as f:
            f.write(raw)
        with self.assertRaises(gate.InstallerSecurityGateError) as ctx:
            gate.verify_live_usb_to_root_handoff(
                fx_paths["usb_root"],
                fx_paths["bundle_dir"],
                self.keys,
                pol,
                installed_root_path=tampered_root,
                slot_state=slot_state,
            )
        self.assertEqual(ctx.exception.reason, "installed_root_digest_mismatch")

        # Live-USB installer_image != installer bundle fails closed.
        mismatch_fx = self._build_signed_handoff_fixtures(
            name="usb-mismatch",
            epoch=5,
            image_bytes=b"BUNDLE-IMAGE-BYTES" * 128,
            usb_image_bytes=b"DIFFERENT-USB-IMAGE" * 128,
        )
        with self.assertRaises(gate.InstallerSecurityGateError) as ctx:
            gate.verify_live_usb_to_root_handoff(
                mismatch_fx["usb_root"],
                mismatch_fx["bundle_dir"],
                self.keys,
                pol,
                installed_root_path=mismatch_fx["installed_root"],
            )
        self.assertEqual(ctx.exception.reason, "live_usb_bundle_digest_mismatch")

        # Slot state epoch mismatch fails closed.
        bad_slot = copy.deepcopy(slot_state)
        bad_slot["slots"]["a"]["security_epoch"] = 6
        bad_slot["min_security_epoch"] = 6
        with self.assertRaises(gate.InstallerSecurityGateError) as ctx:
            gate.verify_live_usb_to_root_handoff(
                fx_paths["usb_root"],
                fx_paths["bundle_dir"],
                self.keys,
                pol,
                installed_root_path=fx_paths["installed_root"],
                slot_state=bad_slot,
            )
        self.assertEqual(ctx.exception.reason, "slot_epoch_mismatch")

        # Missing security_epoch fails closed.
        no_epoch_fx = self._build_signed_handoff_fixtures(name="no-epoch", epoch=None)
        with self.assertRaises(gate.InstallerSecurityGateError) as ctx:
            gate.verify_live_usb_to_root_handoff(
                no_epoch_fx["usb_root"],
                no_epoch_fx["bundle_dir"],
                self.keys,
                pol,
                installed_root_path=no_epoch_fx["installed_root"],
            )
        self.assertEqual(ctx.exception.reason, "missing_security_epoch")

    def test_cli_and_zero_network_imports(self) -> None:
        # Static AST verification: zero network imports in installer_security_gate.py.
        src_path = os.path.join(PROTO_DIR, "installer_security_gate.py")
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

        fx_paths = self._build_signed_handoff_fixtures(name="cli-handoff", epoch=7)
        out_receipt = os.path.join(fx_paths["base"], "cli-receipt.json")

        # validate-policy CLI
        res = subprocess.run(
            [sys.executable, src_path, "validate-policy", "--policy", fx_paths["policy_path"]],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("INSTALLER-SECURITY-POLICY: PASS", res.stdout)

        # export-recovery-key CLI
        rk_dir = os.path.join(fx_paths["base"], "rk")
        os.makedirs(rk_dir, exist_ok=True)
        res = subprocess.run(
            [sys.executable, src_path, "export-recovery-key", "--out-dir", rk_dir, "--json"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        rk_data = json.loads(res.stdout)
        self.assertEqual(rk_data["mode"], "0600")
        self.assertEqual(len(rk_data["key_fingerprint_sha256"]), 64)

        # verify-handoff CLI
        res = subprocess.run(
            [
                sys.executable, src_path, "verify-handoff",
                "--usb-root", fx_paths["usb_root"],
                "--bundle", fx_paths["bundle_dir"],
                "--keys", self.keys_dir,
                "--policy", fx_paths["policy_path"],
                "--installed-root", fx_paths["installed_root"],
                "--slot-state", fx_paths["slot_state_path"],
                "--recovery-key-fingerprint", rk_data["key_fingerprint_sha256"],
                "--out-receipt", out_receipt,
            ],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("LIVE-USB-TRUST-HANDOFF: PASS", res.stdout)

        # audit-log CLI passes on receipt and fails (exit 2) on leaked key file.
        res = subprocess.run(
            [sys.executable, src_path, "audit-log", "--log", out_receipt],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)

        res_bad = subprocess.run(
            [sys.executable, src_path, "audit-log", "--log", rk_data["exported_path"]],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(res_bad.returncode, 2)


if __name__ == "__main__":
    unittest.main()
