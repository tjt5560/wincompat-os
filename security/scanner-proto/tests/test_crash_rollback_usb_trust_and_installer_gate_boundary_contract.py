#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 WCOS contributors
"""Host-only fail-closed boundary contract test for crash-rollback, live-USB trust & installer gate.

Covers ``crash_rollback.py``, ``live_usb_trust.py``, ``installer_image_verify.py``,
and ``installer_security_gate.py``:
1. Symlink, ``..`` traversal, and raw/resolved ``/dev|/proc|/sys`` refusal across all four modules.
2. Tampered/mismatched SHA-256 and Ed25519 signature rejection + ADR-0005 privacy defaults.
3. Fail-closed state transitions and policy validation (LUKS2 default-ON, updates default-ON,
   forbidden secret keys, duplicate-key & ``NaN`` JSON rejection).
4. ``0600`` / ``0700`` state and recovery-key file permissions with secret-free receipts.
5. Strict ``MPL-2.0`` SPDX headers and zero network/socket imports.
"""
from __future__ import annotations

import ast
import copy
import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SCANNER_DIR = TESTS_DIR.parent

for p in (str(SCANNER_DIR), str(TESTS_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import crash_rollback as cr  # noqa: E402
import definitions as defs  # noqa: E402
import defs_fixtures as fx  # noqa: E402
import installer_image_verify as iiv  # noqa: E402
import installer_security_gate as isg  # noqa: E402
import live_usb_trust as lut  # noqa: E402

FORBIDDEN_NET_MODULES = frozenset({
    "socket",
    "http",
    "urllib",
    "ssl",
    "ftplib",
    "smtplib",
    "xmlrpc",
    "requests",
    "httpx",
    "aiohttp",
})


def _imported_roots(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])
    return roots


class CrashRollbackUsbTrustAndInstallerGateBoundaryContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="wcos-cr-gate-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_crash_rollback_fail_closed_state_permissions_and_symlinks(self) -> None:
        # Atomic write creates 0700 parent dir and 0600 state file.
        state_path = self.tmp / "guard-state" / "crash_guard.json"
        cr._write_json_atomic(str(state_path), {"schema": cr.SCHEMA_VERSION, "crashes": []})
        self.assertEqual(stat.S_IMODE(state_path.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(state_path.stat().st_mode), 0o600)

        # Duplicate keys, NaN, symlinks, and /dev|/proc|/sys fail closed on read.
        dup_path = self.tmp / "dup.json"
        dup_path.write_text('{"schema":"wcos.crash_rollback.state.v1","a":1,"a":2}\n', encoding="utf-8")
        self.assertIsNone(cr._read_json_nofollow(str(dup_path)))

        nan_path = self.tmp / "nan.json"
        nan_path.write_text('{"schema":"wcos.crash_rollback.state.v1","t":NaN}\n', encoding="utf-8")
        self.assertIsNone(cr._read_json_nofollow(str(nan_path)))

        self.assertIsNone(cr._read_json_nofollow("/dev/null"))
        self.assertIsNone(cr._read_json_nofollow("/proc/version"))

        # Symlink file, symlink parent dir, /dev/null, and .. traversal refused on write; sentinel untouched.
        sentinel = self.tmp / "sentinel.txt"
        sentinel.write_text("KEEP", encoding="utf-8")
        sym_state = self.tmp / "sym-state.json"
        sym_state.symlink_to(sentinel)
        with self.assertRaises(OSError):
            cr._write_json_atomic(str(sym_state), {"schema": cr.SCHEMA_VERSION})
        self.assertIsNone(cr._read_json_nofollow(str(sym_state)))

        sym_dir = self.tmp / "sym-dir"
        sym_dir.symlink_to(state_path.parent)
        with self.assertRaises(OSError):
            cr._write_json_atomic(str(sym_dir / "crash_guard.json"), {"schema": cr.SCHEMA_VERSION})

        for bad_sys in ("/dev/null", str(self.tmp / ".." / ".." / ".." / "dev" / "null")):
            with self.assertRaises(OSError, msg=bad_sys):
                cr._write_json_atomic(bad_sys, {"schema": cr.SCHEMA_VERSION})
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP")

        # Invalid guard bounds fail closed.
        class _DummyStore:
            root = str(self.tmp)
            now = staticmethod(lambda: 1000.0)

        for kwargs in (
            {"probation_seconds": 0},
            {"probation_seconds": float("nan")},
            {"probation_seconds": True},
            {"crash_threshold": 0},
            {"crash_threshold": True},
        ):
            with self.assertRaises(ValueError, msg=repr(kwargs)):
                cr.CrashLoopGuard(_DummyStore(), **kwargs)  # type: ignore[arg-type]

    def test_installer_image_verify_tampered_hash_sig_privacy_and_symlinks(self) -> None:
        keys_dir = self.tmp / "keys"
        keys_dir.mkdir(mode=0o700)
        sk = fx.TestKey(use_openssl=True)
        self.addCleanup(sk.cleanup)
        sk.write_pub(str(keys_dir))
        keys = defs.load_keys(str(keys_dir))

        bundle_dir = self.tmp / "bundle"
        bundle_dir.mkdir(mode=0o700)
        img_name = "wcos-test.img"
        img_path = bundle_dir / img_name
        img_bytes = b"WCOS-SYNTHETIC-IMG\x00" * 1024
        img_path.write_bytes(img_bytes)

        iiv.build_signed_image_manifest(
            str(bundle_dir),
            img_name,
            image_version="0.1.0-preview",
            key_id=sk.key_id,
            sign_fn=sk.sign,
        )
        verified = iiv.verify_image_for_install(str(bundle_dir), keys)
        self.assertEqual(verified["image_file"], img_name)

        # ADR-0005 privacy violation rejected.
        bad_priv = iiv.default_privacy_defaults()
        bad_priv["telemetry_enabled"] = True
        with self.assertRaises(iiv.InstallerTrustError):
            iiv.validate_privacy_defaults(bad_priv)

        # Symlinked bundle dir and /dev|/proc|/sys + .. traversal refused.
        sym_bundle = self.tmp / "sym-bundle"
        sym_bundle.symlink_to(bundle_dir)
        with self.assertRaises(iiv.InstallerTrustError):
            iiv.verify_image_for_install(str(sym_bundle), keys)

        dev_link = self.tmp / "dev-link"
        dev_link.symlink_to("/dev")
        for bad_dir in ("/dev", "/proc", "/sys", str(dev_link), str(self.tmp / ".." / ".." / ".." / "dev")):
            with self.assertRaises(iiv.InstallerTrustError, msg=bad_dir):
                iiv.verify_image_for_install(bad_dir, keys)

        # Tampered image bytes fail SHA-256 verification.
        img_path.write_bytes(b"TAMPERED" + img_bytes[8:])
        with self.assertRaises(iiv.InstallerTrustError):
            iiv.verify_image_for_install(str(bundle_dir), keys)
        img_path.write_bytes(img_bytes)

        # Tampered signature fails Ed25519 verification.
        sig_path = bundle_dir / "manifest.sig"
        sig_bytes = bytearray(sig_path.read_bytes())
        sig_bytes[0] ^= 0xFF
        sig_path.write_bytes(bytes(sig_bytes))
        with self.assertRaises(iiv.InstallerTrustError):
            iiv.verify_image_for_install(str(bundle_dir), keys)

    def test_live_usb_trust_path_traversal_symlink_and_system_path_refusal(self) -> None:
        for bad_rel in ("", "../escape", "/etc/passwd", "a/../b", "a\\b", "a\x00b"):
            with self.assertRaises(lut.LiveUsbTrustError, msg=repr(bad_rel)):
                lut._validate_rel_path(bad_rel)

        dev_link = self.tmp / "usb-dev-link"
        dev_link.symlink_to("/dev/null")
        for bad_sys in ("/dev/null", "/proc/self/cmdline", "/sys/kernel", str(dev_link), str(self.tmp / ".." / ".." / ".." / "dev" / "null")):
            with self.assertRaises(lut.LiveUsbTrustError, msg=bad_sys):
                lut._reject_forbidden_system_path(bad_sys)

        usb_dir = self.tmp / "usb-real"
        usb_dir.mkdir(mode=0o700)
        sym_usb = self.tmp / "usb-sym"
        sym_usb.symlink_to(usb_dir)
        with self.assertRaises(lut.LiveUsbTrustError):
            lut.verify_live_usb_tree(str(sym_usb), {})
        with self.assertRaises(lut.LiveUsbTrustError):
            lut.verify_live_usb_tree("/dev", {})

    def test_installer_security_gate_policy_recovery_key_0600_and_symlinks(self) -> None:
        pol = isg.default_installer_security_policy()
        validated = isg.validate_installer_security_policy(pol)
        self.assertTrue(validated["encryption"]["enabled"])
        self.assertTrue(validated["updates"]["updates_enabled"])
        self.assertFalse(validated["privacy"]["telemetry_enabled"])
        self.assertFalse(validated["account"]["online_account_required"])

        # Disabling encryption or updates without explicit opt-out fails closed.
        bad_enc = copy.deepcopy(pol)
        bad_enc["encryption"]["enabled"] = False
        with self.assertRaises(isg.InstallerSecurityGateError):
            isg.validate_installer_security_policy(bad_enc)

        bad_upd = copy.deepcopy(pol)
        bad_upd["updates"]["updates_enabled"] = False
        with self.assertRaises(isg.InstallerSecurityGateError):
            isg.validate_installer_security_policy(bad_upd)

        # Forbidden secret keys or telemetry_enabled=True fail closed.
        bad_sec = copy.deepcopy(pol)
        bad_sec["encryption"]["passphrase"] = "not-allowed"
        with self.assertRaises(isg.InstallerSecurityGateError):
            isg.validate_installer_security_policy(bad_sec)

        bad_tel = copy.deepcopy(pol)
        bad_tel["privacy"]["telemetry_enabled"] = True
        with self.assertRaises(isg.InstallerSecurityGateError):
            isg.validate_installer_security_policy(bad_tel)

        # export_recovery_key writes exact 0600 file and returns a secret-free receipt.
        rk_dir = self.tmp / "recovery"
        rk_dir.mkdir(mode=0o700)
        receipt = isg.export_recovery_key(str(rk_dir))
        rk_path = Path(receipt["exported_path"])
        self.assertEqual(stat.S_IMODE(rk_path.stat().st_mode), 0o600)
        rk_text = rk_path.read_text(encoding="utf-8")
        self.assertIn("recovery_key=", rk_text)
        raw_key = [ln.split("=", 1)[1].strip() for ln in rk_text.splitlines() if ln.startswith("recovery_key=")][0]
        self.assertNotIn(raw_key, json.dumps(receipt))

        # Symlinked out_dir, /dev, and symlink-to-/dev refused fail-closed.
        sym_rk = self.tmp / "sym-recovery"
        sym_rk.symlink_to(rk_dir)
        with self.assertRaises(isg.InstallerSecurityGateError):
            isg.export_recovery_key(str(sym_rk))
        dev_link = self.tmp / "gate-dev-link"
        dev_link.symlink_to("/dev")
        for bad_dir in ("/dev", "/proc", "/sys", str(dev_link)):
            with self.assertRaises(isg.InstallerSecurityGateError, msg=bad_dir):
                isg.export_recovery_key(bad_dir)

    def test_spdx_and_zero_network_invariants(self) -> None:
        targets = [
            SCANNER_DIR / "crash_rollback.py",
            SCANNER_DIR / "live_usb_trust.py",
            SCANNER_DIR / "installer_image_verify.py",
            SCANNER_DIR / "installer_security_gate.py",
            Path(__file__).resolve(),
        ]
        for path in targets:
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 SPDX in {path}")
            bad = _imported_roots(path) & FORBIDDEN_NET_MODULES
            self.assertEqual(bad, set(), f"unexpected network/socket imports in {path}: {sorted(bad)}")


if __name__ == "__main__":
    unittest.main()
