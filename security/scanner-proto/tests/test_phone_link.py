#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit & audit tests for P7-41 phone_link.py and P7-07/P7-09 Shell security parity."""

from __future__ import annotations

import ast
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
PROTO_DIR = TESTS_DIR.parent
REPO_ROOT = PROTO_DIR.parents[1]

if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

import phone_link as pl  # noqa: E402
import secret_leak_audit as sla  # noqa: E402

PHONE_MOD = PROTO_DIR / "phone_link.py"
QUICK_LOOK_RS = REPO_ROOT / "shell" / "native" / "src" / "quick_look.rs"
PRIVACY_TRAY_RS = REPO_ROOT / "shell" / "native" / "src" / "privacy_tray.rs"

FORBIDDEN_NET_IMPORTS = {
    "socket",
    "urllib",
    "urllib3",
    "http",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "ssl",
    "xmlrpc",
}


class PhoneLinkAndShellAuditTests(unittest.TestCase):
    def test_p7_41_off_by_default_lan_only_pairing_caps_and_instant_revoke(self) -> None:
        st = pl.default_state(now_unix=1766592000)
        self.assertFalse(st["enabled"])
        self.assertFalse(st["telemetry_enabled"])
        self.assertFalse(st["cloud_relay_enabled"])
        self.assertEqual(st["tls_min_version"], "TLSv1.3")

        # Rejects non-LAN and wildcard addresses
        for bad_ip in ("0.0.0.0", "::", "8.8.8.8", "127.0.0.1", "224.0.0.1", "bad"):
            self.assertFalse(pl.is_lan_only_address(bad_ip))
            with self.assertRaises(ValueError):
                pl.enable_service(st, bind_address=bad_ip, now_unix=1766592000)

        # Cannot pair while disabled
        with self.assertRaises(PermissionError):
            pl.start_pairing_session(st, now_unix=1766592000)

        # Enable on LAN RFC1918 IP
        pl.enable_service(st, bind_address="192.168.1.50", now_unix=1766592000)
        sess = pl.start_pairing_session(st, ttl_secs=120, now_unix=1766592005)
        self.assertIn("wcos-phone-link://pair?", sess["qr_payload"])

        fake_fp = "a" * 64
        # Wrong PIN aborts fail-closed
        with self.assertRaises(PermissionError):
            pl.complete_pairing(
                st,
                session_id=sess["session_id"],
                confirmed_pin="000000" if sess["sas_pin"] != "000000" else "999999",
                device_name="My Phone",
                peer_pubkey_sha256=fake_fp,
                now_unix=1766592010,
            )
        self.assertIsNone(st["pending_pairing"])

        # Expired pairing session aborts fail-closed
        sess2 = pl.start_pairing_session(st, ttl_secs=60, now_unix=1766592020)
        with self.assertRaises(PermissionError):
            pl.complete_pairing(
                st,
                session_id=sess2["session_id"],
                confirmed_pin=sess2["sas_pin"],
                device_name="My Phone",
                peer_pubkey_sha256=fake_fp,
                now_unix=1766592081,
            )

        # Valid pairing: all capabilities start deny-by-default
        sess3 = pl.start_pairing_session(st, ttl_secs=120, now_unix=1766592100)
        dev = pl.complete_pairing(
            st,
            session_id=sess3["session_id"],
            confirmed_pin=sess3["sas_pin"],
            device_name="Test Phone",
            peer_pubkey_sha256=fake_fp,
            now_unix=1766592110,
        )
        did = dev["device_id"]
        for cap in pl.CAPABILITIES:
            self.assertFalse(pl.check_capability(st, device_id=did, capability=cap))

        # Explicit per-capability toggle
        pl.set_capability(st, device_id=did, capability="notifications", allowed=True, now_unix=1766592115)
        self.assertTrue(pl.check_capability(st, device_id=did, capability="notifications"))
        self.assertFalse(pl.check_capability(st, device_id=did, capability="clipboard_sync"))

        # Instant unpair & revoke emits P7-26 receipt and denies immediately
        rev = pl.unpair_device(st, device_id=did, now_unix=1766592120)
        self.assertEqual(rev["status"], "revoked")
        self.assertEqual(rev["receipt_event"]["outcome"], "revoked")
        self.assertFalse(pl.check_capability(st, device_id=did, capability="notifications"))

    def test_p7_41_cli_atomic_0600_and_symlink_refusal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-plink-test-") as td:
            base = Path(td)
            st_file = base / "phone-link.json"
            for cmd in (
                [sys.executable, str(PHONE_MOD), "--help"],
                [sys.executable, str(PHONE_MOD), "--state", str(st_file), "status"],
                [sys.executable, str(PHONE_MOD), "--state", str(st_file), "enable", "--bind", "10.0.0.42"],
                [sys.executable, str(PHONE_MOD), "--state", str(st_file), "pair-start"],
                [sys.executable, str(PHONE_MOD), "--state", str(st_file), "disable"],
            ):
                r = subprocess.run(cmd, capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, f"{cmd}: {r.stderr}")
            self.assertEqual(stat.S_IMODE(st_file.stat().st_mode), 0o600)

            sym = base / "sym.json"
            sym.symlink_to(st_file)
            with self.assertRaises(ValueError):
                pl.load_state(sym)
            with self.assertRaises(ValueError):
                pl.save_state_atomic(sym, pl.default_state())

    def test_p7_07_and_p7_09_shell_audit_invariants_and_zero_network_ast(self) -> None:
        ql_src = QUICK_LOOK_RS.read_text(encoding="utf-8")
        self.assertIn("--unshare-all", ql_src)
        self.assertIn("--unshare-net", ql_src)
        self.assertIn("--ro-bind", ql_src)
        self.assertIn("PreviewKind::Unsupported", ql_src)
        self.assertIn("symlink_metadata", ql_src)

        pt_src = PRIVACY_TRAY_RS.read_text(encoding="utf-8")
        self.assertIn("wcos-privacy-indicators-v1", pt_src)
        self.assertIn("telemetry_enabled", pt_src)
        self.assertIn("PrivacyBadge::Degraded", pt_src)
        self.assertIn("symlink_metadata", pt_src)

        for path in (PHONE_MOD, Path(__file__).resolve()):
            src = path.read_text(encoding="utf-8")
            self.assertTrue(src.startswith("#!/usr/bin/env python3\n"))
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:300])
            self.assertTrue(os.access(path, os.X_OK))
            self.assertEqual(sla.scan_text_for_secrets(path.name, src), [])
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)


if __name__ == "__main__":
    unittest.main()
