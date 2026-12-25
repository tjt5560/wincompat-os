#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed parity contract for
live_usb_trust.py, offline_bundle.py, security_system_check.py, and security_center_status.py."""
from __future__ import annotations

import ast
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
PROTO_DIR = REPO_ROOT / "security" / "scanner-proto"
sys.path.insert(0, str(PROTO_DIR))

import live_usb_trust as lut  # noqa: E402
import offline_bundle as ob  # noqa: E402
import security_center_status as scs  # noqa: E402
import security_system_check as ssc  # noqa: E402

FORBIDDEN_NET_IMPORTS = {
    "socket",
    "urllib",
    "http",
    "ftplib",
    "smtplib",
    "xmlrpc",
    "requests",
    "aiohttp",
    "httpx",
}

TARGET_MODULES = [
    PROTO_DIR / "live_usb_trust.py",
    PROTO_DIR / "offline_bundle.py",
    PROTO_DIR / "security_system_check.py",
    PROTO_DIR / "security_center_status.py",
]


class LiveUsbOfflineBundleSysCheckAndCenterBaremetalContract(unittest.TestCase):
    def test_spdx_headers_and_zero_network_imports(self) -> None:
        for path in TARGET_MODULES:
            head = path.read_text(encoding="utf-8").splitlines()[:3]
            self.assertTrue(
                any("SPDX-License-Identifier: MPL-2.0" in ln for ln in head),
                f"missing MPL-2.0 SPDX in {path}",
            )
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)

    def test_live_usb_trust_readonly_usb_dir_0o000_log_and_pii_scrub(self) -> None:
        fake_user = "fakeusb" + "user41"
        win_path = f"C:\\Users\\{fake_user}\\..\\usb.log"
        self.assertNotIn(fake_user, lut._scrub_user_path(win_path))
        self.assertNotIn(fake_user, lut._scrub_user_path(f"/mnt/{fake_user}/usb.log"))

        with tempfile.TemporaryDirectory() as td:
            ro_usb = Path(td) / "ro_usb"
            ro_usb.mkdir(mode=0o700)
            os.chmod(ro_usb, 0o555)
            try:
                with self.assertRaises(lut.LiveUsbTrustError):
                    lut.save_redacted_log_to_usb("installer failed\n", str(ro_usb))
                self.assertEqual(list(ro_usb.iterdir()), [])
            finally:
                os.chmod(ro_usb, 0o700)

            unreadable = Path(td) / "in.log"
            unreadable.write_text("clean log\n", encoding="utf-8")
            os.chmod(unreadable, 0o000)
            try:
                p = subprocess.run(
                    [sys.executable, str(PROTO_DIR / "live_usb_trust.py"), "audit-log", "--log", str(unreadable)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(p.returncode, 2)
            finally:
                os.chmod(unreadable, 0o600)

            p_win = subprocess.run(
                [sys.executable, str(PROTO_DIR / "live_usb_trust.py"), "audit-log", "--log", win_path],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_win.returncode, 2)
            self.assertNotIn(fake_user, p_win.stderr)

    def test_offline_bundle_readonly_dir_0o000_bundle_and_pii_scrub(self) -> None:
        fake_user = "fakeob" + "user42"
        win_path = f"C:\\Users\\{fake_user}\\..\\bundle.tar.gz"
        self.assertNotIn(fake_user, ob._scrub_user_path(win_path))

        with tempfile.TemporaryDirectory() as td:
            ro_out = Path(td) / "ro_out"
            ro_out.mkdir(mode=0o700)
            os.chmod(ro_out, 0o555)
            try:
                with self.assertRaises(ob.BundleError):
                    ob._assert_writable_dir(str(ro_out), "output directory")
                self.assertEqual(list(ro_out.iterdir()), [])
            finally:
                os.chmod(ro_out, 0o700)

            unreadable = Path(td) / "bundle.tar.gz"
            unreadable.write_bytes(b"not-a-tar")
            os.chmod(unreadable, 0o000)
            try:
                with self.assertRaises(ob.BundleError):
                    ob._open_bundle_nofollow(str(unreadable), 1024)
            finally:
                os.chmod(unreadable, 0o600)

            p_cli = subprocess.run(
                [
                    sys.executable,
                    str(PROTO_DIR / "offline_bundle.py"),
                    "verify",
                    "--bundle",
                    win_path,
                    "--keys",
                    td,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_cli.returncode, 2)
            self.assertNotIn(fake_user, p_cli.stderr)

    def test_security_system_check_0o000_rules_and_pii_scrub(self) -> None:
        fake_user = "fakesc" + "user43"
        win_path = f"C:\\Users\\{fake_user}\\..\\rules.yar"
        self.assertNotIn(fake_user, ssc._scrub_user_path(win_path))

        with tempfile.TemporaryDirectory() as td:
            unreadable = Path(td) / "rules.yar"
            unreadable.write_text("rule test_r { condition: false }\n", encoding="utf-8")
            os.chmod(unreadable, 0o000)
            try:
                with self.assertRaises(ssc.SecuritySystemCheckError):
                    ssc._read_regular_bytes_nofollow(unreadable, label="yara_rules")
            finally:
                os.chmod(unreadable, 0o600)

            # FIFO refusal
            fifo_path = Path(td) / "rules.fifo"
            os.mkfifo(fifo_path)
            with self.assertRaises(ssc.SecuritySystemCheckError):
                ssc._read_regular_bytes_nofollow(fifo_path, label="yara_rules")

    def test_security_center_status_0o000_fail_closed_and_pii_scrub(self) -> None:
        fake_user = "fakecenter" + "user44"
        win_path = f"C:\\Users\\{fake_user}\\..\\status.json"
        self.assertNotIn(fake_user, scs._scrub_user_path(win_path))

        with tempfile.TemporaryDirectory() as td:
            unreadable = Path(td) / "broker.json"
            unreadable.write_text('{"state":"ready","capabilities":[]}\n', encoding="utf-8")
            os.chmod(unreadable, 0o000)
            try:
                res = scs.summarize_protection(broker_status_path=str(unreadable))
                self.assertEqual(res["state"], "unavailable")
                self.assertTrue(res["degraded"])
                self.assertTrue(res["fail_closed"])
                self.assertEqual(res["degraded_reason"], "broker_status_unreadable")
            finally:
                os.chmod(unreadable, 0o600)

            p_cli = subprocess.run(
                [
                    sys.executable,
                    str(PROTO_DIR / "security_center_status.py"),
                    "--broker-status",
                    win_path,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_cli.returncode, 2)
            self.assertNotIn(fake_user, p_cli.stderr)


if __name__ == "__main__":
    unittest.main()
