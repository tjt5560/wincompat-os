#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract tests for 5 security/scanner-proto/ modules:
  - installer_image_verify.py
  - installer_security_gate.py
  - license_inventory.py
  - live_usb_trust.py
  - nearby_drop.py
"""

import ast
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
SP = REPO / "security" / "scanner-proto"
if str(SP) not in sys.path:
    sys.path.insert(0, str(SP))

import installer_image_verify
import installer_security_gate
import license_inventory
import live_usb_trust
import nearby_drop

TARGETS = (
    "installer_image_verify.py",
    "installer_security_gate.py",
    "license_inventory.py",
    "live_usb_trust.py",
    "nearby_drop.py",
)

FORBIDDEN_NET_IMPORTS = frozenset({
    "urllib", "urllib.request", "http", "http.client", "socket", "requests", "ftplib", "smtplib",
})


class InstallerLicenseLiveUsbNearbyStrictParityContractTest(unittest.TestCase):
    def test_spdx_zero_network_and_umask_markers(self) -> None:
        for name in TARGETS:
            text = (SP / name).read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text, name)
            self.assertIn("os.umask(0o077)", text, name)
            tree = ast.parse(text, filename=name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS, name)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS, name)

    def test_installer_verify_gate_and_live_usb_reject_whitespace_control_and_fifo(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-iln-strict-") as td:
            fifo = Path(td) / "pipe.dat"
            os.mkfifo(fifo)
            reg = Path(td) / "reg.txt"
            reg.write_text("x", encoding="utf-8")
            non_dir = str(reg / "child")

            for bad in ("", "   ", "/tmp/../etc/x", "/proc/self/cmdline", "bad\x07.json", str(fifo), non_dir):
                with self.assertRaises(installer_image_verify.InstallerTrustError):
                    installer_image_verify._check_safe_path(bad)
                with self.assertRaises(installer_security_gate.InstallerSecurityGateError):
                    installer_security_gate._assert_safe_path(bad)
                with self.assertRaises(live_usb_trust.LiveUsbTrustError):
                    live_usb_trust._reject_forbidden_system_path(bad)

    def test_license_inventory_and_nearby_drop_strict_path_and_cli_boundaries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-lic-drop-strict-") as td:
            fifo = Path(td) / "pipe.json"
            os.mkfifo(fifo)
            reg = Path(td) / "reg.txt"
            reg.write_text("x", encoding="utf-8")
            non_dir = reg / "child"

            for bad in (Path("   "), Path("/tmp/../etc/x"), Path("/dev/null"), Path("bad\x07.json"), fifo, non_dir):
                with self.assertRaises(ValueError):
                    license_inventory._check_safe_path(bad, "test")
                with self.assertRaises(ValueError):
                    nearby_drop._assert_safe_path(bad)

            for cmd in (
                [sys.executable, str(SP / "nearby_drop.py"), "--state", "", "status"],
                [sys.executable, str(SP / "nearby_drop.py"), "--state", "   ", "status"],
                [sys.executable, str(SP / "nearby_drop.py"), "--state", str(fifo), "status"],
                [sys.executable, str(SP / "nearby_drop.py"), "--state", str(Path(td) / "ok.json"), "enable", "--bind", "0.0.0.0"],
            ):
                proc = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True, timeout=30, check=False)
                self.assertEqual(proc.returncode, 2, f"expected exit 2 for {cmd}: {proc.stderr}")


if __name__ == "__main__":
    unittest.main()
