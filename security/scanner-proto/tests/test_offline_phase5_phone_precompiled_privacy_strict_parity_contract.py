#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract tests for 5 security/scanner-proto/ modules:
  - offline_bundle.py
  - phase5_security_verify.py
  - phone_link.py
  - precompiled_rules.py
  - privacy_indicators.py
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

import offline_bundle
import phase5_security_verify
import phone_link
import precompiled_rules
import privacy_indicators

TARGETS = (
    "offline_bundle.py",
    "phase5_security_verify.py",
    "phone_link.py",
    "precompiled_rules.py",
    "privacy_indicators.py",
)

FORBIDDEN_NET_IMPORTS = frozenset({
    "urllib", "urllib.request", "http", "http.client", "requests", "ftplib", "smtplib",
})


class OfflinePhase5PhonePrecompiledPrivacyStrictParityContractTest(unittest.TestCase):
    def test_spdx_zero_network_and_umask_markers(self) -> None:
        for name in TARGETS:
            text = (SP / name).read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text, name)
            self.assertIn("os.umask(0o077)", text, name)
            self.assertNotIn("AF_INET", text, name)
            tree = ast.parse(text, filename=name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, name)
                        if name != "privacy_indicators.py":
                            self.assertNotEqual(top, "socket", name)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, name)
                    if name != "privacy_indicators.py":
                        self.assertNotEqual(top, "socket", name)

    def test_offline_phase5_and_precompiled_strict_path_boundaries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-oppp-strict-") as td:
            fifo = Path(td) / "pipe.dat"
            os.mkfifo(fifo)
            reg = Path(td) / "reg.txt"
            reg.write_text("x", encoding="utf-8")
            non_dir = str(reg / "child")

            for bad in ("", "   ", "/tmp/../etc/x", "/proc/self/cmdline", "bad\x07.json", str(fifo), non_dir):
                with self.assertRaises(offline_bundle.BundleError):
                    offline_bundle._check_safe_path(bad)
                with self.assertRaises(phase5_security_verify.Phase5SecurityVerifyError):
                    phase5_security_verify._reject_unsafe_path(bad, "test")
                with self.assertRaises(precompiled_rules.PrecompiledRulesError):
                    precompiled_rules._check_safe_path(bad)

    def test_phone_link_and_privacy_indicators_strict_path_and_cli_boundaries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-pl-pi-strict-") as td:
            fifo = Path(td) / "pipe.json"
            os.mkfifo(fifo)
            reg = Path(td) / "reg.txt"
            reg.write_text("x", encoding="utf-8")
            non_dir = reg / "child"

            for bad in (Path("   "), Path("/tmp/../etc/x"), Path("/dev/null"), Path("bad\x07.json"), fifo, non_dir):
                with self.assertRaises(ValueError):
                    phone_link._assert_safe_path(bad)
                with self.assertRaises(ValueError):
                    privacy_indicators._check_safe_path(bad)

            for cmd in (
                [sys.executable, str(SP / "phone_link.py"), "--state", "", "status"],
                [sys.executable, str(SP / "phone_link.py"), "--state", "   ", "status"],
                [sys.executable, str(SP / "phone_link.py"), "--state", str(fifo), "status"],
                [sys.executable, str(SP / "phone_link.py"), "--state", str(Path(td) / "ok.json"), "enable", "--bind", "0.0.0.0"],
                [sys.executable, str(SP / "privacy_indicators.py"), "validate", ""],
                [sys.executable, str(SP / "privacy_indicators.py"), "validate", "   "],
                [sys.executable, str(SP / "privacy_indicators.py"), "snapshot", "--out", "   "],
                [sys.executable, str(SP / "privacy_indicators.py"), "serve", "--socket", "   "],
            ):
                proc = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True, timeout=30, check=False)
                self.assertEqual(proc.returncode, 2, f"expected exit 2 for {cmd}: {proc.stderr}")


if __name__ == "__main__":
    unittest.main()
