#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract tests for 5 security/scanner-proto/ modules:
  - quarantine.py
  - release_security_audit.py
  - release_security_preflight.py
  - sandbox.py
  - secret_leak_audit.py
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

import quarantine
import release_security_audit
import release_security_preflight
import sandbox
import secret_leak_audit

TARGETS = (
    "quarantine.py",
    "release_security_audit.py",
    "release_security_preflight.py",
    "sandbox.py",
    "secret_leak_audit.py",
)

FORBIDDEN_NET_IMPORTS = frozenset({
    "urllib", "urllib.request", "http", "http.client", "socket", "requests", "ftplib", "smtplib",
})


class QuarantineReleaseSandboxLeakStrictParityContractTest(unittest.TestCase):
    def test_spdx_zero_network_and_umask_markers(self) -> None:
        for name in TARGETS:
            text = (SP / name).read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text, name)
            if name != "quarantine.py":
                self.assertIn("os.umask(0o077)", text, name)
            tree = ast.parse(text, filename=name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS, name)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS, name)

    def test_strict_path_boundaries_across_all_five_modules(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-qrsl-strict-") as td:
            fifo = Path(td) / "pipe.dat"
            os.mkfifo(fifo)
            reg = Path(td) / "reg.txt"
            reg.write_text("x", encoding="utf-8")
            non_dir = reg / "child"

            for raw_bad in ("", "   ", "bad\x07.json"):
                with self.assertRaises(quarantine.QuarantineError):
                    quarantine._check_safe_path(raw_bad, "test")
                with self.assertRaises(release_security_audit.ReleaseAuditError):
                    release_security_audit._parse_cli_path(raw_bad, "test")
                with self.assertRaises(release_security_preflight.PreflightError):
                    release_security_preflight._parse_cli_path(raw_bad, "test")
                with self.assertRaises(ValueError):
                    secret_leak_audit._parse_cli_path(raw_bad, "test")

            for bad_s in ("   ", "/tmp/../etc/x", "/proc/self/cmdline", "bad\x07.json", str(fifo), str(non_dir)):
                with self.assertRaises(quarantine.QuarantineError):
                    quarantine._check_safe_path(bad_s, "test")
                with self.assertRaises(release_security_audit.ReleaseAuditError):
                    release_security_audit._check_safe_path(Path(bad_s), "test")
                with self.assertRaises(release_security_preflight.PreflightError):
                    release_security_preflight._check_safe_path(Path(bad_s), "test")
                with self.assertRaises(ValueError):
                    secret_leak_audit._check_safe_path(Path(bad_s), "test")

            self.assertEqual(sandbox._read_file("   "), "")
            self.assertEqual(sandbox._read_file(str(fifo)), "")
            self.assertEqual(sandbox._read_file("bad\x07"), "")

    def test_cli_entrypoints_fail_closed_with_exit_2_on_bad_paths(self) -> None:
        for cmd in (
            [sys.executable, str(SP / "secret_leak_audit.py"), "--repo-root", ""],
            [sys.executable, str(SP / "secret_leak_audit.py"), "--repo-root", "   "],
            [sys.executable, str(SP / "secret_leak_audit.py"), "--out", ""],
            [sys.executable, str(SP / "secret_leak_audit.py"), "--out", "   "],
            [sys.executable, str(SP / "release_security_audit.py"), "--repo-root", "   "],
            [sys.executable, str(SP / "release_security_preflight.py"), "--repo-root", "   "],
        ):
            proc = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual(proc.returncode, 2, f"expected exit 2 for {cmd}: {proc.stderr}")


if __name__ == "__main__":
    unittest.main()
