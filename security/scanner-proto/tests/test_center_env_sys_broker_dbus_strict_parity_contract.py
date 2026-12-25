#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract tests for 5 security/scanner-proto/ CLI modules:
  - security_center_status.py
  - security_env_preflight.py
  - security_system_check.py
  - wcos_broker.py
  - wcos_dbus.py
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

import security_center_status
import security_env_preflight
import security_system_check
import wcos_broker
import wcos_dbus

TARGETS = (
    "security_center_status.py",
    "security_env_preflight.py",
    "security_system_check.py",
    "wcos_broker.py",
    "wcos_dbus.py",
)

FORBIDDEN_NET_IMPORTS = frozenset({
    "urllib", "urllib.request", "http", "http.client", "requests", "ftplib", "smtplib",
})


class CenterEnvSysBrokerDbusStrictParityContractTest(unittest.TestCase):
    def test_spdx_umask_and_zero_http_network_imports(self) -> None:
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

    def test_strict_path_boundaries_across_all_five_modules(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-cesbd-strict-") as td:
            fifo = Path(td) / "pipe.dat"
            os.mkfifo(fifo)
            reg = Path(td) / "reg.txt"
            reg.write_text("x", encoding="utf-8")
            non_dir = reg / "child"

            for bad_s in ("", "   ", "/tmp/../etc/x", "/proc/self/cmdline", "bad\x07.json", str(fifo), str(non_dir)):
                with self.assertRaises(ValueError):
                    security_center_status._check_safe_path(bad_s, "test", check_final_symlink=True)
                with self.assertRaises(security_env_preflight.EnvPreflightError):
                    security_env_preflight._check_safe_path(bad_s, "test")
                with self.assertRaises(security_system_check.SecuritySystemCheckError):
                    security_system_check._validate_safe_path(bad_s, label="test")
                with self.assertRaises(wcos_broker.BrokerError):
                    wcos_broker._check_safe_path(bad_s, "test", check_final_symlink=True)
                with self.assertRaises(ValueError):
                    wcos_dbus._check_safe_path(bad_s, "test", check_final_symlink=True)

    def test_cli_entrypoints_fail_closed_with_exit_2_on_bad_paths(self) -> None:
        for cmd in (
            [sys.executable, str(SP / "security_center_status.py"), "--defs-dir", "   "],
            [sys.executable, str(SP / "security_env_preflight.py"), "--repo-root", ""],
            [sys.executable, str(SP / "security_env_preflight.py"), "--out", "   "],
            [sys.executable, str(SP / "security_system_check.py"), "--state-dir", "   "],
            [sys.executable, str(SP / "wcos_broker.py"), "status", "--store", "   "],
            [sys.executable, str(SP / "wcos_dbus.py"), "--config", ""],
        ):
            proc = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual(proc.returncode, 2, f"expected exit 2 for {cmd}: {proc.stderr}")


if __name__ == "__main__":
    unittest.main()
