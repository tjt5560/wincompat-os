#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract tests for 5 security CLI modules:
  - security/firewall/wcos_fw.py
  - security/scanner-proto/wcos_defs.py
  - security/scanner-proto/wcos_open_gate.py
  - security/scanner-proto/wcos_scan.py
  - security/scanner-proto/wcos_update_check.py
"""

import ast
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
FW_DIR = REPO / "security" / "firewall"
SP_DIR = REPO / "security" / "scanner-proto"
for d in (str(FW_DIR), str(SP_DIR)):
    if d not in sys.path:
        sys.path.insert(0, d)

import definitions
import wcos_defs
import wcos_fw
import wcos_open_gate
import wcos_scan
import wcos_update_check

TARGETS = (
    REPO / "security" / "firewall" / "wcos_fw.py",
    REPO / "security" / "scanner-proto" / "wcos_defs.py",
    REPO / "security" / "scanner-proto" / "wcos_open_gate.py",
    REPO / "security" / "scanner-proto" / "wcos_scan.py",
    REPO / "security" / "scanner-proto" / "wcos_update_check.py",
)


class FwDefsOpenGateScanUpdateStrictParityContractTest(unittest.TestCase):
    def test_spdx_and_umask_markers_present(self) -> None:
        for path in TARGETS:
            text = path.read_text(encoding="utf-8")
            self.assertTrue("SPDX-License-Identifier: MPL-2.0" in text or "SPDX-License-Identifier: MIT" in text, path.name)
            self.assertIn("os.umask(0o077)", text, path.name)
            # Confirm valid Python AST
            ast.parse(text, filename=str(path))

    def test_strict_path_boundaries_across_all_five_modules(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-fdosu-strict-") as td:
            fifo = Path(td) / "pipe.dat"
            os.mkfifo(fifo)
            reg = Path(td) / "reg.txt"
            reg.write_text("x", encoding="utf-8")
            non_dir = reg / "child"

            for bad_s in ("", "   ", "/tmp/../etc/x", "/proc/self/cmdline", "bad\x07.json", str(fifo), str(non_dir)):
                with self.assertRaises(wcos_fw.FirewallError):
                    wcos_fw._check_safe_path(bad_s, "test")
                with self.assertRaises(definitions.DefinitionsError):
                    wcos_defs._check_safe_path(bad_s, "test")
                with self.assertRaises(ValueError):
                    wcos_open_gate._check_safe_path(bad_s, "test", check_final_symlink=True)
                with self.assertRaises(wcos_scan.RuleError):
                    wcos_scan._check_safe_path(bad_s, "test", check_final_symlink=True)
                with self.assertRaises(OSError):
                    wcos_update_check._check_safe_path(bad_s, "test")

    def test_cli_entrypoints_fail_closed_with_exit_2_on_bad_paths(self) -> None:
        for cmd in (
            [sys.executable, str(FW_DIR / "wcos_fw.py"), "--state-dir", "   ", "status"],
            [sys.executable, str(SP_DIR / "wcos_defs.py"), "status", "--store", "   "],
            [sys.executable, str(SP_DIR / "wcos_open_gate.py"), "--config", ""],
            [sys.executable, str(SP_DIR / "wcos_open_gate.py"), "--config", "   "],
            [sys.executable, str(SP_DIR / "wcos_scan.py"), "quarantine", "list", "--store", "   "],
            [sys.executable, str(SP_DIR / "wcos_update_check.py"), "settings", "--setting-dir", "   "],
            [sys.executable, str(SP_DIR / "wcos_update_check.py"), "now", "--status-file", ""],
        ):
            proc = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual(proc.returncode, 2, f"expected exit 2 for {cmd}: {proc.stderr}")


if __name__ == "__main__":
    unittest.main()
