#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract test for top-level testing/smoke/ runners and phase6/phase7 exit scripts."""

import ast
import os
import py_compile
import re
import stat
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

TARGET_FILES = (
    "testing/smoke/smoke.py",
    "testing/smoke/corpus_signoff.py",
    "testing/smoke/data_partition_guest.py",
    "testing/smoke/data_partition_layout.py",
    "testing/smoke/desktop_reference.sh",
    "testing/smoke/desktop_screenshot.py",
    "testing/smoke/desktop_window.py",
    "testing/smoke/explorer_desktop.py",
    "testing/smoke/network_quiet.py",
    "testing/smoke/phase3_signoff_check.py",
    "testing/smoke/phase4_signoff_check.py",
    "testing/smoke/shell_live.py",
    "testing/smoke/shell_quiet.py",
    "testing/smoke/shell_scroll.py",
    "testing/smoke/shell_session.py",
    "testing/smoke/shell_themes.py",
    "testing/smoke/trend_report.py",
    "testing/phase6/check_phase6_exits.py",
    "testing/phase7/check_phase7_exits.py",
    "testing/phase7/generate_phase7_signoff.py",
)

FORBIDDEN_NET_IMPORTS = {
    "aiohttp",
    "ftplib",
    "http",
    "httpx",
    "requests",
    "smtplib",
    "urllib",
    "urllib3",
}

FORBIDDEN_HOST_PATTERNS = (
    re.compile(r"/home/" + "box", re.IGNORECASE),
    re.compile(r"/workspace/" + "wincompat-os", re.IGNORECASE),
    re.compile(r"C:\\" + "Users" + r"\\", re.IGNORECASE),
    re.compile(r"C:/" + "Users/", re.IGNORECASE),
)


class TestSmokeRunnersAndPhase6Phase7ScriptsParityContract(unittest.TestCase):
    def test_spdx_modes_and_zero_host_path_hygiene(self) -> None:
        self.assertEqual(len(TARGET_FILES), 20)
        for rel in TARGET_FILES:
            path = REPO_ROOT / rel
            self.assertTrue(path.is_file(), f"Missing target file: {rel}")
            text = path.read_text(encoding="utf-8")
            lines = text.splitlines()
            self.assertTrue(lines, f"{rel} is empty")
            self.assertTrue(
                any("SPDX-License-Identifier:" in l for l in lines[:10]),
                f"{rel} missing SPDX header",
            )
            if lines[0].startswith("#!"):
                mode = stat.S_IMODE(path.stat().st_mode)
                self.assertEqual(mode, 0o755, f"{rel} has shebang but mode is {oct(mode)}")
            for pat in FORBIDDEN_HOST_PATTERNS:
                self.assertIsNone(
                    pat.search(text),
                    f"{rel} matched forbidden host/PII pattern {pat.pattern}",
                )

    def test_python_and_shell_syntax_and_offline_imports(self) -> None:
        for rel in TARGET_FILES:
            path = REPO_ROOT / rel
            text = path.read_text(encoding="utf-8")
            if rel.endswith(".py"):
                py_compile.compile(str(path), doraise=True)
                tree = ast.parse(text, filename=rel)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS, rel)
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS, rel)
            elif rel.endswith(".sh"):
                res = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True, check=False)
                self.assertEqual(res.returncode, 0, f"bash -n failed for {rel}: {res.stderr}")
                self.assertIn("set -euo pipefail", text, f"{rel} must set -euo pipefail")

    def test_core_runner_and_phase_cli_offline_nonroot_help(self) -> None:
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env["HOME"] = "/nonexistent"
        checks = (
            ("testing/smoke/smoke.py", "--require-non-root"),
            ("testing/phase6/check_phase6_exits.py", "--strict-spdx"),
            ("testing/phase7/check_phase7_exits.py", "--strict-spdx"),
            ("testing/phase7/generate_phase7_signoff.py", "--evidence"),
        )
        for rel, expected_flag in checks:
            res = subprocess.run(
                [sys.executable, str(REPO_ROOT / rel), "--help"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"{rel} --help failed: {res.stderr}")
            self.assertIn(expected_flag, res.stdout, f"{rel} --help missing {expected_flag}")


if __name__ == "__main__":
    unittest.main()
