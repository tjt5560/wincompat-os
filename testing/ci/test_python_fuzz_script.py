# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract tests for testing/ci/python_fuzz.sh.

Verifies bash syntax, temp-dir -artifact_prefix isolation (preventing
slow-unit-*/crash-* files from being written into security/scanner-proto/tests/),
per-unit -timeout bounding, and usage validation.
"""

from __future__ import annotations

import ast
import os
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "testing" / "ci" / "python_fuzz.sh"

FORBIDDEN_NET_MODULES = frozenset(
    {"urllib", "http", "requests", "httpx", "aiohttp", "socket", "ftplib", "smtplib", "ssl", "xmlrpc"}
)


class PythonFuzzScriptTests(unittest.TestCase):
    def test_bash_syntax_is_valid(self) -> None:
        res = subprocess.run(["bash", "-n", str(SCRIPT)], capture_output=True, text=True, timeout=10)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_isolates_libfuzzer_artifacts_in_temp_dir_and_bounds_unit_timeout(self) -> None:
        text = SCRIPT.read_text(encoding="utf-8")
        self.assertIn('ARTIFACTS="$(mktemp -d', text)
        self.assertIn('trap \'rm -rf "$ARTIFACTS"\' EXIT', text)
        self.assertIn('-artifact_prefix="$ARTIFACTS/${name}-"', text)
        self.assertIn('-timeout="$UNIT_TIMEOUT"', text)

    def test_rejects_invalid_budget_and_unit_timeout_args(self) -> None:
        res1 = subprocess.run(["bash", str(SCRIPT), "not-a-number"], capture_output=True, text=True, timeout=10)
        self.assertEqual(res1.returncode, 2)

        env = dict(os.environ)
        env["PYFUZZ_UNIT_TIMEOUT"] = "0"
        res2 = subprocess.run(["bash", str(SCRIPT), "1"], env=env, capture_output=True, text=True, timeout=10)
        self.assertEqual(res2.returncode, 2)

    def test_zero_network_imports(self) -> None:
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=str(Path(__file__)))
        roots: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    roots.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                roots.add(node.module.split(".")[0])
        self.assertEqual(roots & FORBIDDEN_NET_MODULES, set())


if __name__ == "__main__":
    unittest.main()
