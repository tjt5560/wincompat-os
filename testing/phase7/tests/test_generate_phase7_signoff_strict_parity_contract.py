#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract tests for testing/phase7/generate_phase7_signoff.py."""

from __future__ import annotations

import ast
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
TARGET = REPO_ROOT / "testing" / "phase7" / "generate_phase7_signoff.py"
FORBIDDEN_NET = {"socket", "http", "urllib", "requests", "ssl", "ftplib", "smtplib"}


class GeneratePhase7SignoffStrictParityTest(unittest.TestCase):
    def test_declares_strict_guards_and_zero_network_imports(self) -> None:
        src = TARGET.read_text(encoding="utf-8")
        for tok in ("os.umask(0o077)", ".strip()", "S_ISFIFO", "os.lstat", "O_NOFOLLOW", "O_NONBLOCK", "O_CLOEXEC", "O_NOCTTY"):
            self.assertIn(tok, src)
        tree = ast.parse(src, filename=str(TARGET))
        roots: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    roots.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                roots.add(node.module.split(".")[0])
        self.assertEqual(roots & FORBIDDEN_NET, set())

    def test_cli_refuses_unsafe_evidence_and_out_paths_with_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            fifo = td_p / "ev.fifo"
            os.mkfifo(fifo, 0o600)
            regular_file = td_p / "not_a_dir"
            regular_file.write_text("x", encoding="utf-8")
            non_dir_child = regular_file / "child.json"
            sym = td_p / "ev.link"
            sym.symlink_to(regular_file)

            bad_values = [
                "",
                "   ",
                "/tmp/a\x07b",
                "/tmp/../etc/passwd",
                "/proc/self/status",
                str(fifo),
                str(sym),
                str(non_dir_child),
            ]
            for bad in bad_values:
                for argv in (["--evidence", bad, "--out", str(td_p / "out.md")], ["--evidence", str(regular_file), "--out", bad]):
                    res = subprocess.run(
                        [sys.executable, str(TARGET), *argv],
                        cwd=str(REPO_ROOT),
                        capture_output=True,
                        text=True,
                        timeout=15,
                        check=False,
                    )
                    self.assertEqual(
                        res.returncode,
                        2,
                        f"argv={argv!r} rc={res.returncode} stderr={res.stderr}",
                    )


if __name__ == "__main__":
    unittest.main()
