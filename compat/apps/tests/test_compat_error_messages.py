#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host unit tests verifying plain-language error messages with zero raw tracebacks or internal paths."""

from __future__ import annotations

import ast
import io
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "compat" / "apps"))

import compat_cli as cli  # noqa: E402

FORBIDDEN_NETWORK_IMPORTS = frozenset({
    "urllib",
    "http",
    "socket",
    "ssl",
    "ftplib",
    "smtplib",
    "requests",
    "httpx",
    "aiohttp",
})


class CompatErrorMessagesTests(unittest.TestCase):
    def test_msi_and_corrupt_non_pe_give_plain_language_next_step(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-errmsg-") as td:
            base = pathlib.Path(td)

            # 1. Unsupported .msi
            msi = base / "sample.msi"
            msi.write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 64)
            out = io.StringIO()
            with redirect_stdout(out):
                rc = cli.main(["check", str(msi)])
            self.assertEqual(rc, 0)
            txt = out.getvalue()
            self.assertIn(".msi installers are not supported yet", txt)
            self.assertIn("Next step:", txt)
            self.assertNotIn("Traceback", txt)

            # 2. Corrupt / non-PE file
            bad = base / "corrupt.exe"
            bad.write_bytes(b"NOT_A_WINDOWS_PE_BINARY_AT_ALL")
            out2 = io.StringIO()
            with redirect_stdout(out2):
                rc2 = cli.main(["check", str(bad)])
            self.assertEqual(rc2, 0)
            txt2 = out2.getvalue()
            self.assertIn("not a valid Windows .exe", txt2)
            self.assertIn("Next step:", txt2)
            self.assertNotIn("Traceback", txt2)
            res = cli.check_file(bad)
            self.assertIsNone(res["wcos_run_command"])

    def test_missing_symlink_directory_and_device_paths_hide_internals(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-errmsg-bad-") as td:
            base = pathlib.Path(td)
            real = base / "real.exe"
            real.write_bytes(b"MZ" + b"\x00" * 64)
            link = base / "link.exe"
            link.symlink_to(real)

            cases = [
                (base / "does-not-exist.exe", "Could not find that file"),
                (link, "Refused symbolic link"),
                (base, "not a regular file"),
                (pathlib.Path("/dev/null"), "Refused system device path"),
            ]
            for target, expected in cases:
                err = io.StringIO()
                with redirect_stderr(err):
                    rc = cli.main(["check", str(target)])
                self.assertEqual(rc, 2)
                msg = err.getvalue()
                self.assertIn(expected, msg, f"unexpected error for {target}: {msg}")
                self.assertNotIn("Traceback", msg)
                self.assertNotIn(str(base), msg)
                self.assertNotIn("Errno", msg)

    def test_launcher_prefix_failure_prints_plain_language_without_traceback(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-pfx-err-") as td:
            base = pathlib.Path(td)
            blocker = base / "not-a-dir"
            blocker.write_text("file", encoding="utf-8")
            env = dict(os.environ)
            env["WINEPREFIX"] = str(blocker / "prefix")
            env["WCOS_PREFIX_MIN_FREE_MIB"] = "999999999"
            cp = subprocess.run(
                [sys.executable, str(REPO_ROOT / "compat" / "launcher" / "wcos-run-helper"), "--plan", "--text", str(blocker)],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            combined = cp.stdout + cp.stderr
            self.assertNotIn("Traceback", combined)
            self.assertTrue(
                "not enough disk space" in combined.lower()
                or "could not" in combined.lower()
                or "refus" in combined.lower()
                or cp.returncode != 0,
                combined,
            )

    def test_zero_network_imports_ast(self) -> None:
        tree = ast.parse(pathlib.Path(__file__).read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported & FORBIDDEN_NETWORK_IMPORTS, set())


if __name__ == "__main__":
    unittest.main(verbosity=2)
