#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host unit tests for compat/apps/compat_cli.py."""

from __future__ import annotations

import ast
import io
import json
import os
import pathlib
import stat
import struct
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr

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
    "subprocess",
})


def _make_minimal_pe64(path: pathlib.Path) -> None:
    """Create a minimal valid-header x64 PE file for offline preflight testing."""
    buf = bytearray(0x100)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", buf, 0x84, 0x8664)  # IMAGE_FILE_MACHINE_AMD64
    path.write_bytes(bytes(buf))


class CompatCliTests(unittest.TestCase):
    def test_search_returns_works_and_unstable_metadata(self) -> None:
        hits = cli.search_apps("sqlite")
        ids = {a["id"] for a in hits}
        self.assertIn("sqlitebrowser-3.13.1-x86", ids)
        self.assertIn("sqlite-tools-3.55.0", ids)

        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli.main(["search", "putty"])
        self.assertEqual(rc, 0)
        txt = out.getvalue()
        self.assertIn("putty-0.85", txt)
        self.assertIn("Works", txt)
        self.assertIn("gpu=", txt)
        self.assertIn("d3d=", txt)

    def test_check_exe_msi_and_fail_closed_symlink_dev_fifo(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-cli-chk-") as td:
            base = pathlib.Path(td)
            exe = base / "DB Browser for SQLite.exe"
            _make_minimal_pe64(exe)
            res = cli.check_file(exe)
            self.assertTrue(res["ok"])
            self.assertEqual(res["matched_app"]["id"], "sqlitebrowser-3.13.1-x86")
            self.assertEqual(res["alternative"]["id"], "sqlite-tools-3.55.0")
            self.assertIn("wcos-run ", res["wcos_run_command"])

            msi = base / "sample.msi"
            msi.write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 64)
            msi_res = cli.check_file(msi)
            self.assertIsNone(msi_res["wcos_run_command"])

            # Fail closed on symlink, FIFO, and /dev/null
            sym = base / "link.exe"
            sym.symlink_to(exe)
            with self.assertRaises(ValueError):
                cli.check_file(sym)

            fifo = base / "pipe.exe"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                cli.check_file(fifo)

            err = io.StringIO()
            with redirect_stderr(err):
                rc_dev = cli.main(["check", "/dev/null"])
            self.assertEqual(rc_dev, 2)

    def test_report_preview_and_opt_in_save_0600(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-cli-rep-") as td:
            out_file = pathlib.Path(td) / "feedback.json"

            # Refuses --save without --opt-in
            err = io.StringIO()
            with redirect_stderr(err):
                rc_no = cli.main([
                    "report", "--app", "putty-0.85", "--status", "works",
                    "--comment", "email test@example.com on /home/alice/file",
                    "--save", str(out_file),
                ])
            self.assertEqual(rc_no, 2)
            self.assertFalse(out_file.exists())

            # Succeeds with --opt-in, redacts PII, writes 0600
            out = io.StringIO()
            err2 = io.StringIO()
            with redirect_stdout(out), redirect_stderr(err2):
                rc_ok = cli.main([
                    "report", "--app", "putty-0.85", "--status", "works",
                    "--comment", "email test@example.com on /home/alice/file",
                    "--save", str(out_file), "--opt-in",
                ])
            self.assertEqual(rc_ok, 0)
            self.assertTrue(out_file.is_file())
            self.assertEqual(stat.S_IMODE(os.lstat(out_file).st_mode), 0o600)
            raw = out_file.read_text(encoding="utf-8")
            self.assertNotIn("test@example.com", raw)
            self.assertNotIn("/home/alice", raw)
            parsed = json.loads(raw)
            self.assertEqual(parsed["schema"], "wcos-compat-report-v1")
            self.assertEqual(parsed["app_id"], "putty-0.85")

    def test_zero_network_imports_ast(self) -> None:
        src = (REPO_ROOT / "compat" / "apps" / "compat_cli.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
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
