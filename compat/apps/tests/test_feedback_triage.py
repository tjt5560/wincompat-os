#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host unit tests for compat/apps/feedback_triage.py."""

from __future__ import annotations

import ast
import io
import json
import os
import pathlib
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "compat" / "apps"))

import compat_report as cr  # noqa: E402
import feedback_triage as ft  # noqa: E402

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


def _write_verified_report(dest: pathlib.Path, *, app_id: str, app_version: str, status: str, comment: str) -> None:
    payload = cr.build_report_preview(
        app_id=app_id,
        app_version=app_version,
        wcos_version="wcos-live",
        wine_version="wine-offline",
        observed_status=status,
        gpu_tier="Desktop-only",
        comment=comment,
    )
    cr.export_opt_in_report(payload, dest, opt_in=True)


class FeedbackTriageTests(unittest.TestCase):
    def test_triage_all_four_buckets_deterministic_and_clean(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-ft-") as td:
            base = pathlib.Path(td)
            inbox = base / "inbox"
            inbox.mkdir()

            _write_verified_report(inbox / "r1.json", app_id="putty-0.85", app_version="0.85", status="works", comment="Clean launch")
            _write_verified_report(inbox / "r2.json", app_id="sqlitebrowser-3.13.1-x86", app_version="3.13.1", status="unstable", comment="Crashed on open")
            _write_verified_report(inbox / "r3.json", app_id="7zip-7zr-26.06", app_version="26.06", status="not_working", comment="Unexpected exit")
            _write_verified_report(inbox / "r4.json", app_id="custom-app-1.0", app_version="1.0", status="works", comment="Portable build ok")

            s1 = ft.triage_feedback([inbox])
            s2 = ft.triage_feedback([inbox / "r4.json", inbox / "r1.json", inbox / "r3.json", inbox / "r2.json"])
            self.assertEqual(s1, s2)
            self.assertEqual(s1["schema"], "wcos-compat-feedback-triage-v1")
            self.assertEqual(s1["total_reports"], 4)
            self.assertEqual(s1["counts"], {
                "confirmed_works": 1,
                "known_unstable": 1,
                "new_regression": 1,
                "unknown_app": 1,
            })

            out_json = base / "triage.json"
            out_md = base / "triage.md"
            rc = ft.main([str(inbox), "--out-json", str(out_json), "--out-md", str(out_md)])
            self.assertEqual(rc, 0)
            self.assertEqual(stat.S_IMODE(os.lstat(out_json).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(out_md).st_mode), 0o600)

            md = out_md.read_text(encoding="utf-8")
            self.assertIn("New Regressions (Action Needed) (1)", md)
            self.assertIn("7zip-7zr-26.06", md)
            self.assertIn("sqlitebrowser-3.13.1-x86", md)
            self.assertIn("custom-app-1.0", md)
            # No local paths or filenames leaked into summary
            for forbidden in ("/tmp/", "/home/", "r1.json", "inbox"):
                self.assertNotIn(forbidden, md)
                self.assertNotIn(forbidden, out_json.read_text(encoding="utf-8"))

    def test_fails_closed_on_pii_extra_key_oversize_symlink_fifo_dev(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-ft-fail-") as td:
            base = pathlib.Path(td)

            # 1. Unredacted PII in report file fails closed
            pii_file = base / "pii.json"
            valid_payload = cr.build_report_preview(
                app_id="putty-0.85", app_version="0.85", wcos_version="wcos-live",
                wine_version="wine-offline", observed_status="works", comment="ok",
            )
            valid_payload["comment"] = "contact alice@example.com for details"
            pii_file.write_text(json.dumps(valid_payload), encoding="utf-8")
            with self.assertRaises(ValueError):
                ft.triage_feedback([pii_file])

            # 2. Extra unexpected key fails closed
            extra_file = base / "extra.json"
            bad_extra = dict(valid_payload, comment="clean", hostname="secret-pc")
            extra_file.write_text(json.dumps(bad_extra), encoding="utf-8")
            with self.assertRaises(ValueError):
                ft.triage_feedback([extra_file])

            # 3. Oversized (> 16 KiB) report fails closed
            big_file = base / "big.json"
            big_file.write_bytes(b" " * (16 * 1024 + 10))
            with self.assertRaises(ValueError):
                ft.triage_feedback([big_file])

            # 4. Symlink fails closed
            good = base / "good.json"
            _write_verified_report(good, app_id="putty-0.85", app_version="0.85", status="works", comment="ok")
            sym = base / "link.json"
            sym.symlink_to(good)
            with self.assertRaises(ValueError):
                ft.triage_feedback([sym])

            # 5. FIFO fails closed
            fifo = base / "pipe.json"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                ft.triage_feedback([fifo])

            # 6. /dev/null fails closed via CLI (exit 2)
            err = io.StringIO()
            with redirect_stderr(err):
                rc_dev = ft.main(["/dev/null"])
            self.assertEqual(rc_dev, 2)

    def test_zero_network_imports_ast(self) -> None:
        src = (REPO_ROOT / "compat" / "apps" / "feedback_triage.py").read_text(encoding="utf-8")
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
