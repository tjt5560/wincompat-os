#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host unit tests for compat/apps/compat_report.py."""

from __future__ import annotations

import ast
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "compat" / "apps"))

import compat_report as cr  # noqa: E402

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


class CompatReportTests(unittest.TestCase):
    def test_preview_builds_exact_transparent_json_and_scrubs_pii(self) -> None:
        raw_comment = (
            "Opened /home/alice/docs/taxes.pdf and C:\\Users\\Alice\\Desktop\\a.exe on "
            "my-laptop-01, emailed alice@example.com from 192.168.1.42 with Bearer supersecret123 "
            "and UUID 12345678-1234-1234-1234-123456789abc"
        )
        payload = cr.build_report_preview(
            app_id="sqlitebrowser-3.13.1-x86",
            app_version="3.13.1",
            wcos_version="0.1.0",
            wine_version="10.0",
            observed_status="unstable",
            failed_checks=["launch", "crash"],
            alternative_installed=True,
            gpu_tier="virtual-kms",
            comment=raw_comment,
            extra_sensitive=("my-laptop-01",),
        )
        self.assertEqual(payload["schema"], cr.SCHEMA)
        self.assertEqual(set(payload.keys()), cr.ALLOWED_KEYS)
        preview = cr.format_preview_json(payload)
        for leaked in ("alice", "Desktop", "my-laptop-01", "example.com", "192.168.1.42", "supersecret123", "12345678-1234"):
            self.assertNotIn(leaked, preview)
        self.assertEqual(cr.verify_report_privacy(payload, extra_sensitive=("my-laptop-01",)), [])

    def test_opt_in_gate_blocks_export_by_default_and_allows_explicit_opt_in(self) -> None:
        payload = cr.build_report_preview(
            app_id="notepadpp-x64-8.9.9.1",
            app_version="8.9.9.1",
            wcos_version="0.1.0",
            wine_version="10.0",
            observed_status="works",
            gpu_tier="Desktop-only",
            comment="Opened and saved a text file cleanly.",
        )
        with tempfile.TemporaryDirectory(prefix="wcos-rep-") as td:
            out = pathlib.Path(td) / "report.json"
            with self.assertRaises(PermissionError):
                cr.export_opt_in_report(payload, out)
            self.assertFalse(out.exists())

            written = cr.export_opt_in_report(payload, out, opt_in=True)
            self.assertEqual(written, out)
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
            loaded, findings = cr.load_and_verify_report_file(out)
            self.assertEqual(findings, [])
            self.assertEqual(loaded, payload)

    def test_verifier_fails_closed_on_extra_keys_and_unredacted_pii(self) -> None:
        base = cr.build_report_preview(
            app_id="putty-0.85",
            app_version="0.85",
            wcos_version="0.1.0",
            wine_version="10.0",
            observed_status="works",
        )
        # 1. Extra forbidden key (e.g. hostname / machine_id)
        with_extra = dict(base, hostname="workstation-9", machine_id="abc")
        findings_extra = cr.verify_report_privacy(with_extra)
        self.assertTrue(any("forbidden/unexpected keys" in f for f in findings_extra), findings_extra)

        # 2. Raw unredacted email + personal path + IP injected directly
        dirty = dict(base, comment="Contact bob@corp.test at /home/bob/notes.txt from 10.0.0.5")
        findings_dirty = cr.verify_report_privacy(dirty)
        joined = "\n".join(findings_dirty)
        self.assertIn("email", joined)
        self.assertIn("unix_personal_path", joined)
        self.assertIn("ipv4", joined)

    def test_fail_closed_file_safety_symlink_fifo_and_dev_paths(self) -> None:
        payload = cr.build_report_preview(
            app_id="putty-0.85",
            app_version="0.85",
            wcos_version="0.1.0",
            wine_version="10.0",
            observed_status="works",
        )
        with tempfile.TemporaryDirectory(prefix="wcos-rep-fs-") as td:
            base = pathlib.Path(td)
            real = base / "real.json"
            cr.export_opt_in_report(payload, real, opt_in=True)

            link = base / "link.json"
            link.symlink_to(real)
            _d, f_link = cr.load_and_verify_report_file(link)
            self.assertTrue(any("symlink" in f for f in f_link), f_link)
            with self.assertRaises(ValueError):
                cr.export_opt_in_report(payload, link, opt_in=True)

            fifo = base / "pipe.json"
            os.mkfifo(fifo)
            _d, f_fifo = cr.load_and_verify_report_file(fifo)
            self.assertTrue(any("non-regular" in f for f in f_fifo), f_fifo)

            with self.assertRaises(ValueError):
                cr.export_opt_in_report(payload, pathlib.Path("/dev/null"), opt_in=True)

    def test_zero_network_imports_ast_and_cli_roundtrip(self) -> None:
        src = (REPO_ROOT / "compat" / "apps" / "compat_report.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported & FORBIDDEN_NETWORK_IMPORTS, set())

        with tempfile.TemporaryDirectory(prefix="wcos-rep-cli-") as td:
            out = pathlib.Path(td) / "out.json"
            # Without --opt-in, --write fails closed (exit 2)
            p_no = subprocess.run(
                [sys.executable, str(REPO_ROOT / "compat" / "apps" / "compat_report.py"),
                 "preview", "--app-id", "putty-0.85", "--status", "works", "--write", str(out)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_no.returncode, 2)
            self.assertFalse(out.exists())

            # With --opt-in, writes & verifies cleanly (exit 0)
            p_yes = subprocess.run(
                [sys.executable, str(REPO_ROOT / "compat" / "apps" / "compat_report.py"),
                 "preview", "--app-id", "putty-0.85", "--status", "works", "--write", str(out), "--opt-in"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_yes.returncode, 0, p_yes.stderr)
            p_ver = subprocess.run(
                [sys.executable, str(REPO_ROOT / "compat" / "apps" / "compat_report.py"), "verify", str(out)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_ver.returncode, 0, p_ver.stderr)
            self.assertIn("COMPAT-REPORT: PASS", p_ver.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
