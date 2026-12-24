#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host unit tests for compat/apps/tester_bundle.py."""

from __future__ import annotations

import ast
import os
import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "compat" / "apps"))

import tester_bundle as tb  # noqa: E402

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


class TesterBundleTests(unittest.TestCase):
    def test_stage_and_verify_deterministic_bundle_with_clean_guide(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-tb-") as td:
            d1 = pathlib.Path(td) / "b1"
            d2 = pathlib.Path(td) / "b2"

            r1 = tb.stage_tester_bundle(d1)
            r2 = tb.stage_tester_bundle(d2)
            self.assertTrue(r1["ok"], r1["errors"])
            self.assertTrue(r2["ok"], r2["errors"])
            self.assertEqual(r1["entry_count"], 24)
            # Deterministic MANIFEST.sha256 & guide bytes across runs
            self.assertEqual((d1 / "MANIFEST.sha256").read_bytes(), (d2 / "MANIFEST.sha256").read_bytes())
            self.assertEqual((d1 / "TESTER_COMPAT_GUIDE.md").read_bytes(), (d2 / "TESTER_COMPAT_GUIDE.md").read_bytes())

            v1 = tb.verify_tester_bundle(d1)
            self.assertTrue(v1["ok"], v1["errors"])
            self.assertTrue(v1["cli_verified"])
            self.assertEqual(sorted(v1["verified_files"]), ["HOW_TO_REPORT_APP_COMPAT.md", "QUICKSTART.md", "TESTER_COMPAT_GUIDE.md", "compat_center.json", "compat_cli.py", "compat_report.py", "feedback_triage.py", "installer_preflight.py", "triage_bridge.py"])
            self.assertIn("compat_cli.py", (d1 / "TESTER_COMPAT_GUIDE.md").read_text(encoding="utf-8"))

            guide = (d1 / "TESTER_COMPAT_GUIDE.md").read_text(encoding="utf-8")
            self.assertIn("sqlitebrowser-3.13.1-x86", guide)
            self.assertIn("sqlite-tools-3.55.0", guide)
            self.assertIn("msi-unsupported", guide)
            self.assertIn("compat_report.py", guide)
            # Clean-room & privacy sanity: no bot names, personal paths, or hostnames
            for forbidden in ("Compat", "Kernel", "a Shell team", "Testing", "Security", "/home/", "C:\\Users\\"):
                self.assertNotIn(forbidden, guide)

    def test_verify_fails_closed_on_tamper_extra_file_symlink_and_dev_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-tb-fail-") as td:
            base = pathlib.Path(td)
            b = base / "bundle"
            self.assertTrue(tb.stage_tester_bundle(b)["ok"])

            # 1. Tampered guide fails SHA-256 check
            (b / "TESTER_COMPAT_GUIDE.md").write_text("tampered\n", encoding="utf-8")
            v_tamp = tb.verify_tester_bundle(b)
            self.assertFalse(v_tamp["ok"])
            self.assertTrue(any("SHA-256 mismatch" in e for e in v_tamp["errors"]), v_tamp["errors"])

            # Re-stage clean, then add unexpected extra file
            self.assertTrue(tb.stage_tester_bundle(b)["ok"])
            extra = b / "sneaky.txt"
            extra.write_text("extra", encoding="utf-8")
            v_ext = tb.verify_tester_bundle(b)
            self.assertFalse(v_ext["ok"])
            self.assertTrue(any("unexpected extra files" in e for e in v_ext["errors"]), v_ext["errors"])
            extra.unlink()

            # 2. Symlinked payload file fails closed
            orig = (b / "compat_center.json").read_bytes()
            outside = base / "outside.json"
            outside.write_bytes(orig)
            (b / "compat_center.json").unlink()
            (b / "compat_center.json").symlink_to(outside)
            v_sym = tb.verify_tester_bundle(b)
            self.assertFalse(v_sym["ok"])
            self.assertTrue(any("symlink" in e for e in v_sym["errors"]), v_sym["errors"])

            # 3. System /dev path fails closed
            v_dev = tb.verify_tester_bundle(pathlib.Path("/dev"))
            self.assertFalse(v_dev["ok"])
            self.assertTrue(any("system path" in e for e in v_dev["errors"]), v_dev["errors"])

            # 4. FIFO inside bundle fails closed
            (b / "compat_center.json").unlink()
            os.mkfifo(b / "compat_center.json")
            v_fifo = tb.verify_tester_bundle(b)
            self.assertFalse(v_fifo["ok"])
            self.assertTrue(any("non-regular" in e for e in v_fifo["errors"]), v_fifo["errors"])

    def test_zero_network_imports_ast(self) -> None:
        src = (REPO_ROOT / "compat" / "apps" / "tester_bundle.py").read_text(encoding="utf-8")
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
