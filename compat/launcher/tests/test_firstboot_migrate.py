#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host unit tests for compat/launcher/firstboot_migrate.py."""

from __future__ import annotations

import ast
import json
import os
import pathlib
import stat
import tempfile
import unittest
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "compat" / "launcher"))

import firstboot_migrate as fm  # noqa: E402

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


class FirstbootMigrateTests(unittest.TestCase):
    def test_readonly_windows_profile_inspection_and_no_pii_leak(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-winprof-") as td:
            prof = pathlib.Path(td) / "Users" / "AliceSecretName"
            docs = prof / "Documents"
            dl = prof / "Downloads"
            docs.mkdir(parents=True)
            dl.mkdir(parents=True)

            secret_file = docs / "private_tax_return_2026.pdf"
            secret_file.write_bytes(b"PDF-SECRET-CONTENT" * 10)
            installer = dl / "7z2606-x64.exe"
            installer.write_bytes(b"MZ" + b"\x00" * 100)
            msi = dl / "vendor.msi"
            msi.write_bytes(b"\xd0\xcf\x11\xe0" + b"\x00" * 50)

            # Symlink inside Downloads must be skipped, never followed
            link = dl / "escape_link"
            link.symlink_to("/etc/passwd")

            # Make Windows tree read-only (0o555) to prove strict read-only behavior
            for d in (docs, dl, prof):
                d.chmod(0o555)
            try:
                handoff = fm.build_firstboot_handoff(windows_profile_dir=prof)
            finally:
                for d in (prof, docs, dl):
                    d.chmod(0o755)

            self.assertTrue(handoff["ok"], handoff["errors"])
            self.assertEqual(handoff["schema"], fm.SCHEMA)
            wd = handoff["windows_user_data"]
            self.assertTrue(wd["read_only"])
            self.assertFalse(wd["ntfs_modified"])
            self.assertEqual(wd["totals"]["files"], 3)
            self.assertEqual(wd["totals"]["exe_count"], 1)
            self.assertEqual(wd["totals"]["msi_count"], 1)
            self.assertEqual(wd["totals"]["skipped_symlinks"], 1)

            # Ensure personal filenames, usernames, and contents never appear in handoff JSON
            rendered = json.dumps(handoff)
            for forbidden in ("AliceSecretName", "private_tax_return", "PDF-SECRET-CONTENT"):
                self.assertNotIn(forbidden, rendered)

            # Verify all 5 core corpus families passed
            wp = handoff["wine_prefix"]
            self.assertTrue(wp["ok"], wp["errors"])
            self.assertEqual(set(wp["core_apps"].keys()), {"notepadpp", "7zip", "putty", "winscp", "sumatrapdf"})

    def test_fail_closed_on_symlink_missing_and_dev_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-winfail-") as td:
            base = pathlib.Path(td)
            real = base / "real_prof"
            real.mkdir()
            link = base / "sym_prof"
            link.symlink_to(real)

            r_sym = fm.inspect_windows_user_data(link)
            self.assertFalse(r_sym["ok"])
            self.assertTrue(any("symlink" in e for e in r_sym["errors"]))

            r_dev = fm.inspect_windows_user_data(pathlib.Path("/dev"))
            self.assertFalse(r_dev["ok"])
            self.assertTrue(any("system path" in e for e in r_dev["errors"]))

            handoff = fm.build_firstboot_handoff()
            out = base / "handoff.json"
            fm.write_handoff_json(handoff, out)
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)

            out_link = base / "out_link.json"
            out_link.symlink_to(out)
            with self.assertRaises(ValueError):
                fm.write_handoff_json(handoff, out_link)
            with self.assertRaises(ValueError):
                fm.write_handoff_json(handoff, pathlib.Path("/dev/null"))

    def test_zero_network_imports_ast(self) -> None:
        src = (REPO_ROOT / "compat" / "launcher" / "firstboot_migrate.py").read_text(encoding="utf-8")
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
