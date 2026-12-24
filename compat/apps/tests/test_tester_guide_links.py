#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host unit tests verifying tester guides stay in sync with compat_center.json & compat_report.py."""

from __future__ import annotations

import ast
import json
import pathlib
import re
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "compat" / "apps"))

import compat_report as cr  # noqa: E402
import tester_bundle as tb  # noqa: E402

LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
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


class TesterGuideLinksTests(unittest.TestCase):
    def test_guides_match_compat_center_and_10_key_report_schema(self) -> None:
        cc = json.loads((REPO_ROOT / "compat" / "apps" / "compat_center.json").read_text(encoding="utf-8"))
        apps = cc["apps"]
        works = [a for a in apps if a.get("status") == "works"]
        unstable = [a for a in apps if a.get("status") == "unstable"]
        self.assertEqual(len(apps), 24)
        self.assertEqual(len(works), 23)
        self.assertEqual(len(unstable), 1)
        db4s = unstable[0]
        alt_id = db4s["alternative"]["id"]

        how_to = (REPO_ROOT / "docs" / "compat" / "HOW_TO_REPORT_APP_COMPAT.md").read_text(encoding="utf-8")
        compat_list = (REPO_ROOT / "docs" / "compat" / "COMPATIBILITY_LIST.md").read_text(encoding="utf-8")

        # Counts and unstable alternative parity across docs
        self.assertIn(f"**{len(works)} Works**", how_to)
        self.assertIn(f"**{len(unstable)} Unstable**", how_to)
        self.assertIn(db4s["id"], how_to)
        self.assertIn(alt_id, how_to)
        self.assertIn(f"**{len(works)} Works**", compat_list)
        self.assertIn(f"**{len(unstable)} Unstable**", compat_list)
        self.assertIn(db4s["id"], compat_list)
        self.assertIn(alt_id, compat_list)

        # Exact 10-key compat_report.py schema parity in HOW_TO_REPORT_APP_COMPAT.md
        sample = cr.build_report_preview(
            app_id="putty-0.85",
            app_version="0.85",
            observed_status="works",
            wcos_version="live-preview",
            wine_version="10.0",
            comment="Clean launch",
        )
        self.assertEqual(len(sample), 10)
        for key in sorted(sample.keys()):
            self.assertIn(f"`{key}`", how_to, f"missing schema key {key!r} in HOW_TO_REPORT_APP_COMPAT.md")
        for status in sorted(cr.ALLOWED_STATUSES):
            self.assertIn(f"`{status}`", how_to, f"missing status {status!r} in HOW_TO_REPORT_APP_COMPAT.md")

        # tester_bundle.py generated QUICKSTART.md parity
        with tempfile.TemporaryDirectory(prefix="wcos-tgl-") as td:
            out_dir = pathlib.Path(td) / "bundle"
            res = tb.stage_tester_bundle(out_dir)
            self.assertTrue(res["ok"], res)
            qs = (out_dir / "QUICKSTART.md").read_text(encoding="utf-8")
            self.assertIn(f"**{len(works)} verified Works**", qs)
            self.assertIn(f"**{len(unstable)} known Unstable**", qs)
            self.assertIn(db4s["id"], qs)
            self.assertIn(alt_id, qs)
            staged_how_to = (out_dir / "HOW_TO_REPORT_APP_COMPAT.md").read_text(encoding="utf-8")
            staged_guide = (out_dir / "TESTER_COMPAT_GUIDE.md").read_text(encoding="utf-8")
            self.assertIn("compat_cli.py alternatives", how_to)
            self.assertIn("compat_cli.py alternatives", staged_how_to)
            self.assertIn("compat_cli.py alternatives", staged_guide)
            self.assertIn("--opt-in", qs)

    def test_zero_broken_internal_links_and_clean_copy(self) -> None:
        docs = [
            REPO_ROOT / "docs" / "compat" / "HOW_TO_REPORT_APP_COMPAT.md",
            REPO_ROOT / "docs" / "compat" / "COMPATIBILITY_LIST.md",
            REPO_ROOT / "docs" / "compat" / "BROWSER_AND_PDF_FEASIBILITY.md",
        ]
        for doc in docs:
            self.assertTrue(doc.is_file(), f"missing doc {doc}")
            text = doc.read_text(encoding="utf-8")
            for forbidden in ("Compat", "Kernel", "a Shell team", "Testing", "Security", "/home/", "C:\\Users\\"):
                self.assertNotIn(forbidden, text, f"forbidden token {forbidden!r} in {doc.name}")
            for target in LINK_RE.findall(text):
                if target.startswith("#"):
                    continue
                self.assertFalse(
                    target.startswith(("http://", "https://")),
                    f"unexpected external URL {target!r} in {doc.name}",
                )
                rel = target.split("#", 1)[0]
                resolved = (doc.parent / rel).resolve()
                self.assertTrue(
                    resolved.is_file(),
                    f"broken internal link {target!r} in {doc.relative_to(REPO_ROOT)} -> {resolved}",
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
