#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host unit tests for compat/launcher/live_compat_check.py."""

from __future__ import annotations

import ast
import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "compat" / "launcher"))

import live_compat_check as lcc  # noqa: E402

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


class LiveCompatCheckTests(unittest.TestCase):
    def test_live_repo_end_to_end_readiness_passes(self) -> None:
        res = lcc.run_all_checks()
        self.assertTrue(res["ok"], res["errors"])
        self.assertTrue(res["binfmt"]["ok"])
        self.assertEqual(res["binfmt"]["handler"], "/usr/bin/wcos-run")
        self.assertTrue(res["firstboot"]["ok"])
        self.assertEqual(set(res["scenarios"].keys()), {"known_good", "known_unstable", "unknown_exe"})
        self.assertEqual(res["scenarios"]["known_unstable"]["tested_alternative"]["id"], "sqlite-tools-3.55.0")
        self.assertIsNone(res["scenarios"]["unknown_exe"]["tested_alternative"])

    def test_binfmt_rejects_direct_wine_bypass_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-binfmt-") as td:
            base = pathlib.Path(td)
            bad = base / "bad.conf"
            bad.write_text(":wcos-wine:M::MZ::/usr/bin/wine:F\n", encoding="utf-8")
            r_bad = lcc.verify_binfmt_config(bad)
            self.assertFalse(r_bad["ok"])
            self.assertTrue(any("/usr/bin/wcos-run" in e for e in r_bad["errors"]), r_bad["errors"])

            good = base / "good.conf"
            good.write_text(":wcos-wine:M::MZ::/usr/bin/wcos-run:F\n", encoding="utf-8")
            link = base / "link.conf"
            link.symlink_to(good)
            r_link = lcc.verify_binfmt_config(link)
            self.assertFalse(r_link["ok"])
            self.assertTrue(any("symlink" in e for e in r_link["errors"]), r_link["errors"])

    def test_zero_network_imports_ast(self) -> None:
        src = (REPO_ROOT / "compat" / "launcher" / "live_compat_check.py").read_text(encoding="utf-8")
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
