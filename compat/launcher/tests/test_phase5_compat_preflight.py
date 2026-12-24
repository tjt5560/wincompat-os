#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host unit tests for compat/launcher/phase5_compat_preflight.py."""

from __future__ import annotations

import ast
import json
import os
import pathlib
import stat
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "compat" / "launcher"))

import phase5_compat_preflight as p5  # noqa: E402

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


class Phase5CompatPreflightTests(unittest.TestCase):
    def test_end_to_end_preflight_passes_and_writes_0600_clean_evidence(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-p5-test-") as td:
            base = pathlib.Path(td)
            bundle_dir = base / "staged-bundle"
            out_json = base / "evidence.json"

            rc = p5.main(["--bundle-dir", str(bundle_dir), "--out", str(out_json)])
            self.assertEqual(rc, 0)
            self.assertTrue(out_json.is_file())
            self.assertEqual(stat.S_IMODE(os.lstat(out_json).st_mode), 0o600)

            ev = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(ev["schema"], "wcos-phase5-compat-preflight-v1")
            self.assertTrue(ev["ok"], ev["errors"])
            self.assertTrue(ev["offline_only"])

            c = ev["checks"]
            self.assertTrue(c["windows_user_data_readonly"]["ok"])
            self.assertTrue(c["windows_user_data_readonly"]["read_only_verified"])
            self.assertTrue(c["wine_prefix_and_core_corpus"]["ok"])
            self.assertTrue(c["wine_prefix_and_core_corpus"]["network_downloads_suppressed"])
            self.assertEqual(len(c["wine_prefix_and_core_corpus"]["core_corpus_verified"]), 5)
            self.assertTrue(c["launcher_and_binfmt"]["ok"])
            self.assertTrue(c["launcher_and_binfmt"]["binfmt_ok"])
            self.assertTrue(c["launcher_and_binfmt"]["firstboot_associations_ok"])
            self.assertEqual(c["launcher_and_binfmt"]["scenarios_passed"], 3)
            self.assertTrue(c["tester_bundle_integrity"]["ok"])
            self.assertTrue(c["tester_bundle_integrity"]["bundled_cli_verified"])
            self.assertEqual(c["tester_bundle_integrity"]["compat_center_entries"], 24)
            self.assertEqual(
                c["tester_bundle_integrity"]["verified_files"],
                ["HOW_TO_REPORT_APP_COMPAT.md", "QUICKSTART.md", "TESTER_COMPAT_GUIDE.md", "compat_center.json", "compat_cli.py", "compat_report.py", "feedback_triage.py", "installer_preflight.py", "triage_bridge.py"],
            )

            # Zero PII / zero host path leakage in serialized evidence
            raw_json = out_json.read_text(encoding="utf-8")
            for forbidden in ("/tmp/", "/home/", "/workspace/", "SyntheticProfile", "sample.dat"):
                self.assertNotIn(forbidden, raw_json)

    def test_fails_closed_on_missing_binfmt_and_unsafe_output_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-p5-fail-") as td:
            base = pathlib.Path(td)
            ev = p5.run_phase5_compat_preflight(binfmt_path=base / "missing.conf")
            self.assertFalse(ev["ok"])
            self.assertFalse(ev["checks"]["launcher_and_binfmt"]["binfmt_ok"])
            self.assertTrue(ev["errors"])

            # Refuse /dev/null and symlink targets for evidence output
            with self.assertRaises(ValueError):
                p5.write_preflight_evidence(ev, pathlib.Path("/dev/null"))

            target = base / "real.json"
            sym = base / "link.json"
            sym.symlink_to(target)
            with self.assertRaises(ValueError):
                p5.write_preflight_evidence(ev, sym)

    def test_zero_network_imports_ast(self) -> None:
        src = (REPO_ROOT / "compat" / "launcher" / "phase5_compat_preflight.py").read_text(encoding="utf-8")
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
