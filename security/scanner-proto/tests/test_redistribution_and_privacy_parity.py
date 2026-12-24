#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Fast unit tests for THIRD_PARTY_REDISTRIBUTION.md coverage & release privacy_lint parity."""

from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

PROTO_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = PROTO_DIR.parents[1]
if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

import license_inventory as li  # noqa: E402
import release_security_audit as rsa  # noqa: E402


class RedistributionAndPrivacyParityTests(unittest.TestCase):
    def test_redistribution_doc_covers_all_runtime_components_and_live_counts(self) -> None:
        inv = li.run_license_inventory(REPO_ROOT)
        self.assertTrue(inv["passed"], inv)
        vc = inv["checks"]["vendored_crates"]
        self.assertEqual(vc["total_vendored_crates"], 125)

        res = rsa.check_third_party_license_inventory(REPO_ROOT)
        self.assertTrue(res["passed"], res)
        self.assertTrue(res["redistribution_doc_present"])
        self.assertEqual(res["total_vendored_crates"], 125)
        self.assertEqual(res["security_verifier_crates"], 31)
        self.assertEqual(res["shell_native_crates"], 94)

        doc_text = (REPO_ROOT / "docs" / "security" / "THIRD_PARTY_REDISTRIBUTION.md").read_text(
            encoding="utf-8"
        )
        for token in (
            "MPL-2.0",
            "GPL-2.0-only",
            "LGPL-2.1-or-later",
            "MIT",
            "Apache-2.0",
            "Linux kernel",
            "Wine",
            "GTK 4",
            "31",
            "94",
            "125",
        ):
            self.assertIn(token, doc_text)

    def test_redistribution_check_fails_closed_when_component_or_license_dropped(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-redist-neg-") as td:
            fake = Path(td) / "repo"
            (fake / "security" / "scanner-proto").mkdir(parents=True)
            (fake / "docs" / "security").mkdir(parents=True)
            shutil.copy2(
                PROTO_DIR / "license_inventory.py",
                fake / "security" / "scanner-proto" / "license_inventory.py",
            )
            # Write a truncated THIRD_PARTY_REDISTRIBUTION.md missing GTK 4 and Apache-2.0
            (fake / "docs" / "security" / "THIRD_PARTY_REDISTRIBUTION.md").write_text(
                "# Incomplete\nMPL-2.0 GPL-2.0-only LGPL-2.1-or-later license_inventory.py\n",
                encoding="utf-8",
            )
            res = rsa.check_third_party_license_inventory(fake)
            self.assertFalse(res["passed"])
            self.assertFalse(res["redistribution_doc_present"])
            self.assertTrue(
                any("missing required tokens" in f for f in res["findings"]),
                res["findings"],
            )

    def test_live_tester_bundle_and_phase6_release_docs_have_zero_privacy_leaks(self) -> None:
        res = rsa.check_release_privacy_parity(REPO_ROOT)
        self.assertTrue(res["passed"], res)
        self.assertGreater(res["privacy_pattern_count"], 0)
        self.assertEqual(len(res["release_docs_scanned"]), len(rsa.PHASE6_RELEASE_DOCS))
        # 7 payload files + MANIFEST.sha256 = 8 files in staged tester-bundle
        self.assertGreaterEqual(len(res["tester_bundle_files_scanned"]), 8)
        self.assertIn("HOW_TO_REPORT_APP_COMPAT.md", res["tester_bundle_files_scanned"])
        self.assertIn("QUICKSTART.md", res["tester_bundle_files_scanned"])
        self.assertIn("MANIFEST.sha256", res["tester_bundle_files_scanned"])

    def test_privacy_parity_fails_closed_on_host_paths_and_privacy_patterns(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-priv-neg-") as td:
            bdir = Path(td) / "bundle"
            bdir.mkdir()
            (bdir / "QUICKSTART.md").write_text(
                "Run from /home/alice/secret or C:\\Users\\bob\\Desktop\n",
                encoding="utf-8",
            )
            res = rsa.check_release_privacy_parity(REPO_ROOT, staged_bundle_dir=bdir)
            self.assertFalse(res["passed"])
            self.assertTrue(
                any("concrete local user path" in f for f in res["findings"]),
                res["findings"],
            )
            # Also verify _scan_text_privacy_parity catches patterns.txt without echoing secret text
            pl_mod = rsa._load_py_module(
                "test_pl_parity", REPO_ROOT / "testing" / "privacy" / "privacy_lint.py"
            )
            pats = pl_mod.load_patterns(REPO_ROOT / "testing" / "privacy" / "patterns.txt")
            self.assertTrue(len(pats) > 0)
            import re as _re
            compiled = [(lbl, _re.compile(pat, _re.I)) for lbl, pat in pats]
            # Construct a synthetic test pattern to verify label-only masking
            synth_rx = [("synthetic-host", _re.compile(r"SECRET_HOST_TOKEN_XYZ", _re.I))]
            hits = rsa._scan_text_privacy_parity(
                "doc.md", "leaked SECRET_HOST_TOKEN_XYZ here", synth_rx
            )
            self.assertEqual(hits, ["doc.md: matched privacy_lint pattern [synthetic-host]"])
            self.assertNotIn("SECRET_HOST_TOKEN_XYZ", hits[0])
            self.assertEqual(
                rsa._scan_text_privacy_parity("clean.md", "clean offline doc", compiled),
                [],
            )

    def test_zero_network_imports(self) -> None:
        self.assertEqual(rsa._find_network_imports(PROTO_DIR / "release_security_audit.py"), [])
        self.assertEqual(rsa._find_network_imports(PROTO_DIR / "license_inventory.py"), [])
        self.assertEqual(
            rsa._find_network_imports(Path(__file__).resolve()),
            [],
        )


    def test_privacy_parity_ignores_real_pycache_but_rejects_symlink_pycache(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-priv-pyc-") as td:
            bdir = Path(td) / "bundle"
            bdir.mkdir()
            (bdir / "QUICKSTART.md").write_text("Clean offline guide.\n", encoding="utf-8")
            (bdir / "__pycache__").mkdir()
            res_ok = rsa.check_release_privacy_parity(REPO_ROOT, staged_bundle_dir=bdir)
            self.assertTrue(res_ok["passed"], res_ok)

            # Symlinked __pycache__ must still fail closed
            (bdir / "__pycache__").rmdir()
            target = Path(td) / "real_dir"
            target.mkdir()
            (bdir / "__pycache__").symlink_to(target)
            res_bad = rsa.check_release_privacy_parity(REPO_ROOT, staged_bundle_dir=bdir)
            self.assertFalse(res_bad["passed"])

if __name__ == "__main__":
    unittest.main()
