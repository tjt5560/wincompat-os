# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only preflight verification for the 7-file tester bundle, --strict-release
launcher flags, offline verification instructions, and PHASE6_SIGNOFF.md SPDX sync.
"""

from __future__ import annotations

import ast
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
COMPAT_APPS = REPO_ROOT / "compat" / "apps"
PHASE6_DIR = REPO_ROOT / "testing" / "phase6"
VERIFY_PREVIEW_SH = REPO_ROOT / "kernel" / "preview" / "verify-preview-release.sh"
PHASE6_SIGNOFF_MD = REPO_ROOT / "docs" / "roadmap" / "PHASE6_SIGNOFF.md"

sys.path.insert(0, str(COMPAT_APPS))
sys.path.insert(0, str(PHASE6_DIR))
import check_phase6_exits as p6  # noqa: E402
import tester_bundle as tb  # noqa: E402

FORBIDDEN_NET_MODULES = frozenset(
    {
        "urllib",
        "http",
        "requests",
        "httpx",
        "aiohttp",
        "socket",
        "ftplib",
        "smtplib",
        "ssl",
        "xmlrpc",
    }
)


class TesterBundleOfflinePreflightTests(unittest.TestCase):
    def test_seven_file_tester_bundle_manifest_and_tamper_fail_closed(self) -> None:
        expected_count = len(tb.BUNDLE_PAYLOAD_FILES)
        self.assertGreaterEqual(expected_count, 7)
        with tempfile.TemporaryDirectory(prefix="wcos-tb-preflight-") as td:
            out_dir = Path(td) / "bundle"
            tb.stage_tester_bundle(out_dir)

            manifest = out_dir / tb.MANIFEST_FILENAME
            self.assertTrue(manifest.is_file())
            manifest_lines = [ln for ln in manifest.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(manifest_lines), expected_count)
            for fname in tb.BUNDLE_PAYLOAD_FILES:
                self.assertTrue((out_dir / fname).is_file(), f"Missing payload file: {fname}")

            # Clean bundle must verify cleanly.
            clean_res = tb.verify_tester_bundle(out_dir)
            self.assertTrue(clean_res.get("ok"), msg=clean_res)
            self.assertEqual(len(clean_res.get("verified_files", [])), expected_count)
            self.assertTrue(clean_res.get("cli_verified"))

            # Tampering a payload file on a fresh staged bundle must fail closed.
            tamper_dir = Path(td) / "bundle-tamper"
            tb.stage_tester_bundle(tamper_dir)
            qs = tamper_dir / "QUICKSTART.md"
            orig = qs.read_text(encoding="utf-8")
            qs.write_text(orig + "\ntampered\n", encoding="utf-8")
            tamper_res = tb.verify_tester_bundle(tamper_dir)
            self.assertFalse(tamper_res.get("ok"), msg=tamper_res)
            self.assertTrue(any("mismatch" in e.lower() or "sha" in e.lower() for e in tamper_res.get("errors", [])), msg=tamper_res)

            # Replacing a payload file with a symlink must fail closed.
            sym_dir = Path(td) / "bundle-sym"
            tb.stage_tester_bundle(sym_dir)
            decoy = Path(td) / "decoy.md"
            decoy.write_text(orig, encoding="utf-8")
            (sym_dir / "QUICKSTART.md").unlink()
            os.symlink(decoy, sym_dir / "QUICKSTART.md")
            sym_res = tb.verify_tester_bundle(sym_dir)
            self.assertFalse(sym_res.get("ok"), msg=sym_res)
            self.assertTrue(any("symlink" in e.lower() or "regular" in e.lower() for e in sym_res.get("errors", [])), msg=sym_res)

    def test_strict_release_launcher_flags_and_help_contract(self) -> None:
        self.assertTrue(VERIFY_PREVIEW_SH.is_file())
        cp = subprocess.run(
            ["bash", str(VERIFY_PREVIEW_SH), "--help"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(cp.returncode, 0, msg=cp.stdout + cp.stderr)
        out = cp.stdout + cp.stderr
        for flag in (
            "--strict-release",
            "--skip-launcher-check",
            "--allow-missing-sidecar",
            "--require-gpu-sysext",
        ):
            self.assertIn(flag, out, f"Missing expected flag {flag} in verify-preview-release.sh --help")
        self.assertIn("git_dirty=false", out)
        self.assertIn(".sha256", out)

    def test_offline_instructions_present_and_free_of_personal_paths(self) -> None:
        offline_docs = (
            REPO_ROOT / "installer" / "README.md",
            REPO_ROOT / "docs" / "security" / "LIVE_ISO_VERIFICATION.md",
            REPO_ROOT / "kernel" / "preview" / "README.md",
        )
        for doc in offline_docs:
            self.assertTrue(doc.is_file(), f"Missing offline instruction doc: {doc}")
            txt = doc.read_text(encoding="utf-8")
            self.assertGreater(len(txt.strip()), 200)
            self.assertIn("sha256", txt.lower(), f"{doc.name} should document SHA-256 verification")
            self.assertNotRegex(txt, r"[A-Za-z]:\\Users\\[^\\\s]+", f"Personal Windows path in {doc}")
            self.assertNotRegex(txt, r"/home/[a-z0-9._-]+/", f"Personal Unix path in {doc}")

    def test_phase6_signoff_spdx_count_in_sync_and_zero_missing(self) -> None:
        audit = p6.audit_spdx_headers(REPO_ROOT)
        self.assertEqual(
            audit["missing_count"],
            0,
            f"Repo has files missing SPDX headers: {audit.get('missing_files', [])[:10]}",
        )
        self.assertEqual(audit["covered"], audit["total_source_files"])

        signoff = PHASE6_SIGNOFF_MD.read_text(encoding="utf-8")
        m = re.search(r"\*\*(\d+)/(\d+)\s*\(100%,\s*0 missing\)\*\*", signoff)
        self.assertIsNotNone(m, "PHASE6_SIGNOFF.md must state **N/N (100%, 0 missing)** SPDX coverage")
        recorded_cov, recorded_tot = int(m.group(1)), int(m.group(2))
        self.assertEqual(recorded_cov, recorded_tot)
        self.assertLessEqual(
            recorded_tot,
            audit["total_source_files"],
            f"PHASE6_SIGNOFF.md SPDX count ({recorded_tot}) exceeds live repo count ({audit['total_source_files']})",
        )
        self.assertIn(f"`spdx={recorded_cov}/{recorded_tot}`", signoff)

    def test_zero_network_imports_ast(self) -> None:
        for path in (Path(__file__), COMPAT_APPS / "tester_bundle.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            roots: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        roots.add(alias.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom) and node.module:
                    roots.add(node.module.split(".")[0])
            self.assertEqual(sorted(roots & FORBIDDEN_NET_MODULES), [], f"Network import in {path}")


if __name__ == "__main__":
    unittest.main()
