# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Fast host-only end-to-end tests for Phase 6 release gates and tester-bundle handoff."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
TESTER_BUNDLE = REPO_ROOT / "compat" / "apps" / "tester_bundle.py"
CHECK_EXITS = REPO_ROOT / "testing" / "phase6" / "check_phase6_exits.py"
MAKEFILE = REPO_ROOT / "Makefile"
CI_LOCAL = REPO_ROOT / "testing" / "ci" / "ci_local.sh"
RUN_JOB = REPO_ROOT / "testing" / "ci" / "container" / "run-job.sh"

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

FORBIDDEN_LEAK_SUBSTRINGS = (
    "/workspace/",
    "/home/box/",
    "/Users/",
    "C:\\Users\\",
    "@gmail.com",
)


class ReleaseGatesAndTesterBundleTests(unittest.TestCase):
    def test_tester_bundle_stage_verify_and_zero_pii_in_temp_dir(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-p6-bundle-") as tmp:
            bundle_dir = Path(tmp) / "tester-bundle"
            stage = subprocess.run(
                [sys.executable, str(TESTER_BUNDLE), "stage", str(bundle_dir)],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(stage.returncode, 0, stage.stderr or stage.stdout)

            files = sorted(p.name for p in bundle_dir.iterdir() if p.is_file())
            self.assertGreaterEqual(len(files), 7, f"expected >= 7 bundle files, got {files}")
            self.assertIn("MANIFEST.sha256", files)
            for required in ("QUICKSTART.md", "HOW_TO_REPORT_APP_COMPAT.md", "compat_center.json", "compat_cli.py", "compat_report.py"):
                self.assertIn(required, files)

            manifest_lines = [
                line.strip()
                for line in (bundle_dir / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            self.assertEqual(len(manifest_lines), len(files) - 1)
            for line in manifest_lines:
                expected_hex, rel_name = line.split(None, 1)
                target = bundle_dir / rel_name.lstrip("*")
                self.assertTrue(target.is_file(), f"missing manifest entry {rel_name}")
                actual_hex = hashlib.sha256(target.read_bytes()).hexdigest()
                self.assertEqual(actual_hex, expected_hex, f"SHA-256 mismatch for {rel_name}")

            for name in files:
                text = (bundle_dir / name).read_text(encoding="utf-8", errors="replace")
                for bad in ("<repo>", "/home/box/", "@gmail.com"):
                    self.assertNotIn(bad, text, f"leaked {bad!r} in staged {name}")
                if not name.endswith(".py"):
                    for bad in FORBIDDEN_LEAK_SUBSTRINGS:
                        self.assertNotIn(bad, text, f"leaked {bad!r} in staged {name}")

            verify = subprocess.run(
                [sys.executable, str(TESTER_BUNDLE), "verify", str(bundle_dir)],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(verify.returncode, 0, verify.stderr or verify.stdout)

            # Fail-closed check: tampering with a staged file must fail verify.
            victim = bundle_dir / "QUICKSTART.md"
            victim.write_text(victim.read_text(encoding="utf-8") + "\ntampered\n", encoding="utf-8")
            tampered = subprocess.run(
                [sys.executable, str(TESTER_BUNDLE), "verify", str(bundle_dir)],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(tampered.returncode, 0, "tampered tester bundle must fail closed")

    def test_exit4_fail_closed_and_flips_pass_only_with_valid_feedback(self) -> None:
        sys.path.insert(0, str(REPO_ROOT / "testing" / "phase6"))
        try:
            import check_phase6_exits as mod  # type: ignore[import-not-found]
        finally:
            sys.path.pop(0)

        # Missing feedback evidence in live mode -> fail-closed.
        missing = mod.check_exit4_tester_feedback(REPO_ROOT, None, dry_run=False)
        self.assertFalse(missing["passed"])

        with tempfile.TemporaryDirectory(prefix="wcos-p6-fb-") as tmp:
            tmp_dir = Path(tmp)

            # Synthetic / wrong schema -> fail-closed.
            bad_schema = tmp_dir / "synthetic.json"
            bad_schema.write_text(
                json.dumps({"schema": "synthetic-placeholder-v0", "total_reports": 1}),
                encoding="utf-8",
            )
            self.assertFalse(mod.check_exit4_tester_feedback(REPO_ROOT, bad_schema, dry_run=False)["passed"])

            # Zero confirmed works -> fail-closed.
            zero_works = tmp_dir / "zero_works.json"
            zero_works.write_text(
                json.dumps(
                    {
                        "schema": "wcos-compat-feedback-triage-v1",
                        "total_reports": 1,
                        "counts": {"confirmed_works": 0, "new_regression": 0},
                        "outside_tester_desktop_reached": True,
                    }
                ),
                encoding="utf-8",
            )
            self.assertFalse(mod.check_exit4_tester_feedback(REPO_ROOT, zero_works, dry_run=False)["passed"])

            # Regression present -> fail-closed.
            with_regression = tmp_dir / "regression.json"
            with_regression.write_text(
                json.dumps(
                    {
                        "schema": "wcos-compat-feedback-triage-v1",
                        "total_reports": 2,
                        "counts": {"confirmed_works": 1, "new_regression": 1},
                        "outside_tester_desktop_reached": True,
                    }
                ),
                encoding="utf-8",
            )
            self.assertFalse(mod.check_exit4_tester_feedback(REPO_ROOT, with_regression, dry_run=False)["passed"])

            # Desktop not reached -> fail-closed.
            no_desktop = tmp_dir / "no_desktop.json"
            no_desktop.write_text(
                json.dumps(
                    {
                        "schema": "wcos-compat-feedback-triage-v1",
                        "total_reports": 1,
                        "counts": {"confirmed_works": 1, "new_regression": 0},
                        "outside_tester_desktop_reached": False,
                    }
                ),
                encoding="utf-8",
            )
            self.assertFalse(mod.check_exit4_tester_feedback(REPO_ROOT, no_desktop, dry_run=False)["passed"])

            # Valid recorded outside-tester report -> PASS.
            valid = tmp_dir / "valid.json"
            valid.write_text(
                json.dumps(
                    {
                        "schema": "wcos-compat-feedback-triage-v1",
                        "total_reports": 1,
                        "counts": {"confirmed_works": 1, "new_regression": 0},
                        "outside_tester_desktop_reached": True,
                    }
                ),
                encoding="utf-8",
            )
            res = mod.check_exit4_tester_feedback(REPO_ROOT, valid, dry_run=False)
            self.assertTrue(res["passed"], res["detail"])

    def test_ci_local_run_job_and_makefile_keep_phase6_entry_points(self) -> None:
        mk = MAKEFILE.read_text(encoding="utf-8")
        self.assertIn("python3 testing/smoke/smoke.py --tags fast", mk)
        self.assertIn("smoke-all:", mk)
        self.assertIn("smoke-trend:", mk)
        self.assertIn("ci-local:", mk)

        self.assertTrue(CI_LOCAL.is_file())
        self.assertTrue(os.access(CI_LOCAL, os.X_OK), "testing/ci/ci_local.sh must be executable")
        ci_txt = CI_LOCAL.read_text(encoding="utf-8")
        self.assertIn("build-test", ci_txt)
        self.assertIn("run-job.sh", ci_txt)

        self.assertTrue(RUN_JOB.is_file())
        rj_txt = RUN_JOB.read_text(encoding="utf-8")
        self.assertIn("testing/phase6/check_phase6_exits.py --dry-run", rj_txt)

    def test_zero_network_imports(self) -> None:
        for path in (Path(__file__), CHECK_EXITS, TESTER_BUNDLE):
            with self.subTest(path=str(path.relative_to(REPO_ROOT))):
                tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
                roots: set[str] = set()
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            roots.add(alias.name.split(".")[0])
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        roots.add(node.module.split(".")[0])
                self.assertEqual(roots & FORBIDDEN_NET_MODULES, set())


if __name__ == "__main__":
    unittest.main()
