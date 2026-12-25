# SPDX-License-Identifier: MPL-2.0
"""Host-only fail-closed strict-parity contract for:
  - testing/docs/check_docs_consistency.py
  - testing/phase5/check_phase5_exits.py
  - testing/phase6/check_phase6_exits.py

Covers missing/corrupt inputs, unreadable/0o555 read-only directories,
zero Python tracebacks, and zero partial files written into read-only dirs.
"""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
DOCS_CHECK = REPO_ROOT / "testing" / "docs" / "check_docs_consistency.py"
PHASE5_CHECK = REPO_ROOT / "testing" / "phase5" / "check_phase5_exits.py"
PHASE6_CHECK = REPO_ROOT / "testing" / "phase6" / "check_phase6_exits.py"


def _run(script: pathlib.Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


class DocsPhase5AndPhase6ExitsFailClosedStrictParityContractTest(unittest.TestCase):
    def test_docs_consistency_missing_repo_readonly_dir_and_strict_unreadable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)

            # 1. Missing --repo fails closed with exit 2.
            r_miss = _run(DOCS_CHECK, "--repo", str(root / "no_such_repo"))
            self.assertEqual(r_miss.returncode, 2)
            self.assertNotIn("Traceback", r_miss.stdout + r_miss.stderr)

            # 2. Regular file as --repo fails closed with exit 2.
            f_repo = root / "not_a_dir"
            f_repo.write_text("hi\n", encoding="utf-8")
            r_file = _run(DOCS_CHECK, "--repo", str(f_repo))
            self.assertEqual(r_file.returncode, 2)
            self.assertNotIn("Traceback", r_file.stdout + r_file.stderr)

            # 3. Read-only (0o555) repo dir runs cleanly with zero files written.
            ro_repo = root / "ro_repo"
            ro_repo.mkdir()
            os.chmod(ro_repo, 0o555)
            try:
                r_ro = _run(DOCS_CHECK, "--repo", str(ro_repo), "--strict")
                self.assertEqual(r_ro.returncode, 0, r_ro.stdout + r_ro.stderr)
                self.assertEqual(list(ro_repo.iterdir()), [])
            finally:
                os.chmod(ro_repo, 0o755)

            # 4. Unreadable (0o000) markdown file under docs/decisions fails closed under --strict.
            bad_repo = root / "bad_repo"
            dec = bad_repo / "docs" / "decisions"
            dec.mkdir(parents=True)
            unreadable = dec / "0001-secret.md"
            unreadable.write_text("# test\n", encoding="utf-8")
            os.chmod(unreadable, 0o000)
            try:
                r_unr = _run(DOCS_CHECK, "--repo", str(bad_repo), "--strict")
                self.assertEqual(r_unr.returncode, 2, r_unr.stdout + r_unr.stderr)
                self.assertNotIn("Traceback", r_unr.stdout + r_unr.stderr)
            finally:
                os.chmod(unreadable, 0o644)

    def test_phase5_exits_missing_corrupt_and_readonly_evidence_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)

            # 1. Missing --live-evidence fails closed (exit 1, valid JSON report, zero traceback).
            r_miss = _run(PHASE5_CHECK, "--live-evidence", str(root / "missing.json"), "--json")
            self.assertEqual(r_miss.returncode, 1)
            self.assertNotIn("Traceback", r_miss.stdout + r_miss.stderr)
            data = json.loads(r_miss.stdout)
            self.assertFalse(data["passed"])

            # 2. Truncated/corrupt --live-evidence JSON fails closed cleanly.
            bad_json = root / "corrupt.json"
            bad_json.write_text('{"exits": [', encoding="utf-8")
            r_bad = _run(PHASE5_CHECK, "--live-evidence", str(bad_json), "--json")
            self.assertEqual(r_bad.returncode, 1)
            self.assertNotIn("Traceback", r_bad.stdout + r_bad.stderr)
            self.assertFalse(json.loads(r_bad.stdout)["passed"])

            # 3. Read-only (0o555) empty --evidence-dir fails closed with zero partial files created.
            ro_ev = root / "ro_ev"
            ro_ev.mkdir()
            os.chmod(ro_ev, 0o555)
            try:
                r_ro = _run(PHASE5_CHECK, "--evidence-dir", str(ro_ev), "--json")
                self.assertEqual(r_ro.returncode, 1)
                self.assertNotIn("Traceback", r_ro.stdout + r_ro.stderr)
                self.assertEqual(list(ro_ev.iterdir()), [])
            finally:
                os.chmod(ro_ev, 0o755)

    def test_phase6_exits_missing_corrupt_and_readonly_inputs_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)

            # 1. Missing --demo-evidence fails closed cleanly (exit 1 or 2, zero traceback).
            r_miss = _run(PHASE6_CHECK, "--demo-evidence", str(root / "missing_demo.json"), "--json")
            self.assertIn(r_miss.returncode, (1, 2))
            self.assertNotIn("Traceback", r_miss.stdout + r_miss.stderr)

            # 2. Corrupt/truncated --feedback-evidence JSON fails closed cleanly.
            bad_fb = root / "bad_feedback.json"
            bad_fb.write_text('{"schema": "wcos-compat-feedback-triage-v1", "items": [', encoding="utf-8")
            r_fb = _run(PHASE6_CHECK, "--feedback-evidence", str(bad_fb), "--json")
            self.assertIn(r_fb.returncode, (1, 2))
            self.assertNotIn("Traceback", r_fb.stdout + r_fb.stderr)

            # 3. Read-only (0o555) empty --repo-root fails closed with zero partial files written.
            ro_root = root / "ro_root"
            ro_root.mkdir()
            os.chmod(ro_root, 0o555)
            try:
                r_ro = _run(PHASE6_CHECK, "--repo-root", str(ro_root), "--dry-run", "--json")
                self.assertIn(r_ro.returncode, (1, 2))
                self.assertNotIn("Traceback", r_ro.stdout + r_ro.stderr)
                self.assertEqual(list(ro_root.iterdir()), [])
            finally:
                os.chmod(ro_root, 0o755)


if __name__ == "__main__":
    unittest.main()
