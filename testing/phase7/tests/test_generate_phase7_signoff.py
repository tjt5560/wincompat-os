#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for testing/phase7/generate_phase7_signoff.py."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
GEN = REPO_ROOT / "testing" / "phase7" / "generate_phase7_signoff.py"


def _sample_evidence(*, passed: bool, dry_run: bool, strict_spdx: bool) -> dict:
    exits = [
        {"number": i, "id": f"exit_{i}", "passed": passed or i == 1, "detail": f"detail {i}"}
        for i in range(1, 6)
    ]
    pcount = sum(1 for e in exits if e["passed"])
    return {
        "schema": "wcos-phase7-exit-evidence-v1",
        "generated_at_utc": "2026-12-24T20:00:00Z",
        "git_commit": "abc1234",
        "plan": "docs/roadmap/PHASE7_PLAN.md",
        "dry_run": dry_run,
        "strict_spdx": strict_spdx,
        "passed": passed and pcount == 5,
        "passed_count": pcount,
        "total_count": 5,
        "exits": exits,
    }


class GeneratePhase7SignoffTest(unittest.TestCase):
    def test_refuses_dry_run_or_incomplete_evidence_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            out = tmp / "PHASE7_SIGNOFF.md"
            for name, ev in (
                ("dryrun.json", _sample_evidence(passed=True, dry_run=True, strict_spdx=True)),
                ("partial.json", _sample_evidence(passed=False, dry_run=False, strict_spdx=True)),
                ("nospdx.json", _sample_evidence(passed=True, dry_run=False, strict_spdx=False)),
            ):
                p = tmp / name
                p.write_text(json.dumps(ev), encoding="utf-8")
                r = subprocess.run(
                    [sys.executable, str(GEN), "--evidence", str(p), "--out", str(out)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(r.returncode, 0, f"{name} should fail closed")
                self.assertFalse(out.exists())

    def test_generates_verified_signoff_when_all_five_live_exits_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            ev_path = tmp / "live_pass.json"
            out = tmp / "PHASE7_SIGNOFF.md"
            ev_path.write_text(
                json.dumps(_sample_evidence(passed=True, dry_run=False, strict_spdx=True)),
                encoding="utf-8",
            )
            r = subprocess.run(
                [sys.executable, str(GEN), "--evidence", str(ev_path), "--out", str(out)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            md = out.read_text(encoding="utf-8")
            self.assertIn("**VERIFIED (5/5 exits PASS, strict SPDX, live mode)**", md)
            self.assertIn("`abc1234`", md)

    def test_refuses_symlinks_for_input_and_output(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            ev_path = tmp / "live_pass.json"
            ev_path.write_text(
                json.dumps(_sample_evidence(passed=True, dry_run=False, strict_spdx=True)),
                encoding="utf-8",
            )
            sym_in = tmp / "sym_in.json"
            sym_in.symlink_to(ev_path)
            r_in = subprocess.run(
                [sys.executable, str(GEN), "--evidence", str(sym_in), "--out", str(tmp / "out1.md")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(r_in.returncode, 0)

            real_out = tmp / "real.md"
            real_out.write_text("keep", encoding="utf-8")
            sym_out = tmp / "sym_out.md"
            sym_out.symlink_to(real_out)
            r_out = subprocess.run(
                [sys.executable, str(GEN), "--evidence", str(ev_path), "--out", str(sym_out)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(r_out.returncode, 0)
            self.assertEqual(real_out.read_text(encoding="utf-8"), "keep")

    def test_baremetal_traversal_0o000_0o555_and_pii_scrubbing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            ev = _sample_evidence(passed=True, dry_run=False, strict_spdx=True)
            ev["exits"][0]["detail"] = r"checked /home/alice/x /Users/bob/y C:\Users\carol\z /run/media/usb0/a"
            ev_path = tmp / "live_pass.json"
            ev_path.write_text(json.dumps(ev), encoding="utf-8")

            # 1. Backslash-normalized traversal refusal + PII scrubbing on stderr
            r_trav = subprocess.run(
                [sys.executable, str(GEN), "--evidence", r"C:\Users\secretuser\..\ev.json", "--out", str(tmp / "o.md")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_trav.returncode, 2)
            self.assertNotIn("secretuser", r_trav.stderr)

            # 2. 0o000 unreadable evidence refusal
            unreadable = tmp / "unreadable.json"
            unreadable.write_text(json.dumps(ev), encoding="utf-8")
            os.chmod(unreadable, 0o000)
            try:
                r_unr = subprocess.run(
                    [sys.executable, str(GEN), "--evidence", str(unreadable), "--out", str(tmp / "o2.md")],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(r_unr.returncode, 0)
            finally:
                os.chmod(unreadable, 0o600)

            # 3. Deepest-ancestor 0o555 read-only dir refusal (zero subdirs, zero .tmp residue)
            ro_dir = tmp / "ro"
            ro_dir.mkdir()
            os.chmod(ro_dir, 0o555)
            try:
                nested_out = ro_dir / "nested" / "PHASE7_SIGNOFF.md"
                r_ro = subprocess.run(
                    [sys.executable, str(GEN), "--evidence", str(ev_path), "--out", str(nested_out)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(r_ro.returncode, 0)
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o755)

            # 4. Rendered Markdown scrubs POSIX + Windows user paths
            out_ok = tmp / "PHASE7_SIGNOFF.md"
            r_ok = subprocess.run(
                [sys.executable, str(GEN), "--evidence", str(ev_path), "--out", str(out_ok)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            md = out_ok.read_text(encoding="utf-8")
            for leak in ("alice", "bob", "carol", "usb0"):
                self.assertNotIn(leak, md)

    def test_clean_git_archive_phase7_check_and_signoff_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-p7-archive-") as td:
            dest = Path(td)
            if (REPO_ROOT / ".git").exists():
                arc = subprocess.run(
                    ["git", "-C", str(REPO_ROOT), "archive", "HEAD"],
                    capture_output=True,
                    timeout=30,
                    check=False,
                )
                self.assertEqual(arc.returncode, 0, arc.stderr.decode(errors="replace"))
                ext = subprocess.run(
                    ["tar", "-x", "-C", str(dest)],
                    input=arc.stdout,
                    capture_output=True,
                    timeout=30,
                    check=False,
                )
                self.assertEqual(ext.returncode, 0, ext.stderr.decode(errors="replace"))
                work_root = dest
            else:
                work_root = REPO_ROOT

            ev_out = dest / "p7-evidence.json"
            md_out = dest / "p7-signoff.md"
            r_chk = subprocess.run(
                [
                    sys.executable,
                    str(work_root / "testing/phase7/check_phase7_exits.py"),
                    "--dry-run",
                    "--strict-spdx",
                    "--write-evidence",
                    str(ev_out),
                ],
                cwd=str(work_root),
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(r_chk.returncode, 0, r_chk.stdout + r_chk.stderr)
            self.assertTrue(ev_out.is_file())

            r_gen = subprocess.run(
                [
                    sys.executable,
                    str(work_root / "testing/phase7/generate_phase7_signoff.py"),
                    "--evidence",
                    str(ev_out),
                    "--allow-pending",
                    "--out",
                    str(md_out),
                ],
                cwd=str(work_root),
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(r_gen.returncode, 0, r_gen.stdout + r_gen.stderr)
            md = md_out.read_text(encoding="utf-8")
            self.assertIn("**Git commit:** `unknown`", md)
            self.assertIn("**Strict SPDX:** `True`", md)


if __name__ == "__main__":
    unittest.main()
