#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Unit tests for testing/phase5/check_phase5_exits.py."""
from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "testing" / "phase5"))

import check_phase5_exits as p5  # noqa: E402


def _write_valid_evidence(d: Path) -> None:
    (d / "timed_install.json").write_text(
        json.dumps(
            {
                "mode": "alongside",
                "desktop_reached": True,
                "elapsed_seconds": 412.5,
                "steps": [
                    "Boot live USB",
                    "Choose Install alongside Windows",
                    "Confirm partition layout",
                    "Complete offline copy and reboot to first desktop",
                ],
                "bitlocker_blocked": False,
            }
        ),
        encoding="utf-8",
    )
    (d / "dual_boot_runs.json").write_text(
        json.dumps(
            {
                "total_runs": 5,
                "windows_bootable_runs": 5,
                "bitlocker_unsafe_overwrites": 0,
            }
        ),
        encoding="utf-8",
    )
    (d / "offline_firstboot.json").write_text(
        json.dumps(
            {
                "install_completed": True,
                "firstboot_completed": True,
                "network_packets": 0,
                "online_account_prompt": False,
                "telemetry_enabled": False,
            }
        ),
        encoding="utf-8",
    )
    (d / "oobe_search.json").write_text(
        json.dumps(
            {
                "preselected_engine": None,
                "providers_alphabetical": True,
                "has_none_option": True,
                "has_decide_later_option": True,
                "default_clicks": 3,
                "screens": 3,
            }
        ),
        encoding="utf-8",
    )


class Phase5ExitsTests(unittest.TestCase):
    def test_dry_run_passes_against_live_repo(self) -> None:
        cp = subprocess.run(
            [sys.executable, str(REPO_ROOT / "testing" / "phase5" / "check_phase5_exits.py"), "--dry-run"],
            cwd=str(REPO_ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=False,
        )
        self.assertEqual(cp.returncode, 0, msg=cp.stdout)
        self.assertIn("PHASE5-EXITS-1-4-DRYRUN: PASS (4/4 exits)", cp.stdout)

    def test_valid_evidence_dir_passes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-p5-ev-") as td:
            d = Path(td)
            _write_valid_evidence(d)
            rep = p5.evaluate_evidence_dir(d)
            self.assertTrue(rep["passed"], msg=rep)
            self.assertEqual(rep["passed_count"], 4)
            cp = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "testing" / "phase5" / "check_phase5_exits.py"),
                    "--evidence-dir",
                    str(d),
                    "--json",
                ],
                cwd=str(REPO_ROOT),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                check=False,
            )
            self.assertEqual(cp.returncode, 0, msg=cp.stdout)
            parsed = json.loads(cp.stdout)
            self.assertTrue(parsed["passed"])

    def test_exit1_fail_closed_cases(self) -> None:
        base = {
            "mode": "alongside",
            "desktop_reached": True,
            "elapsed_seconds": 300.0,
            "steps": ["step 1"],
            "bitlocker_blocked": False,
        }
        self.assertTrue(p5.eval_exit1_evidence(base)["passed"])
        self.assertFalse(p5.eval_exit1_evidence({**base, "elapsed_seconds": 900.1})["passed"])
        self.assertFalse(p5.eval_exit1_evidence({**base, "mode": "replace_disk"})["passed"])
        self.assertFalse(p5.eval_exit1_evidence({**base, "steps": []})["passed"])
        self.assertFalse(p5.eval_exit1_evidence({**base, "desktop_reached": False})["passed"])
        self.assertFalse(p5.eval_exit1_evidence({**base, "bitlocker_blocked": True})["passed"])

    def test_exit2_fail_closed_cases(self) -> None:
        self.assertTrue(p5.eval_exit2_evidence({"total_runs": 3, "windows_bootable_runs": 3})["passed"])
        self.assertFalse(p5.eval_exit2_evidence({"total_runs": 3, "windows_bootable_runs": 2})["passed"])
        self.assertFalse(p5.eval_exit2_evidence({"total_runs": 0, "windows_bootable_runs": 0})["passed"])
        self.assertFalse(
            p5.eval_exit2_evidence(
                {"total_runs": 3, "windows_bootable_runs": 3, "bitlocker_unsafe_overwrites": 1}
            )["passed"]
        )

    def test_exit3_and_exit4_fail_closed_cases(self) -> None:
        e3 = {
            "install_completed": True,
            "firstboot_completed": True,
            "network_packets": 0,
            "online_account_prompt": False,
            "telemetry_enabled": False,
        }
        self.assertTrue(p5.eval_exit3_evidence(e3)["passed"])
        self.assertFalse(p5.eval_exit3_evidence({**e3, "network_packets": 1})["passed"])
        self.assertFalse(p5.eval_exit3_evidence({**e3, "online_account_prompt": True})["passed"])
        self.assertFalse(p5.eval_exit3_evidence({**e3, "telemetry_enabled": True})["passed"])

        e4 = {
            "preselected_engine": None,
            "providers_alphabetical": True,
            "has_none_option": True,
            "has_decide_later_option": True,
            "default_clicks": 3,
            "screens": 3,
        }
        self.assertTrue(p5.eval_exit4_evidence(e4)["passed"])
        self.assertFalse(p5.eval_exit4_evidence({**e4, "preselected_engine": "DuckDuckGo"})["passed"])
        self.assertFalse(p5.eval_exit4_evidence({**e4, "providers_alphabetical": False})["passed"])
        self.assertFalse(p5.eval_exit4_evidence({**e4, "default_clicks": 7})["passed"])
        self.assertFalse(p5.eval_exit4_evidence({**e4, "screens": 6})["passed"])

    def test_refuses_symlinks_missing_and_oversized_files(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-p5-sec-") as td:
            d = Path(td) / "ev"
            d.mkdir()
            _write_valid_evidence(d)

            # Symlinked directory
            link_dir = Path(td) / "ev-link"
            os.symlink(d, link_dir)
            rep_link_dir = p5.evaluate_evidence_dir(link_dir)
            self.assertFalse(rep_link_dir["passed"])
            self.assertEqual(rep_link_dir["passed_count"], 0)

            # Symlinked file
            real_f = Path(td) / "real.json"
            real_f.write_text((d / "oobe_search.json").read_text(encoding="utf-8"), encoding="utf-8")
            (d / "oobe_search.json").unlink()
            os.symlink(real_f, d / "oobe_search.json")
            rep_sym_file = p5.evaluate_evidence_dir(d)
            self.assertFalse(rep_sym_file["passed"])
            self.assertEqual(rep_sym_file["passed_count"], 3)

            # Oversized file
            (d / "oobe_search.json").unlink()
            (d / "oobe_search.json").write_text("{" + " " * (p5.MAX_JSON_BYTES + 10) + "}", encoding="utf-8")
            rep_big = p5.evaluate_evidence_dir(d)
            self.assertFalse(rep_big["passed"])
            self.assertEqual(rep_big["passed_count"], 3)

    def test_zero_network_imports(self) -> None:
        forbidden = {"socket", "urllib", "http", "ftplib", "smtplib", "requests", "httpx", "aiohttp"}
        src = (REPO_ROOT / "testing" / "phase5" / "check_phase5_exits.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        found = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    found.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                found.add(node.module.split(".")[0])
        self.assertEqual(found & forbidden, set())


if __name__ == "__main__":
    unittest.main()
