#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit and contract tests for docs/roadmap/PHASE7_PLAN.md and
testing/phase7/check_phase7_exits.py.
"""

from __future__ import annotations

import ast
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
CHECKER = REPO_ROOT / "testing" / "phase7" / "check_phase7_exits.py"
PLAN = REPO_ROOT / "docs" / "roadmap" / "PHASE7_PLAN.md"

sys.path.insert(0, str(REPO_ROOT / "testing" / "phase7"))
sys.path.insert(0, str(REPO_ROOT / "testing" / "privacy"))
sys.path.insert(0, str(REPO_ROOT / "security" / "scanner-proto"))

import check_phase7_exits as p7  # noqa: E402
import privacy_lint  # noqa: E402
import secret_leak_audit  # noqa: E402

FORBIDDEN_NET_MODULES = {
    "http",
    "urllib",
    "requests",
    "socket",
    "ftplib",
    "smtplib",
    "ssl",
    "aiohttp",
    "httpx",
    "websockets",
    "paramiko",
}
MARKDOWN_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


class Phase7PlanAndExitCheckerTest(unittest.TestCase):
    def test_cli_help_and_dry_run_pass(self) -> None:
        h = subprocess.run(
            [sys.executable, str(CHECKER), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(h.returncode, 0, h.stderr)
        for flag in ("--dry-run", "--strict-spdx", "--plan", "--json"):
            self.assertIn(flag, h.stdout)

        r = subprocess.run(
            [sys.executable, str(CHECKER), "--dry-run", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        data = json.loads(r.stdout)
        self.assertTrue(data["passed"])
        self.assertEqual(data["passed_count"], 5)
        self.assertEqual(data["total_count"], 5)

    def test_live_mode_fails_closed_while_features_unverified(self) -> None:
        raw = PLAN.read_text(encoding="utf-8")
        unverified = raw.replace("| VERIFIED |", "| IN_PROGRESS |")
        with tempfile.TemporaryDirectory() as td:
            plan_copy = Path(td) / "PHASE7_PLAN.md"
            plan_copy.write_text(unverified, encoding="utf-8")
            r = subprocess.run(
                [sys.executable, str(CHECKER), "--plan", str(plan_copy), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        data = json.loads(r.stdout)
        self.assertFalse(data["passed"])
        self.assertEqual(data["passed_count"], 1)
        self.assertTrue(data["exits"][0]["passed"])
        for ex in data["exits"][1:]:
            self.assertFalse(ex["passed"], f"Exit {ex['number']} should fail closed")

    def test_synthetic_all_verified_plan_passes_live_mode(self) -> None:
        raw = PLAN.read_text(encoding="utf-8")
        verified = raw.replace("| IN_PROGRESS |", "| VERIFIED |").replace("| PLANNED |", "| VERIFIED |")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plan_copy = root / "PHASE7_PLAN.md"
            plan_copy.write_text(verified, encoding="utf-8")
            (root / "docs" / "kernel").mkdir(parents=True)
            (root / "docs" / "kernel" / "HARDWARE_DRIVER_MATRIX.md").write_text("# Matrix\n", encoding="utf-8")
            (root / "kernel" / "config" / "hardware").mkdir(parents=True)
            (root / "kernel" / "config" / "hardware" / "gpu.frag").write_text("# stub\n", encoding="utf-8")
            report = p7.evaluate_phase7_exits(plan_copy, repo_root=root, dry_run=False, strict_spdx=False)
            self.assertTrue(report["passed"], report)
            self.assertEqual(report["passed_count"], 5)

    def test_missing_id_and_special_paths_fail_closed(self) -> None:
        raw = PLAN.read_text(encoding="utf-8")
        broken = "\n".join(ln for ln in raw.splitlines() if not ln.startswith("| `P7-41` |"))
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "broken.md"
            p.write_text(broken, encoding="utf-8")
            rep = p7.evaluate_phase7_exits(p, repo_root=REPO_ROOT, dry_run=True, strict_spdx=False)
            self.assertFalse(rep["passed"])
            self.assertIn("P7-41", rep["exits"][0]["detail"])

            sym = Path(td) / "link.md"
            sym.symlink_to(PLAN)
            with self.assertRaises(ValueError):
                p7.parse_phase7_plan(sym)

        with self.assertRaises(ValueError):
            p7.parse_phase7_plan(Path("/dev/null"))

    def test_plan_links_privacy_secret_spdx_and_zero_network_ast(self) -> None:
        text = PLAN.read_text(encoding="utf-8")
        self.assertEqual(secret_leak_audit.scan_text_for_secrets(text, "docs/roadmap/PHASE7_PLAN.md"), [])
        patterns = privacy_lint.load_patterns(REPO_ROOT / "testing" / "privacy" / "patterns.txt")
        priv_hits = [lbl for lbl, rx in patterns if re.search(rx, text, re.IGNORECASE)]
        self.assertEqual(priv_hits, [], f"Privacy lint hits in PHASE7_PLAN.md: {priv_hits}")

        for raw_target in MARKDOWN_LINK_RE.findall(text):
            if raw_target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            target = raw_target.split("#", 1)[0]
            resolved = (PLAN.parent / target).resolve()
            self.assertTrue(resolved.exists(), f"Broken link {raw_target!r} in PHASE7_PLAN.md")

        for py_file in (CHECKER, Path(__file__)):
            src = py_file.read_text(encoding="utf-8")
            head = "\n".join(src.splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"Missing SPDX in {py_file}")
            tree = ast.parse(src, filename=str(py_file))
            roots: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        roots.add(alias.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom) and node.module:
                    roots.add(node.module.split(".")[0])
            self.assertEqual(roots & FORBIDDEN_NET_MODULES, set(), f"Network import in {py_file}")


    def test_write_evidence_writes_bundle_and_refuses_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "phase7_evidence.json"
            r = subprocess.run(
                [
                    sys.executable,
                    str(CHECKER),
                    "--dry-run",
                    "--json",
                    "--write-evidence",
                    str(out),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertTrue(out.is_file())
            ev = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(ev["schema"], "wcos-phase7-exit-evidence-v1")
            self.assertTrue(ev["passed"])
            self.assertEqual(ev["passed_count"], 5)
            self.assertEqual(len(ev["exits"]), 5)
            self.assertTrue(ev["generated_at_utc"].endswith("Z"))

            real_target = Path(td) / "real.json"
            real_target.write_text("{}", encoding="utf-8")
            link = Path(td) / "link.json"
            link.symlink_to(real_target)
            r_sym = subprocess.run(
                [
                    sys.executable,
                    str(CHECKER),
                    "--dry-run",
                    "--write-evidence",
                    str(link),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_sym.returncode, 2, r_sym.stdout + r_sym.stderr)

if __name__ == "__main__":
    unittest.main()
