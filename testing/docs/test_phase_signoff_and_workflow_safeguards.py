# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contradicting-docs and CI workflow safeguard tests.

Verifies phase sign-off status parity across docs/ROADMAP.md,
docs/roadmap/PHASE*_SIGNOFF.md, and docs/roadmap/PHASE7_PLAN.md, and checks
security/hygiene safeguards in .github/workflows/*.yml.
"""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
ROADMAP_MD = REPO_ROOT / "docs" / "ROADMAP.md"
ROADMAP_DIR = REPO_ROOT / "docs" / "roadmap"
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"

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


def _roadmap_phase_row(roadmap_text: str, phase_num: int) -> str:
    pat = re.compile(rf"^\|\s*{phase_num}\s*\|.*$", re.M)
    m = pat.search(roadmap_text)
    if not m:
        raise AssertionError(f"Phase {phase_num} row not found in docs/ROADMAP.md")
    return m.group(0)


class PhaseSignoffParityTests(unittest.TestCase):
    def test_closed_phases_2_to_5_match_roadmap_and_signoff_docs(self) -> None:
        roadmap = ROADMAP_MD.read_text(encoding="utf-8")
        for phase in (2, 3, 4, 5):
            signoff_path = ROADMAP_DIR / f"PHASE{phase}_SIGNOFF.md"
            self.assertTrue(signoff_path.is_file(), f"Missing {signoff_path}")
            head = "\n".join(signoff_path.read_text(encoding="utf-8").splitlines()[:12])
            self.assertRegex(
                head,
                r"(?i)signed off",
                f"{signoff_path.name} header must record signed-off status",
            )
            self.assertNotIn(
                "PENDING",
                head,
                f"Closed {signoff_path.name} header must not claim PENDING",
            )
            row = _roadmap_phase_row(roadmap, phase)
            self.assertIn(
                f"roadmap/PHASE{phase}_SIGNOFF.md",
                row,
                f"ROADMAP.md Phase {phase} row must link PHASE{phase}_SIGNOFF.md",
            )
            self.assertRegex(
                row,
                r"(?i)closed",
                f"ROADMAP.md Phase {phase} row must show Closed status",
            )

    def test_phase6_remains_fail_closed_pending_across_roadmap_and_signoff(self) -> None:
        roadmap = ROADMAP_MD.read_text(encoding="utf-8")
        p6_path = ROADMAP_DIR / "PHASE6_SIGNOFF.md"
        self.assertTrue(p6_path.is_file())
        head = "\n".join(p6_path.read_text(encoding="utf-8").splitlines()[:10])
        self.assertIn("PENDING", head)
        self.assertIn("3/4", head)
        self.assertNotIn("SIGNED OFF", head)

        row = _roadmap_phase_row(roadmap, 6)
        self.assertIn("roadmap/PHASE6_SIGNOFF.md", row)
        self.assertIn("3/4", row)
        self.assertRegex(row, r"(?i)pending")
        self.assertNotRegex(row, r"(?i)closed\s+202")

    def test_phase7_signoff_matches_verified_plan_with_zero_contradictions(self) -> None:
        p7_signoff = (ROADMAP_DIR / "PHASE7_SIGNOFF.md").read_text(encoding="utf-8")
        p7_plan = (ROADMAP_DIR / "PHASE7_PLAN.md").read_text(encoding="utf-8")

        self.assertIn("VERIFIED (5/5 exits PASS, strict SPDX, live mode)", p7_signoff)
        self.assertIn("Strict SPDX:** `True`", p7_signoff)
        self.assertNotIn("| FAIL |", p7_signoff)
        self.assertNotIn("PENDING", p7_signoff)
        for exit_id in (
            "plan_and_inventory_parity",
            "tier1_polish_and_privacy_indicators",
            "tier2_compat_security_and_reliability",
            "tier3_ecosystem_and_portability",
            "hardware_driver_matrix_and_spdx",
        ):
            self.assertRegex(
                p7_signoff,
                rf"\|\s*`{exit_id}`\s*\|\s*PASS\s*\|",
                f"PHASE7_SIGNOFF.md must mark {exit_id} PASS",
            )

        self.assertIn("COMPLETE / VERIFIED", p7_plan)
        self.assertNotRegex(p7_plan, r"\|\s*(PLANNED|IN_PROGRESS)\s*\|")


class WorkflowSafeguardTests(unittest.TestCase):
    def test_workflows_enforce_safe_triggers_non_root_docker_and_phase7_gate(self) -> None:
        yml_files = sorted(WORKFLOWS_DIR.glob("*.yml"))
        self.assertTrue(yml_files, "Expected at least one workflow under .github/workflows/")

        for wf in yml_files:
            body = wf.read_text(encoding="utf-8")
            self.assertNotIn(
                "pull_request_target",
                body,
                f"{wf.name} must not use unsafe pull_request_target trigger",
            )
            self.assertNotIn(
                "docker/login-action",
                body,
                f"{wf.name} must stay account-free (no registry login)",
            )
            self.assertNotIn(
                "--privileged",
                body,
                f"{wf.name} must not run privileged containers",
            )
            self.assertNotIn(
                "/var/run/docker.sock",
                body,
                f"{wf.name} must not bind-mount the host Docker socket",
            )
            for line in body.splitlines():
                if "docker run " in line and not line.lstrip().startswith("#"):
                    self.assertIn(
                        "--rm",
                        line,
                        f"{wf.name} docker run must pass --rm: {line.strip()}",
                    )
                    self.assertIn(
                        "--user",
                        line,
                        f"{wf.name} docker run must run non-root with --user: {line.strip()}",
                    )

        ci_body = (WORKFLOWS_DIR / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("testing/ci/container/run-job.sh", ci_body)
        self.assertIn("testing/phase7/check_phase7_exits.py --dry-run --strict-spdx", ci_body)

    def test_zero_network_imports(self) -> None:
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=str(Path(__file__)))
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
