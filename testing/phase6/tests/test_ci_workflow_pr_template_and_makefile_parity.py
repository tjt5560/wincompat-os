#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Phase 6 contract tests for .github/workflows/ci.yml,
.github/pull_request_template.md, testing/ci/container/run-job.sh,
CONTRIBUTING.md, and root Makefile target parity.

Zero network, no QEMU, <1 s.
"""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]
CI_YML = REPO_ROOT / ".github/workflows/ci.yml"
PR_TEMPLATE = REPO_ROOT / ".github/pull_request_template.md"
MAKEFILE = REPO_ROOT / "Makefile"
CONTRIBUTING = REPO_ROOT / "CONTRIBUTING.md"
RUN_JOB = REPO_ROOT / "testing/ci/container/run-job.sh"

EXPECTED_CI_JOBS = {"build-test", "boot", "change-gate", "fuzz", "tsan", "rust"}
FORBIDDEN_NET_MODULES = {
    "urllib",
    "urllib3",
    "requests",
    "http",
    "httpx",
    "aiohttp",
    "socket",
    "ftplib",
    "smtplib",
    "ssl",
}


def _parse_makefile() -> tuple[set[str], set[str]]:
    text = MAKEFILE.read_text(encoding="utf-8")
    targets = set(re.findall(r"^([a-z][a-z0-9_-]*):(?!=)", text, re.M))
    phony_match = re.search(r"^\.PHONY:\s*(.+)$", text, re.M)
    assert phony_match is not None, "Makefile missing .PHONY line"
    phony = set(phony_match.group(1).split())
    return targets, phony


class TestCiWorkflowPrTemplateAndMakefileParity(unittest.TestCase):
    def test_ci_workflow_pinned_hygiene_and_run_job_parity(self) -> None:
        data = yaml.safe_load(CI_YML.read_text(encoding="utf-8"))
        self.assertEqual(data["name"], "ci")
        jobs = data["jobs"]
        self.assertEqual(set(jobs.keys()), EXPECTED_CI_JOBS)
        self.assertEqual(jobs["boot"]["needs"], "build-test")
        self.assertEqual(jobs["build-test"]["env"]["WCOS_REQUIRE_DBUS"], "1")

        run_job_text = RUN_JOB.read_text(encoding="utf-8")
        for job_name, job in jobs.items():
            self.assertEqual(job["runs-on"], "ubuntu-24.04", f"{job_name} must pin ubuntu-24.04")
            steps = job["steps"]
            found_run_job = False
            for step in steps:
                uses = step.get("uses")
                if uses:
                    self.assertIn("@", uses, f"{job_name} unpinned action {uses}")
                    ref = uses.rsplit("@", 1)[1]
                    self.assertNotIn(ref, {"main", "master", "latest", "HEAD"}, f"{job_name} floating ref {uses}")
                    if uses.startswith("docker/build-push-action@"):
                        w = step.get("with", {})
                        self.assertEqual(w.get("file"), "testing/ci/container/Dockerfile")
                        self.assertTrue(w.get("load"))
                        self.assertNotEqual(w.get("push"), True)
                run_cmd = step.get("run", "")
                if f"testing/ci/container/run-job.sh {job_name}" in run_cmd:
                    found_run_job = True
            self.assertTrue(found_run_job, f"{job_name} missing run-job.sh {job_name} invocation")
            self.assertIn(f"  {job_name})", run_job_text, f"run-job.sh missing case branch for {job_name}")

    def test_run_job_make_targets_exist_in_makefile(self) -> None:
        targets, phony = _parse_makefile()
        self.assertEqual(targets, phony, f"Makefile recipe/PHONY mismatch: diff={targets ^ phony}")

        run_job_text = RUN_JOB.read_text(encoding="utf-8")
        ci_make_targets = set(re.findall(r"\bmake\s+([a-z][a-z0-9_-]*)\b", run_job_text))
        self.assertGreaterEqual(len(ci_make_targets), 8)
        for t in sorted(ci_make_targets):
            self.assertIn(t, targets, f"run-job.sh calls 'make {t}' which is missing from Makefile")

    def test_contributing_and_pr_template_make_commands_and_scripts_exist(self) -> None:
        targets, _ = _parse_makefile()
        for doc in (CONTRIBUTING, PR_TEMPLATE):
            text = doc.read_text(encoding="utf-8")
            for m in re.finditer(r"`make\s+([^`]+)`", text):
                toks = m.group(1).split()
                if toks[0] == "-C":
                    continue
                for tok in toks:
                    self.assertIn(tok, targets, f"{doc.name} references unknown make target '{tok}'")

        mk_text = MAKEFILE.read_text(encoding="utf-8")
        for script in re.findall(r"\b((?:testing|kernel|shell|tools)/[A-Za-z0-9_./-]+\.(?:py|sh))\b", mk_text):
            self.assertTrue((REPO_ROOT / script).is_file(), f"Makefile references missing script {script}")

    def test_pr_template_required_sections_and_certifications(self) -> None:
        text = PR_TEMPLATE.read_text(encoding="utf-8")
        for required in (
            "docs/CLEAN_ROOM_AND_IP_GUIDELINES.md",
            "## What and why",
            "## Areas touched",
            "## Test evidence",
            "## Provenance",
            "**Sources used**",
            "**Third-party code or assets included**",
            "**AI assistance**",
            "## Certifications",
            "Signed-off-by:",
            "Developer Certificate of Origin 1.1",
            "**Originality:**",
            "**Taint:**",
            "No Microsoft assets",
            "## Reviewer checks (maintainers)",
        ):
            self.assertIn(required, text, f"PR template missing required text: {required}")

    def test_zero_network_ast_and_spdx(self) -> None:
        me = Path(__file__)
        text = me.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(text.splitlines()[:5]))
        tree = ast.parse(text, filename=str(me))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".", 1)[0], FORBIDDEN_NET_MODULES)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".", 1)[0], FORBIDDEN_NET_MODULES)


if __name__ == "__main__":
    unittest.main()
