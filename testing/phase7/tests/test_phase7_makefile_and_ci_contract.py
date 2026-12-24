#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for make phase7-check and Phase 7 CI wiring."""

from __future__ import annotations

import pathlib
import re
import shutil
import subprocess
import sys
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
MAKEFILE = REPO_ROOT / "Makefile"
CI_YML = REPO_ROOT / ".github" / "workflows" / "ci.yml"
RUN_JOB = REPO_ROOT / "testing" / "ci" / "container" / "run-job.sh"
CHECK_CMD = "python3 testing/phase7/check_phase7_exits.py --dry-run --strict-spdx"


class Phase7MakefileAndCiContractTests(unittest.TestCase):
    def test_makefile_declares_phony_phase7_check_target(self) -> None:
        text = MAKEFILE.read_text(encoding="utf-8")
        match = re.search(
            r"(?m)^phase7-check:\s*\n\t(.+)$",
            text,
        )
        self.assertIsNotNone(match, "Makefile must define phase7-check with a tab-indented recipe")
        assert match is not None
        self.assertIn(CHECK_CMD, match.group(1))
        phony_lines = [ln for ln in text.splitlines() if ln.startswith(".PHONY:")]
        self.assertTrue(
            any("phase7-check" in ln.split() for ln in phony_lines),
            "phase7-check must be listed in .PHONY",
        )
        make_bin = shutil.which("make")
        if make_bin:
            dry = subprocess.run(
                [make_bin, "-n", "phase7-check"],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn(CHECK_CMD, dry.stdout)

    def test_phase7_check_command_passes_strict_spdx(self) -> None:
        make_bin = shutil.which("make")
        cmd = (
            [make_bin, "phase7-check"]
            if make_bin
            else [
                sys.executable,
                "testing/phase7/check_phase7_exits.py",
                "--dry-run",
                "--strict-spdx",
            ]
        )
        res = subprocess.run(
            cmd,
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("PHASE7-EXITS-1-5-DRYRUN: PASS (5/5 exits)", res.stdout)

    def test_ci_workflow_and_run_job_wire_phase7_strict_spdx_check(self) -> None:
        ci_text = CI_YML.read_text(encoding="utf-8")
        self.assertIn(CHECK_CMD, ci_text)
        build_test_block = ci_text.split("\n  build-test:\n", 1)[1].split("\n  boot:\n", 1)[0]
        self.assertIn(CHECK_CMD, build_test_block)
        self.assertIn('docker run --rm --user "$(id -u):$(id -g)"', build_test_block)

        rj_text = RUN_JOB.read_text(encoding="utf-8")
        rj_build_test = rj_text.split("  build-test)\n", 1)[1].split("    ;;\n", 1)[0]
        self.assertIn(CHECK_CMD, rj_build_test)
        subprocess.run(["bash", "-n", str(RUN_JOB)], cwd=REPO_ROOT, check=True)

    def test_contract_file_has_mpl2_spdx_header(self) -> None:
        head = "\n".join(pathlib.Path(__file__).read_text(encoding="utf-8").splitlines()[:5])
        self.assertIn("SPDX-License-Identifier: MPL-2.0", head)


if __name__ == "__main__":
    unittest.main()
