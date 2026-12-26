#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Cross-repo CI/smoke parity contract across Makefile, .github/workflows/, run-job.sh, and suite.toml."""

from __future__ import annotations

import os
import pathlib
import re
import subprocess
import sys
import tomllib
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
MAKEFILE = REPO_ROOT / "Makefile"
WORKFLOWS_DIR = REPO_ROOT / ".github/workflows"
RUN_JOB_SH = REPO_ROOT / "testing/ci/container/run-job.sh"
SUITE_TOML = REPO_ROOT / "testing/smoke/suite.toml"

REQUIRED_MAKE_TARGETS = frozenset(
    {
        "test",
        "smoke",
        "smoke-all",
        "boot",
        "change-gate",
        "fuzz",
        "tsan",
        "rust-check",
        "phase7-check",
        "ci-local",
    }
)
FORBIDDEN_HOME_TOKENS = ("$HOME", "${HOME}", "~/", "/home/", "/root/")


class MakefileWorkflowsAndSuiteTomlCiParityContractTest(unittest.TestCase):
    def test_01_spdx_headers_present_on_makefile_workflows_run_job_and_suite_toml(self) -> None:
        targets = [MAKEFILE, RUN_JOB_SH, SUITE_TOML] + sorted(WORKFLOWS_DIR.glob("*.yml"))
        self.assertGreaterEqual(len(targets), 4)
        for path in targets:
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:10])
            self.assertIn(
                "SPDX-License-Identifier:",
                head,
                f"missing SPDX header in {path.relative_to(REPO_ROOT).as_posix()}",
            )

    def test_02_ci_yml_jobs_align_1_to_1_with_run_job_sh_and_makefile_targets(self) -> None:
        mk = MAKEFILE.read_text(encoding="utf-8")
        ci = (WORKFLOWS_DIR / "ci.yml").read_text(encoding="utf-8")
        rj = RUN_JOB_SH.read_text(encoding="utf-8")

        mk_targets = set(re.findall(r"^([a-zA-Z0-9_-]+):", mk, re.M))
        missing_targets = sorted(REQUIRED_MAKE_TARGETS - mk_targets)
        self.assertEqual(missing_targets, [], f"missing required Makefile targets: {missing_targets}")

        ci_run_jobs = sorted(set(re.findall(r"run-job\.sh\s+([a-zA-Z0-9_-]+)", ci)))
        rj_cases = sorted(set(re.findall(r"^\s+([a-zA-Z0-9_-]+)\)\s*$", rj, re.M)))
        self.assertTrue(ci_run_jobs, "ci.yml must invoke testing/ci/container/run-job.sh")
        self.assertEqual(
            ci_run_jobs,
            rj_cases,
            f"ci.yml run-job.sh calls {ci_run_jobs} != run-job.sh cases {rj_cases}",
        )

    def test_03_suite_toml_tags_and_hygiene_align_with_makefile_and_ci(self) -> None:
        st = tomllib.loads(SUITE_TOML.read_text(encoding="utf-8"))
        entries = st.get("test", [])
        self.assertGreaterEqual(len(entries), 809)

        all_tags: set[str] = set()
        pypath_entries: list[str] = []
        home_entries: list[str] = []
        for entry in entries:
            name = entry["name"]
            cmd = entry.get("cmd", "")
            all_tags.update(entry.get("tags", []))
            if "PYTHONPATH" in cmd:
                pypath_entries.append(name)
            if any(tok in cmd for tok in FORBIDDEN_HOME_TOKENS):
                home_entries.append(name)

        self.assertEqual(pypath_entries, [], f"PYTHONPATH= workarounds found in suite.toml: {pypath_entries}")
        self.assertEqual(home_entries, [], f"HOME-dependent commands found in suite.toml: {home_entries}")

        mk = MAKEFILE.read_text(encoding="utf-8")
        rj = RUN_JOB_SH.read_text(encoding="utf-8")
        referenced_tags: set[str] = set()
        for blob in (mk, rj):
            for m in re.finditer(r"--(?:tags|exclude-tags)\s+([a-zA-Z0-9_,-]+)", blob):
                for tag in m.group(1).split(","):
                    if tag:
                        referenced_tags.add(tag)
        self.assertTrue(referenced_tags, "expected --tags references in Makefile / run-job.sh")
        missing_tags = sorted(referenced_tags - all_tags)
        self.assertEqual(missing_tags, [], f"CI/Makefile references unknown suite.toml tags: {missing_tags}")

    def test_04_smoke_list_and_non_root_runner_work_under_home_nonexistent(self) -> None:
        env = os.environ.copy()
        env["HOME"] = "/nonexistent"
        env.pop("PYTHONPATH", None)

        r_list = subprocess.run(
            [sys.executable, str(REPO_ROOT / "testing/smoke/smoke.py"), "--list"],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_list.returncode, 0, r_list.stdout + r_list.stderr)
        self.assertIn("testing.makefile-workflows-and-suite-toml-ci-parity-contract", r_list.stdout)


if __name__ == "__main__":
    unittest.main()
