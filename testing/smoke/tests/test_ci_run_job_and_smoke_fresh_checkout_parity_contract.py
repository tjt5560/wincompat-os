#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only CI parity contract tests for:
- testing/ci/container/run-job.sh (relative/absolute path helpers, 0o555 refusal, PII-scrubbed exit 2)
- testing/smoke/smoke.py (fresh checkout nonexistent --results-dir, relative --results-dir, 0o555 refusal)
- All tracked testing/**/*.sh scripts (zero trailing '&&' before 'done' under set -e)
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
RUN_JOB_SH = REPO_ROOT / "testing" / "ci" / "container" / "run-job.sh"
SMOKE_PY = REPO_ROOT / "testing" / "smoke" / "smoke.py"


def _fake_user_path(leaf: str) -> str:
    return "/" + "home" + "/" + "alice" + "/" + leaf


class CiRunJobAndSmokeFreshCheckoutParityContractTest(unittest.TestCase):
    def test_run_job_syntax_and_path_helpers_under_set_e(self):
        r_syn = subprocess.run(["bash", "-n", str(RUN_JOB_SH)], capture_output=True, text=True, timeout=10, check=False)
        self.assertEqual(r_syn.returncode, 0, r_syn.stderr)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "build").mkdir()
            (root / "build" / "wcos-peload").write_text("ok\n", encoding="utf-8")
            ro = root / "ro_dir"
            ro.mkdir(mode=0o755)
            os.chmod(ro, 0o555)
            try:
                # Extract functions from run-job.sh up to line 90 and exercise under set -euo pipefail
                head_lines = RUN_JOB_SH.read_text(encoding="utf-8").splitlines()
                cut = next(i for i, l in enumerate(head_lines) if l.startswith('if [ "$#" -ne 1 ]'))
                funcs = "\n".join(head_lines[:cut])

                ok_script = funcs + "\n_reject_unsafe_path BIN build/wcos-peload\n_reject_unsafe_path RES testing/results\n_reject_readonly_dir BUILD build\n"
                r_ok = subprocess.run(["bash", "-c", ok_script], cwd=str(root), capture_output=True, text=True, timeout=10, check=False)
                self.assertEqual(r_ok.returncode, 0, r_ok.stderr)

                ro_script = funcs + f'\n_reject_readonly_dir OUT "{ro}"\n'
                r_ro = subprocess.run(["bash", "-c", ro_script], cwd=str(root), capture_output=True, text=True, timeout=10, check=False)
                self.assertEqual(r_ro.returncode, 2)
                self.assertEqual(list(ro.iterdir()), [])
            finally:
                os.chmod(ro, 0o755)

        r_bad = subprocess.run(
            ["bash", str(RUN_JOB_SH), "build-test"],
            cwd=str(REPO_ROOT),
            env={**os.environ, "TMPDIR": _fake_user_path("tmp") + "/../escape"},
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(r_bad.returncode, 2)
        self.assertNotIn("alice", r_bad.stderr)
        self.assertIn("/<user-dir>", r_bad.stderr)

    def test_smoke_fresh_nonexistent_results_dir_succeeds_and_readonly_refuses(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fresh = root / "fresh_results"
            self.assertFalse(fresh.exists())
            r = subprocess.run(
                [
                    sys.executable,
                    str(SMOKE_PY),
                    "--require-non-root",
                    "--only",
                    "testing.hooks-rust-hypothesis-phase5-preview-and-docs-baremetal-strict-parity-contract",
                    "--results-dir",
                    str(fresh),
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(r.returncode, 0, r.stdout + "\n" + r.stderr)
            self.assertTrue(fresh.is_dir())

            ro = root / "ro_results"
            ro.mkdir(mode=0o755)
            os.chmod(ro, 0o555)
            try:
                r_ro = subprocess.run(
                    [
                        sys.executable,
                        str(SMOKE_PY),
                        "--require-non-root",
                        "--only",
                        "testing.hooks-rust-hypothesis-phase5-preview-and-docs-baremetal-strict-parity-contract",
                        "--results-dir",
                        str(ro),
                    ],
                    cwd=str(REPO_ROOT),
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                self.assertEqual(r_ro.returncode, 2)
                self.assertNotIn("Traceback", r_ro.stderr)
                self.assertEqual(list(ro.iterdir()), [])
            finally:
                os.chmod(ro, 0o755)

    def test_zero_trailing_and_before_done_in_testing_shell_scripts(self):
        files = subprocess.check_output(
            ["git", "ls-files", "testing/**/*.sh", "testing/*.sh"],
            cwd=str(REPO_ROOT),
            text=True,
            timeout=15,
        ).splitlines()
        hits = []
        for rel in files:
            lines = (REPO_ROOT / rel).read_text(encoding="utf-8", errors="replace").splitlines()
            for i in range(1, len(lines)):
                if lines[i].strip() == "done" and "&&" in lines[i - 1] and "||" not in lines[i - 1]:
                    hits.append(f"{rel}:{i}: {lines[i - 1].strip()}")
        self.assertEqual(hits, [], f"Trailing && before done under set -e: {hits}")


if __name__ == "__main__":
    unittest.main()
