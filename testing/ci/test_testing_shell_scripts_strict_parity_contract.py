#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract tests for the 7 earlier-pass testing/ shell scripts:
- testing/ci/ci_local.sh
- testing/ci/fuzz.sh
- testing/ci/fuzz_tools.sh
- testing/ci/python_fuzz.sh
- testing/ci/tsan.sh
- testing/ci/container/run-job.sh
- testing/smoke/desktop_reference.sh
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPTS = [
    REPO_ROOT / "testing" / "ci" / "ci_local.sh",
    REPO_ROOT / "testing" / "ci" / "fuzz.sh",
    REPO_ROOT / "testing" / "ci" / "fuzz_tools.sh",
    REPO_ROOT / "testing" / "ci" / "python_fuzz.sh",
    REPO_ROOT / "testing" / "ci" / "tsan.sh",
    REPO_ROOT / "testing" / "ci" / "container" / "run-job.sh",
    REPO_ROOT / "testing" / "smoke" / "desktop_reference.sh",
]


class TestingShellScriptsStrictParityTest(unittest.TestCase):
    def test_all_seven_scripts_pass_bash_n_and_declare_strict_headers(self) -> None:
        for p in SCRIPTS:
            r = subprocess.run(["bash", "-n", str(p)], capture_output=True, text=True, timeout=15, check=False)
            self.assertEqual(r.returncode, 0, f"{p}: {r.stderr}")
            src = p.read_text(encoding="utf-8")
            self.assertIn("set -euo pipefail", src, str(p))
            self.assertIn("IFS=$'\\n\\t'", src, str(p))
            self.assertIn("umask 077", src, str(p))
            self.assertIn("[[:cntrl:]]", src, str(p))

    def test_ci_local_and_desktop_reference_refuse_whitespace_control_and_fifo_exit_2(self) -> None:
        ci_local = REPO_ROOT / "testing" / "ci" / "ci_local.sh"
        desk_ref = REPO_ROOT / "testing" / "smoke" / "desktop_reference.sh"
        with tempfile.TemporaryDirectory() as td:
            fifo = pathlib.Path(td) / "bad.fifo"
            os.mkfifo(fifo, 0o600)
            for args in (
                ["fetch", "   "],
                ["fetch", "/tmp/a\x07b"],
                ["fetch", str(fifo)],
                ["run", "--out", "/proc/self"],
            ):
                res = subprocess.run(["bash", str(ci_local), *args], cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=15, check=False)
                self.assertEqual(res.returncode, 2, f"ci_local {args!r}: rc={res.returncode} stderr={res.stderr}")
            sha = "a" * 64
            for args in (
                ["   ", sha],
                ["/tmp/a\x07b", sha],
                [str(fifo), sha],
                ["/proc/self", sha],
            ):
                res = subprocess.run(["bash", str(desk_ref), *args], cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=15, check=False)
                self.assertEqual(res.returncode, 2, f"desktop_reference {args!r}: rc={res.returncode} stderr={res.stderr}")

    def test_fuzz_tsan_and_run_job_refuse_whitespace_control_and_fifo_env_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fifo = pathlib.Path(td) / "env.fifo"
            os.mkfifo(fifo, 0o600)
            cases = [
                (REPO_ROOT / "testing" / "ci" / "fuzz.sh", "FUZZ_ARTIFACT_DIR", []),
                (REPO_ROOT / "testing" / "ci" / "fuzz_tools.sh", "WCOS_FUZZ_VENV", ["--check"]),
                (REPO_ROOT / "testing" / "ci" / "python_fuzz.sh", "WCOS_FUZZ_VENV", []),
                (REPO_ROOT / "testing" / "ci" / "tsan.sh", "TSAN_OUT", ["--probe"]),
                (REPO_ROOT / "testing" / "ci" / "container" / "run-job.sh", "WCOS_CI_STEPS", ["rust"]),
            ]
            for script, var, args in cases:
                for bad in ("   ", "/tmp/a\x07b", str(fifo), "/proc/self"):
                    env = dict(os.environ)
                    env[var] = bad
                    res = subprocess.run(
                        ["bash", str(script), *args],
                        cwd=str(REPO_ROOT),
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=15,
                        check=False,
                    )
                    self.assertEqual(res.returncode, 2, f"{script.name} {var}={bad!r}: rc={res.returncode} stderr={res.stderr}")


if __name__ == "__main__":
    unittest.main()
