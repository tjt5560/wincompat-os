#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract tests for:
- testing/ci_local.sh
- testing/smoke/phase1/pending.sh
- testing/ci/tsan_selftest.c
"""

from __future__ import annotations

import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
CI_LOCAL = REPO_ROOT / "testing" / "ci_local.sh"
PENDING = REPO_ROOT / "testing" / "smoke" / "phase1" / "pending.sh"
TSAN_SRC = REPO_ROOT / "testing" / "ci" / "tsan_selftest.c"


class CiLocalPendingAndTsanStrictParityTest(unittest.TestCase):
    def test_ci_local_syntax_hygiene_and_fail_closed_cli_env(self) -> None:
        r = subprocess.run(["bash", "-n", str(CI_LOCAL)], capture_output=True, text=True, timeout=15, check=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        src = CI_LOCAL.read_text(encoding="utf-8")
        self.assertIn("IFS=$'\\n\\t'", src)
        self.assertIn("umask 077", src)
        self.assertIn("_ci_reject_unsafe_path", src)
        self.assertIn("O_NOCTTY", src)
        self.assertIn("allow_nan=False", src)

        for bad_args in (
            ["--job", "invalid-job"],
            ["--unknown-flag"],
            ["--base", ""],
            ["--base", "--upload-pack=evil"],
            ["--base", "main\nHEAD"],
        ):
            res = subprocess.run(
                ["bash", str(CI_LOCAL), *bad_args],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(res.returncode, 2, f"args={bad_args!r} rc={res.returncode} stderr={res.stderr}")

        for bad_fuzz in ("", "0", "3601", "10\n", "abc", "-5"):
            env = dict(os.environ)
            env["FUZZ_SECONDS"] = bad_fuzz
            res = subprocess.run(
                ["bash", str(CI_LOCAL), "--job", "fuzz"],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(res.returncode, 2, f"FUZZ_SECONDS={bad_fuzz!r} rc={res.returncode} stderr={res.stderr}")

    def test_pending_sh_posix_syntax_and_fail_closed_cli(self) -> None:
        r = subprocess.run(["sh", "-n", str(PENDING)], capture_output=True, text=True, timeout=15, check=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        src = PENDING.read_text(encoding="utf-8")
        self.assertIn("set -eu", src)
        self.assertIn("umask 077", src)
        self.assertIn("_p1_reject_unsafe_path", src)

        for bad_args in (
            [],
            ["bogus"],
            ["nonroot", "extra"],
            ["scopes", "extra"],
            ["../etc/passwd"],
            ["nonroot\n"],
        ):
            res = subprocess.run(
                ["sh", str(PENDING), *bad_args],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(res.returncode, 2, f"args={bad_args!r} rc={res.returncode} stderr={res.stderr}")

    def test_tsan_selftest_c_compiles_strict_c11_and_validates_cli(self) -> None:
        cc = shutil.which("gcc") or shutil.which("cc")
        if cc is None:
            self.skipTest("no C compiler available")
        src = TSAN_SRC.read_text(encoding="utf-8")
        self.assertIn("argv == NULL", src)
        self.assertIn("pthread_create", src)
        self.assertIn("pthread_join", src)
        with tempfile.TemporaryDirectory() as td:
            exe = pathlib.Path(td) / "tsan_selftest"
            comp = subprocess.run(
                [cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread", str(TSAN_SRC), "-o", str(exe)],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(comp.returncode, 0, comp.stderr)
            for bad_args in ([], ["bogus"], ["clean", "extra"], [""]):
                res = subprocess.run([str(exe), *bad_args], capture_output=True, text=True, timeout=15, check=False)
                self.assertEqual(res.returncode, 2, f"args={bad_args!r} rc={res.returncode}")
            ok = subprocess.run([str(exe), "clean"], capture_output=True, text=True, timeout=15, check=False)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertIn("tsan_selftest clean: counter=40000", ok.stdout)


if __name__ == "__main__":
    unittest.main()
