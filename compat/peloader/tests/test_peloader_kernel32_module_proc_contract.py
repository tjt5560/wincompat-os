#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host contract for KERNEL32 module, process time, large page, and message APIs."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
PELOADER_DIR = REPO_ROOT / "compat" / "peloader"
SRC_DIR = PELOADER_DIR / "src"
TEST_SRC = PELOADER_DIR / "tests" / "test_win32_kernel32_module_proc.c"
CORE_SRCS = [SRC_DIR / "pe.c", SRC_DIR / "loader.c", SRC_DIR / "win32.c"]
MAIN_SRC = SRC_DIR / "main.c"
BASE_CFLAGS = ["-std=c11", "-Wall", "-Wextra", "-Wno-unused-parameter", "-Werror"]


class TestPeloaderKernel32ModuleProcContract(unittest.TestCase):
    def _build_and_run(self, extra_flags: list[str]) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-peload-modproc-") as td:
            tdir = Path(td)
            tbin = tdir / "test_modproc"
            peload = tdir / "wcos-peload"
            pe_path = tdir / "synthetic_modproc.exe"

            b1 = subprocess.run(
                ["gcc", *BASE_CFLAGS, *extra_flags, f"-I{SRC_DIR}", "-o", str(tbin), str(TEST_SRC), *[str(s) for s in CORE_SRCS]],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(b1.returncode, 0, f"unit test build failed:\n{b1.stderr}")

            r1 = subprocess.run([str(tbin)], capture_output=True, text=True, check=False, timeout=30)
            self.assertEqual(r1.returncode, 0, f"unit test failed:\n{r1.stdout}\n{r1.stderr}")
            self.assertIn("0 failures", r1.stdout)

            em = subprocess.run([str(tbin), "--emit", str(pe_path)], capture_output=True, text=True, check=False, timeout=15)
            self.assertEqual(em.returncode, 0, f"emit failed:\n{em.stderr}")
            self.assertTrue(pe_path.is_file())

            b2 = subprocess.run(
                ["gcc", *BASE_CFLAGS, *extra_flags, f"-I{SRC_DIR}", "-o", str(peload), *[str(s) for s in CORE_SRCS], str(MAIN_SRC)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(b2.returncode, 0, f"peload build failed:\n{b2.stderr}")

            r2 = subprocess.run(
                [str(peload), "--run", str(pe_path), "--arg1"],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
                env={k: v for k, v in os.environ.items() if k != "PYTHONPATH"},
            )
            self.assertEqual(r2.returncode, 29, f"synthetic PE run failed (rc={r2.returncode}):\n{r2.stdout}\n{r2.stderr}")

    def test_normal_build_and_cli_run(self) -> None:
        self._build_and_run(["-O2", "-g"])

    def test_asan_ubsan_build_and_cli_run(self) -> None:
        self._build_and_run(["-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined"])


if __name__ == "__main__":
    unittest.main()
