#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary parity contract tests for peloader C test harnesses."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
PELOADER = REPO_ROOT / "compat/peloader"
SRC_DIR = PELOADER / "src"
TESTS_DIR = PELOADER / "tests"
FIXTURES_BIN = PELOADER / "fixtures/bin"
CORE_SRCS = (
    str(SRC_DIR / "pe.c"),
    str(SRC_DIR / "loader.c"),
    str(SRC_DIR / "win32.c"),
)
C_HARNESSES = (
    TESTS_DIR / "test_pe.c",
    TESTS_DIR / "test_pe_dirs.c",
    TESTS_DIR / "fuzz_pe.c",
)


class PeloaderCTestHarnessesStrictParityTests(unittest.TestCase):
    def test_spdx_and_safe_open_tokens_present(self) -> None:
        for cf in C_HARNESSES:
            src = cf.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src, cf.name)
            self.assertIn("O_NOFOLLOW", src, cf.name)
            self.assertIn("O_CLOEXEC", src, cf.name)
            self.assertIn("O_NOCTTY", src, cf.name)
            self.assertIn("lstat(", src, cf.name)

    def test_strict_c11_werror_compile_and_fail_closed_boundaries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-peload-ctest-strict-") as tmp:
            t = Path(tmp)
            test_pe = t / "test_pe"
            test_pe_dirs = t / "test_pe_dirs"
            fuzz_pe = t / "fuzz_pe"
            fuzz_obj = t / "fuzz_pe.o"

            builds = [
                (["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-I", str(SRC_DIR), str(TESTS_DIR / "test_pe.c"), *CORE_SRCS, "-o", str(test_pe)], "test_pe"),
                (["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-I", str(SRC_DIR), str(TESTS_DIR / "test_pe_dirs.c"), *CORE_SRCS, "-o", str(test_pe_dirs)], "test_pe_dirs"),
                (["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-DWCOS_FUZZ_STANDALONE", "-I", str(SRC_DIR), str(TESTS_DIR / "fuzz_pe.c"), *CORE_SRCS, "-o", str(fuzz_pe)], "fuzz_pe"),
                (["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-I", str(SRC_DIR), "-c", str(TESTS_DIR / "fuzz_pe.c"), "-o", str(fuzz_obj)], "fuzz_pe.o"),
            ]
            for cmd, label in builds:
                r = subprocess.run(cmd, capture_output=True, text=True, check=False)
                self.assertEqual(r.returncode, 0, f"{label} build failed: {r.stderr}")

            # Live positive runs
            r = subprocess.run([str(test_pe), str(FIXTURES_BIN)], capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("0 failures", r.stdout)

            r = subprocess.run([str(test_pe_dirs)], capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("0 failures", r.stdout)

            emit_dir = t / "emit"
            emit_dir.mkdir(mode=0o700)
            r = subprocess.run([str(test_pe_dirs), "--emit", str(emit_dir)], capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue((emit_dir / "exports64.exe").is_file())

            r = subprocess.run([str(fuzz_pe), str(FIXTURES_BIN), "25", "1214"], capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("fuzz_pe:", r.stdout)

            # Fail-closed exit 2 boundary checks
            sym_dir = t / "symdir"
            sym_dir.symlink_to(FIXTURES_BIN)
            fifo_path = t / "pipe.fifo"
            os.mkfifo(fifo_path)

            bad_paths = [
                "",
                "   ",
                "/tmp/bad\npath",
                "/tmp/bad\x7fpath",
                "../escape",
                "/dev/null",
                "/proc/self",
                "/sys/kernel",
                str(sym_dir),
                str(fifo_path),
            ]
            for bp in bad_paths:
                r = subprocess.run([str(test_pe), bp], capture_output=True, text=True, check=False)
                self.assertEqual(r.returncode, 2, f"test_pe {bp!r} -> {r.returncode}")

                r = subprocess.run([str(test_pe_dirs), "--emit", bp], capture_output=True, text=True, check=False)
                self.assertEqual(r.returncode, 2, f"test_pe_dirs --emit {bp!r} -> {r.returncode}")

                r = subprocess.run([str(fuzz_pe), bp, "10", "1"], capture_output=True, text=True, check=False)
                self.assertEqual(r.returncode, 2, f"fuzz_pe {bp!r} -> {r.returncode}")

            # Extra/unknown CLI flags & invalid numeric args -> exit 2
            self.assertEqual(subprocess.run([str(test_pe), str(FIXTURES_BIN), "extra"], capture_output=True, check=False).returncode, 2)
            self.assertEqual(subprocess.run([str(test_pe_dirs), "--unknown"], capture_output=True, check=False).returncode, 2)
            self.assertEqual(subprocess.run([str(test_pe_dirs), "--emit"], capture_output=True, check=False).returncode, 2)
            for bad_num in ("", "0", "-5", "abc", "10x"):
                self.assertEqual(
                    subprocess.run([str(fuzz_pe), str(FIXTURES_BIN), bad_num, "1"], capture_output=True, check=False).returncode,
                    2,
                    f"fuzz_pe iters={bad_num!r}",
                )
            for bad_seed in ("", "-1", "seed", "12z"):
                self.assertEqual(
                    subprocess.run([str(fuzz_pe), str(FIXTURES_BIN), "10", bad_seed], capture_output=True, check=False).returncode,
                    2,
                    f"fuzz_pe seed={bad_seed!r}",
                )


if __name__ == "__main__":
    unittest.main()
