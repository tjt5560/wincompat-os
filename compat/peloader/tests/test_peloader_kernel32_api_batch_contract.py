#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Self-contained contract test for the clean-room KERNEL32.dll API batch in wcos-peload."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
PELOADER_DIR = REPO_ROOT / "compat" / "peloader"
CORE_SRCS = [
    PELOADER_DIR / "src" / "pe.c",
    PELOADER_DIR / "src" / "loader.c",
    PELOADER_DIR / "src" / "win32.c",
]
UNIT_SRC = PELOADER_DIR / "tests" / "test_win32_k32_batch.c"
MAIN_SRC = PELOADER_DIR / "src" / "main.c"
HELLO_CRT = PELOADER_DIR / "fixtures" / "bin" / "hello_crt.exe"
COVERAGE_TOOL = PELOADER_DIR / "tools" / "corpus_coverage.py"
COVERAGE_DOC = REPO_ROOT / "docs" / "compat" / "PE_COVERAGE_REPORT.md"


class TestPeloaderKernel32ApiBatchContract(unittest.TestCase):
    def test_c11_werror_unit_suite_passes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-k32-batch-") as tmp:
            bin_path = Path(tmp) / "test_win32_k32_batch"
            cmd = [
                "gcc",
                "-O2",
                "-g",
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                f"-I{PELOADER_DIR / 'src'}",
                "-o",
                str(bin_path),
                *[str(s) for s in CORE_SRCS],
                str(UNIT_SRC),
            ]
            build = subprocess.run(cmd, capture_output=True, text=True, check=False)
            self.assertEqual(build.returncode, 0, f"gcc failed:\n{build.stderr}")
            run = subprocess.run([str(bin_path)], capture_output=True, text=True, check=False)
            self.assertEqual(run.returncode, 0, f"unit binary failed:\n{run.stdout}\n{run.stderr}")
            self.assertIn("0 failures", run.stdout)

    def test_hello_crt_json_coverage_and_export_count(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-peload-cli-") as tmp:
            peload = Path(tmp) / "wcos-peload"
            cmd = [
                "gcc",
                "-O2",
                "-g",
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-o",
                str(peload),
                *[str(s) for s in CORE_SRCS],
                str(MAIN_SRC),
            ]
            build = subprocess.run(cmd, capture_output=True, text=True, check=False)
            self.assertEqual(build.returncode, 0, f"gcc failed:\n{build.stderr}")
            rep = subprocess.run(
                [str(peload), "--report", "--coverage", "--json", str(HELLO_CRT)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(rep.returncode, 0, rep.stderr)
            data = json.loads(rep.stdout)
            cov = data["coverage"]
            self.assertEqual(cov["resolver_exports"], 387)
            self.assertEqual(cov["implemented"], 26)
            self.assertEqual(cov["total"], 47)
            self.assertEqual(cov["missing"], 21)

    def test_corpus_coverage_report_in_sync_and_improved(self) -> None:
        self.assertTrue(COVERAGE_DOC.is_file())
        doc = COVERAGE_DOC.read_text(encoding="utf-8")
        self.assertIn("387-function M0 shim", doc)
        self.assertIn("1518 resolved by M0 shim", doc)
        self.assertIn("390 resolved by M0 shim", doc)
        chk = subprocess.run(
            ["python3", str(COVERAGE_TOOL), "--check"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        if self._missing_corpus(chk):
            self.skipTest(chk.stderr.strip())
        self.assertEqual(chk.returncode, 0, f"corpus_coverage --check failed:\n{chk.stdout}\n{chk.stderr}")

    @staticmethod
    def _missing_corpus(result: subprocess.CompletedProcess) -> bool:
        return result.returncode == 77 and any(
            line.startswith("SKIP: no fetched corpus binaries found under ")
            for line in result.stderr.splitlines()
        )

    def test_only_missing_corpus_is_skippable(self) -> None:
        from unittest import mock

        cases = (
            (0, "", "pass"),
            (77, "SKIP: no fetched corpus binaries found under kernel/boot/work\n", "skip"),
            (77, "SKIP: loader not built (run make -C compat/peloader)\n", "fail"),
            (77, "", "fail"),
            (1, "corpus_coverage: report is stale\n", "fail"),
            (1, "SKIP: no fetched corpus binaries found under kernel/boot/work\n", "fail"),
            (2, "corpus_coverage: error: unsafe path\n", "fail"),
        )
        for code, stderr, expected in cases:
            with self.subTest(code=code, stderr=stderr):
                result = subprocess.CompletedProcess([], code, stdout="", stderr=stderr)
                with mock.patch.object(subprocess, "run", return_value=result):
                    if expected == "skip":
                        with self.assertRaises(unittest.SkipTest):
                            self.test_corpus_coverage_report_in_sync_and_improved()
                    elif expected == "fail":
                        with self.assertRaises(AssertionError):
                            self.test_corpus_coverage_report_in_sync_and_improved()
                    else:
                        self.test_corpus_coverage_report_in_sync_and_improved()


if __name__ == "__main__":
    unittest.main()
