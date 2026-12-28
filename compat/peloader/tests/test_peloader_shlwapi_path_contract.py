#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Self-contained contract for SHLWAPI.dll path helpers and generated coverage report licensing."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PE = ROOT / "compat" / "peloader"
CORE = [PE / "src" / n for n in ("pe.c", "loader.c", "win32.c")]
SPDX = "<!-- SPDX-License-Identifier: MPL-2.0 -->"


class TestShlwapiPathContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="wcos-shlwapi-contract-")
        cls.dir = Path(cls.tmp.name)
        cls.env = dict(os.environ)
        cls.env["ASAN_OPTIONS"] = "detect_leaks=0"
        cls.env["UBSAN_OPTIONS"] = "halt_on_error=1"

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def build(self, name, source, sanitize=False):
        out = self.dir / name
        cmd = ["gcc", "-O2", "-g", "-std=c11", "-Wall", "-Wextra", "-Werror",
               f"-I{PE / 'src'}", "-o", str(out), *map(str, CORE), str(source)]
        if sanitize:
            cmd[1:1] = ["-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                        "-fno-omit-frame-pointer"]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return out

    def run_unit(self, sanitize):
        binary = self.build("unit-san" if sanitize else "unit",
                            PE / "tests" / "test_win32_shlwapi.c", sanitize)
        p = subprocess.run([str(binary)], capture_output=True, text=True,
                           env=self.env, timeout=60)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertRegex(p.stdout, r"test_win32_shlwapi: \d+ checks, 0 failures")

    def test_normal(self):
        self.run_unit(False)

    def test_sanitizers(self):
        self.run_unit(True)

    def test_reported_exports_and_generated_report(self):
        loader = self.build("wcos-peload", PE / "src" / "main.c")
        generator = self.build("delay", PE / "tests" / "test_delay_binding.c")
        work = self.dir / "work"
        (work / "apps").mkdir(parents=True)
        p = subprocess.run([str(generator), "--emit", str(work / "apps")],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        image = work / "apps" / "good.exe"
        data = bytearray(image.read_bytes())
        for old, new in ((b"KERNEL32.dll", b"SHLWAPI.dll"),
                         (b"lstrlenA", b"PathFindFileNameA"),
                         (b"GetCurrentProcessId", b"SHDeleteKeyA")):
            idx = data.find(old + b"\0")
            self.assertNotEqual(idx, -1)
            data[idx:idx + len(new) + 1] = new + b"\0"
        image.write_bytes(data)

        p = subprocess.run([str(loader), "--report", "--coverage", "--json", str(image)],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        cov = json.loads(p.stdout)["coverage"]
        self.assertEqual(cov["resolver_exports"], 359)
        self.assertEqual(cov["delay_total"], 2)
        self.assertEqual(cov["delay_implemented"], 1)

        corpus = self.dir / "corpus.toml"
        corpus.write_text('[[app]]\nid = "delay"\nname = "delay"\nfile = "good.exe"\n',
                          encoding="utf-8")
        cmd = [sys.executable, str(PE / "tools" / "corpus_coverage.py"),
               "--peload", str(loader), "--work", str(work), "--corpus", str(corpus)]
        p = subprocess.run(cmd + ["--json"], capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        summary = json.loads(p.stdout)["summary"]
        self.assertEqual(summary["total_delay_imports"], 2)
        self.assertEqual(summary["total_delay_implemented"], 1)

        out = self.dir / "report.md"
        p = subprocess.run(cmd + ["--write", "--out", str(out)],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(out.read_text(encoding="utf-8").splitlines()[1], SPDX)
        committed = (ROOT / "docs" / "compat" / "PE_COVERAGE_REPORT.md").read_text(encoding="utf-8")
        self.assertEqual(committed.splitlines()[1], SPDX)


if __name__ == "__main__":
    unittest.main()
