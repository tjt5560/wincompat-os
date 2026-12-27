#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Self-contained contract for KERNEL32.dll command-line, console, file and event shims."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PE = ROOT / "compat" / "peloader"
CORE = [PE / "src" / n for n in ("pe.c", "loader.c", "win32.c")]


class TestKernel32IoContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="wcos-k32-io-contract-")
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
                            PE / "tests" / "test_win32_k32_io.c", sanitize)
        p = subprocess.run([str(binary)], capture_output=True, text=True,
                           env=self.env, timeout=60)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertRegex(p.stdout, r"test_win32_k32_io: \d+ checks, 0 failures")

    def test_normal(self):
        self.run_unit(False)

    def test_sanitizers(self):
        self.run_unit(True)

    def test_reported_exports_and_corpus_coverage(self):
        loader = self.build("wcos-peload", PE / "src" / "main.c")
        p = subprocess.run([str(loader), "--report", "--coverage", "--json",
                            str(PE / "fixtures" / "bin" / "hello_crt.exe")],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout)["coverage"]["resolver_exports"], 140)

        generator = self.build("dirs", PE / "tests" / "test_pe_dirs.c")
        synth = self.dir / "synth"
        synth.mkdir()
        p = subprocess.run([str(generator), "--emit", str(synth)],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        delay = sorted(synth.glob("*delay64*"))
        self.assertTrue(delay, [x.name for x in synth.iterdir()])

        work = self.dir / "work"
        (work / "apps").mkdir(parents=True)
        shutil.copyfile(delay[0], work / "apps" / "delay.exe")
        corpus = self.dir / "corpus.toml"
        corpus.write_text('[[app]]\nid = "delay"\nname = "delay"\nfile = "delay.exe"\n',
                          encoding="utf-8")
        p = subprocess.run([sys.executable, str(PE / "tools" / "corpus_coverage.py"),
                            "--peload", str(loader), "--work", str(work),
                            "--corpus", str(corpus), "--json"],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        summary = json.loads(p.stdout)["summary"]
        self.assertEqual(summary["parsed"], 1)
        self.assertEqual(summary["total_delay_imports"], 3)
        self.assertEqual(summary["total_delay_implemented"], 2)


if __name__ == "__main__":
    unittest.main()
