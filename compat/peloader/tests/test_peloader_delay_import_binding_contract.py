#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Self-contained contract for delay-load import binding and coverage reporting."""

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


class TestDelayImportBindingContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="wcos-delay-binding-")
        cls.dir = Path(cls.tmp.name)
        try:
            for name, main, extra in (
                ("unit", PE / "tests" / "test_delay_binding.c", []),
                ("san", PE / "tests" / "test_delay_binding.c",
                 ["-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer"]),
                ("wcos-peload", PE / "src" / "main.c", []),
            ):
                cmd = ["gcc", "-O2", "-g", "-std=c11", "-Wall", "-Wextra", "-Werror",
                       *extra, f"-I{PE / 'src'}", "-o", str(cls.dir / name),
                       *[str(p) for p in CORE], str(main)]
                p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
                if p.returncode:
                    raise RuntimeError(f"build failed: {cmd!r}\n{p.stderr}")
            subprocess.run([str(cls.dir / "unit"), "--emit", str(cls.dir)], check=True, timeout=30)
        except BaseException:
            cls.tmp.cleanup()
            raise

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_unit(self, name):
        env = dict(os.environ)
        env["ASAN_OPTIONS"] = "detect_leaks=0"
        env["UBSAN_OPTIONS"] = "halt_on_error=1"
        p = subprocess.run([str(self.dir / name)], capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertRegex(p.stdout, r"test_delay_binding: \d+ checks, 0 failures")

    def cli(self, *args):
        return subprocess.run([str(self.dir / "wcos-peload"), *map(str, args)],
                              capture_output=True, text=True, timeout=30)

    def test_unit_normal(self):
        self.run_unit("unit")

    def test_unit_sanitizers(self):
        self.run_unit("san")

    def test_cli_execution_and_fail_closed(self):
        p = self.cli("--run", self.dir / "good.exe")
        self.assertEqual(p.returncode, 5, p.stderr)

        p = self.cli("--run", self.dir / "missing.exe")
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIn("unresolved delay import KERNEL32.dll!NoSuchApi", p.stderr)

        p = self.cli("--run", "--lenient", self.dir / "missing.exe")
        self.assertEqual(p.returncode, 3, p.stderr)
        self.assertIn("unimplemented import", p.stderr)

        for flags in ((), ("--lenient",)):
            p = self.cli("--run", *flags, self.dir / "malformed.exe")
            self.assertEqual(p.returncode, 2, p.stderr)
            self.assertIn("delay import IAT slot", p.stderr)

    def test_corpus_coverage_reports_delay_totals(self):
        work = self.dir / "work"
        (work / "apps").mkdir(parents=True)
        corpus = self.dir / "corpus.toml"
        entries = []
        for name in ("good", "missing"):
            shutil.copyfile(self.dir / f"{name}.exe", work / "apps" / f"{name}.exe")
            entries.append(f'[[app]]\nid = "{name}"\nname = "{name}"\nfile = "{name}.exe"\n')
        corpus.write_text("\n".join(entries), encoding="utf-8")
        cmd = [sys.executable, str(PE / "tools" / "corpus_coverage.py"),
               "--peload", str(self.dir / "wcos-peload"), "--work", str(work),
               "--corpus", str(corpus)]
        p = subprocess.run([*cmd, "--json"], capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        s = json.loads(p.stdout)["summary"]
        self.assertEqual(s["parsed"], 2)
        self.assertEqual(s["total_delay_imports"], 4)
        self.assertEqual(s["total_delay_implemented"], 3)
        p = subprocess.run([*cmd, "--report"], capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("Delay imports with a matching M0 shim: 3/4", p.stdout)


if __name__ == "__main__":
    unittest.main()
