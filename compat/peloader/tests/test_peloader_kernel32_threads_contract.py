#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Self-contained contract for working MSVCRT threads, KERNEL32 named events and processor affinity functions."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PE = ROOT / "compat" / "peloader"
CORE = [PE / "src" / n for n in ("pe.c", "loader.c", "win32.c")]


class TestKernel32ThreadsContract(unittest.TestCase):
    def run_unit(self, sanitize):
        with tempfile.TemporaryDirectory(prefix="wcos-kernel32-threads-contract-") as tmp:
            flags = []
            if sanitize == "thread":
                flags = ["-fsanitize=thread", "-fno-omit-frame-pointer"]
            elif sanitize:
                flags = ["-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                         "-fno-omit-frame-pointer"]
            unit = Path(tmp) / "test"
            loader = Path(tmp) / "wcos-peload"
            for out, source in ((unit, PE / "tests" / "test_win32_kernel32_threads.c"),
                                (loader, PE / "src" / "main.c")):
                wrap = []
                cmd = ["gcc", "-O1", "-g", "-std=c11", "-Wall", "-Wextra", "-Werror", *flags,
                       f"-I{PE / 'src'}", "-o", str(out), *map(str, CORE), str(source), *wrap]
                p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            env = dict(os.environ)
            env["ASAN_OPTIONS"] = "detect_leaks=1"
            env["UBSAN_OPTIONS"] = "halt_on_error=1"
            env["TSAN_OPTIONS"] = "halt_on_error=1"
            image = Path(tmp) / "synthetic.exe"
            p = subprocess.run([str(unit), "--emit", str(image)], capture_output=True, text=True,
                               env=env, timeout=60)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertRegex(p.stdout, r"test_win32_kernel32_threads: \d+ checks, 0 failures")

            work = Path(tmp) / "work"
            work.mkdir()

            def run():
                return subprocess.run([str(loader), "--run", "--force-relocate", str(image)],
                                      capture_output=True, text=True, env=env, cwd=work, timeout=60)

            p = run()
            self.assertEqual(p.returncode, 7, p.stdout + p.stderr)
            self.assertEqual(p.stderr, "")
            self.assertEqual(list(work.iterdir()), [])

    def test_normal(self):
        self.run_unit(False)

    def test_sanitizers(self):
        self.run_unit(True)


    def test_thread_sanitizer(self):
        self.run_unit("thread")


if __name__ == "__main__":
    unittest.main()
