#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Self-contained contract for working KERNEL32 directory and file management functions."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PE = ROOT / "compat" / "peloader"
CORE = [PE / "src" / n for n in ("pe.c", "loader.c", "win32.c")]


class TestKernel32FilesystemContract(unittest.TestCase):
    def run_unit(self, sanitize):
        with tempfile.TemporaryDirectory(prefix="wcos-kernel32-fs-contract-") as tmp:
            flags = ["-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                     "-fno-omit-frame-pointer"] if sanitize else []
            unit = Path(tmp) / "test"
            loader = Path(tmp) / "wcos-peload"
            for out, source in ((unit, PE / "tests" / "test_win32_kernel32_fs.c"),
                                (loader, PE / "src" / "main.c")):
                wrap = ["-Wl,--wrap=syscall"] if out == unit else []
                cmd = ["gcc", "-O1", "-g", "-std=c11", "-Wall", "-Wextra", "-Werror", *flags,
                       f"-I{PE / 'src'}", "-o", str(out), *map(str, CORE), str(source), *wrap]
                p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            env = dict(os.environ)
            env["ASAN_OPTIONS"] = "detect_leaks=1"
            env["UBSAN_OPTIONS"] = "halt_on_error=1"
            image = Path(tmp) / "synthetic.exe"
            p = subprocess.run([str(unit), "--emit", str(image)], capture_output=True, text=True,
                               env=env, timeout=60)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertRegex(p.stdout, r"test_win32_kernel32_fs: \d+ checks, 0 failures")

            work = Path(tmp) / "work"
            work.mkdir()

            def run():
                return subprocess.run([str(loader), "--run", "--force-relocate", str(image)],
                                      capture_output=True, text=True, env=env, cwd=work, timeout=60)

            (work / "入力.txt").write_text("synthetic", encoding="utf-8")
            p = run()
            self.assertEqual(p.returncode, 7, p.stdout + p.stderr)
            self.assertEqual(p.stderr, "")
            self.assertEqual([x.name for x in work.iterdir()], ["目录-😀"])
            self.assertTrue((work / "目录-😀").is_dir())

            # The remaining directory makes the first operation fail.
            (work / "入力.txt").write_text("keep", encoding="utf-8")
            p = run()
            self.assertGreater(p.returncode, 0, p.stdout + p.stderr)
            self.assertNotEqual(p.returncode, 7)
            self.assertNotIn("Sanitizer", p.stderr)
            self.assertNotIn("runtime error:", p.stderr)
            self.assertEqual((work / "入力.txt").read_text(encoding="utf-8"), "keep")

    def test_normal(self):
        self.run_unit(False)

    def test_sanitizers(self):
        self.run_unit(True)


if __name__ == "__main__":
    unittest.main()
