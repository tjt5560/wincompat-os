#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Self-contained contract for working MSVCRT allocation functions."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PE = ROOT / "compat" / "peloader"
CORE = [PE / "src" / n for n in ("pe.c", "loader.c", "win32.c")]


class TestMsvcrtAllocContract(unittest.TestCase):
    def run_unit(self, sanitize):
        with tempfile.TemporaryDirectory(prefix="wcos-msvcrt_alloc-contract-") as tmp:
            out = Path(tmp) / "test"
            flags = ["-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                     "-fno-omit-frame-pointer"] if sanitize else []
            cmd = ["gcc", "-O1", "-g", "-std=c11", "-Wall", "-Wextra", "-Werror", *flags,
                   f"-I{PE / 'src'}", "-o", str(out), *map(str, CORE),
                   str(PE / "tests" / "test_win32_msvcrt_alloc.c"), "-Wl,--wrap=malloc,--wrap=free,--wrap=_exit"]
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            env = dict(os.environ)
            env["ASAN_OPTIONS"] = "detect_leaks=1:allocator_may_return_null=1"
            env["UBSAN_OPTIONS"] = "halt_on_error=1"
            image = Path(tmp) / "synthetic.exe"
            p = subprocess.run([str(out), "--emit", str(image)], capture_output=True, text=True, env=env, timeout=60)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertRegex(p.stdout, r"test_win32_msvcrt_alloc: \d+ checks, 0 failures")
            self.assertEqual(p.stdout.count("process exit released allocations"), 2)
            loader = Path(tmp) / "wcos-peload"
            cmd = ["gcc", "-O1", "-g", "-std=c11", "-Wall", "-Wextra", "-Werror", *flags,
                   f"-I{PE / 'src'}", "-o", str(loader), *map(str, CORE), str(PE / "src" / "main.c")]
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            p = subprocess.run([str(loader), "--run", "--force-relocate", str(image)],
                               capture_output=True, text=True, env=env, timeout=60)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            data = bytearray(image.read_bytes())
            # Change the expected value of the first preserved byte.
            check = bytes([0x41, 0x80, 0xba, 0, 0, 0, 0, 0x41])
            pos = data.find(check, 0x200 + 0x800)
            self.assertNotEqual(pos, -1)
            data[pos + len(check) - 1] = 0x42
            image.write_bytes(data)
            p = subprocess.run([str(loader), "--run", "--force-relocate", str(image)],
                               capture_output=True, text=True, env=env, timeout=60)
            self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertNotIn("ERROR: AddressSanitizer", p.stderr)
            self.assertNotIn("ERROR: LeakSanitizer", p.stderr)
            self.assertNotIn("runtime error:", p.stderr)

    def test_normal(self):
        self.run_unit(False)

    def test_sanitizers(self):
        self.run_unit(True)


if __name__ == "__main__":
    unittest.main()
