#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Self-contained contract for working MSVCRT standard streams."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PE = ROOT / "compat" / "peloader"
CORE = [PE / "src" / n for n in ("pe.c", "loader.c", "win32.c")]


class TestMsvcrtStdioContract(unittest.TestCase):
    def run_unit(self, sanitize):
        with tempfile.TemporaryDirectory(prefix="wcos-msvcrt-stdio-contract-") as tmp:
            flags = ["-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                     "-fno-omit-frame-pointer"] if sanitize else []
            unit = Path(tmp) / "test"
            loader = Path(tmp) / "wcos-peload"
            for out, source in ((unit, PE / "tests" / "test_win32_msvcrt_stdio.c"),
                                (loader, PE / "src" / "main.c")):
                cmd = ["gcc", "-O1", "-g", "-std=c11", "-Wall", "-Wextra", "-Werror", *flags,
                       f"-I{PE / 'src'}", "-o", str(out), *map(str, CORE), str(source)]
                p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            env = dict(os.environ)
            env["ASAN_OPTIONS"] = "detect_leaks=1"
            env["UBSAN_OPTIONS"] = "halt_on_error=1"
            image = Path(tmp) / "synthetic.exe"
            p = subprocess.run([str(unit), "--emit", str(image)], capture_output=True, text=True,
                               env=env, timeout=60)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertRegex(p.stdout, r"test_win32_msvcrt_stdio: \d+ checks, 0 failures")

            original = image.read_bytes()

            def run(data):
                return subprocess.run([str(loader), "--run", "--force-relocate", str(image)],
                                      input=data, capture_output=True, env=env, timeout=60)

            for data in (b"", b"A\x00\x80\xff\x1a\r\n", bytes(range(256))):
                p = run(data)
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertEqual(p.stdout, b"stdout message\r\n\xff" + data)
                self.assertEqual(p.stderr, b"stderr message\x00" + data)

            # Change the expected file descriptor of standard input.
            data = bytearray(original)
            pattern = bytes.fromhex("4181ba") + (0x1c).to_bytes(4, "little") + bytes(4)
            index = data.find(pattern)
            self.assertGreaterEqual(index, 0)
            data[index + len(pattern) - 4] = 9
            image.write_bytes(data)
            p = run(b"")
            self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertNotIn(b"Sanitizer", p.stderr)
            self.assertNotIn(b"runtime error:", p.stderr)

            image.write_bytes(original)
            r, w = os.pipe()
            os.close(r)
            try:
                p = subprocess.run([str(loader), "--run", str(image)], input=b"",
                                   stdout=w, stderr=subprocess.PIPE, env=env, timeout=60)
            finally:
                os.close(w)
            self.assertGreater(p.returncode, 0, p.stderr)
            self.assertNotIn(b"Sanitizer", p.stderr)
            self.assertNotIn(b"runtime error:", p.stderr)

    def test_normal(self):
        self.run_unit(False)

    def test_sanitizers(self):
        self.run_unit(True)


if __name__ == "__main__":
    unittest.main()
