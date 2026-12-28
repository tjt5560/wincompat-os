#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Self-contained contract for working MSVCRT startup and exit functions."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PE = ROOT / "compat" / "peloader"
CORE = [PE / "src" / n for n in ("pe.c", "loader.c", "win32.c")]


class TestMsvcrtStartupContract(unittest.TestCase):
    def run_unit(self, sanitize):
        with tempfile.TemporaryDirectory(prefix="wcos-msvcrt-startup-contract-") as tmp:
            flags = ["-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                     "-fno-omit-frame-pointer"] if sanitize else []
            unit = Path(tmp) / "test"
            loader = Path(tmp) / "wcos-peload"
            for out, source in ((unit, PE / "tests" / "test_win32_msvcrt_startup.c"),
                                (loader, PE / "src" / "main.c")):
                wrap = ["-Wl,--wrap=free,--wrap=fflush"] if out == unit else []
                cmd = ["gcc", "-O1", "-g", "-std=c11", "-Wall", "-Wextra", "-Werror", *flags,
                       f"-I{PE / 'src'}", "-o", str(out), *map(str, CORE), str(source), *wrap]
                p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            env = dict(os.environ)
            env["ASAN_OPTIONS"] = "detect_leaks=1"
            env["UBSAN_OPTIONS"] = "halt_on_error=1"
            env["WCOS_STARTUP_TEST"] = "present"
            image = Path(tmp) / "synthetic.exe"
            p = subprocess.run([str(unit), "--emit", str(image)], capture_output=True, text=True,
                               env=env, timeout=60)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertRegex(p.stdout, r"test_win32_msvcrt_startup: \d+ checks, 0 failures")

            def run(*args):
                return subprocess.run([str(loader), "--run", "--force-relocate", str(image), *args],
                                      capture_output=True, text=True, env=env, cwd=tmp, timeout=60)

            for args in ((), ("one", "two"), ("*.txt",)):
                p = run(*args)
                self.assertEqual(p.returncode, 23, p.stdout + p.stderr)
                expected = "".join(a + "\n" for a in (str(image), *args))
                expected += "init1\ninit2\nmain\nexit4\nexit2\nexit1\n"
                self.assertEqual(p.stdout, expected)
                self.assertEqual(p.stderr, "WCOS_STARTUP_TEST=present\nexit3\n")

            del env["WCOS_STARTUP_TEST"]
            p = run()
            self.assertGreater(p.returncode, 0, p.stdout + p.stderr)
            self.assertNotEqual(p.returncode, 23)
            self.assertNotIn("Sanitizer", p.stderr)
            self.assertNotIn("runtime error:", p.stderr)

    def test_normal(self):
        self.run_unit(False)

    def test_sanitizers(self):
        self.run_unit(True)


if __name__ == "__main__":
    unittest.main()
