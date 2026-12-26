#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""open-hook-compare: the C helper builds and runs without a hook, and the guest summary is right. No root, no QEMU."""
import importlib.machinery
import importlib.util
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
D = pathlib.Path(__file__).resolve().parents[1] / "open-hook-compare"
_l = importlib.machinery.SourceFileLoader("open_hook_guest", str(D / "guest-root/usr/local/sbin/wcos-open-hook"))
g = importlib.util.module_from_spec(importlib.util.spec_from_loader("open_hook_guest", _l))
_l.exec_module(g)


class OpenHook(unittest.TestCase):
    def test_helper(self):
        with tempfile.TemporaryDirectory() as t:
            exe = t + "/open_hook"
            subprocess.run(["gcc", "-O2", "-Wall", "-Wextra", "-Werror", "-o", exe, D / "open_hook.c"], check=True)
            for cmd, rc in (("exit 0", 0), ("exit 7", 7)):
                sh = os.path.realpath("/bin/sh")
                r = subprocess.run([exe, "none", t, sh, "-c", cmd], capture_output=True, text=True)
                m = g.LINE.search(r.stdout)
                self.assertEqual((r.returncode, m[1], m[5]), (rc, "none", str(rc)))
            self.assertEqual(subprocess.run([exe, "wrong", t, os.path.realpath("/bin/true")], capture_output=True).returncode, 2)

    def test_background_process_does_not_hold_up_a_run(self):
        with tempfile.TemporaryDirectory() as t:
            subprocess.run(["gcc", "-O2", "-o", t + "/open_hook", D / "open_hook.c"], check=True)
            g.DIR, g.AS_USER, g.CASES = t, [], {"bg": [os.path.realpath("/bin/sh"), "-c", "sleep 8 & echo hi"]}
            start = time.monotonic()
            out, ms, line = g.run("bg", "none")
            self.assertLess(time.monotonic() - start, 5)
            self.assertIn("hi\n", out)
            self.assertIn("mode=none", line)

    def test_second_app_builds(self):
        if not shutil.which("x86_64-w64-mingw32-gcc"):
            self.skipTest("no mingw-w64")
        with tempfile.TemporaryDirectory() as t:
            subprocess.run(["x86_64-w64-mingw32-gcc", "-O2", "-Wall", "-Wextra", "-Werror", "-o", t + "/t.exe",
                            D / "ticker.c"], check=True)

    def test_summary(self):
        rows = {("a", "none"): [100, 300, 200], ("a", "open"): [250, 210, 220]}
        self.assertEqual(g.summary(rows)[1], "a open median_ms=220 min=210 max=250 change=+10.0%")


if __name__ == "__main__":
    unittest.main()
