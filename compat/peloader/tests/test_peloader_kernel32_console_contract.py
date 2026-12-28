#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Self-contained contract for KERNEL32 console, code page and version functions."""

import os
import pty
import select
import time
import fcntl
import termios
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PE = ROOT / "compat" / "peloader"
CORE = [PE / "src" / n for n in ("pe.c", "loader.c", "win32.c")]


class TestKernel32ConsoleContract(unittest.TestCase):
    def run_unit(self, sanitize):
        with tempfile.TemporaryDirectory(prefix="wcos-kernel32-console-contract-") as tmp:
            flags = ["-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                     "-fno-omit-frame-pointer"] if sanitize else []
            unit = Path(tmp) / "test"
            loader = Path(tmp) / "wcos-peload"
            for out, source in ((unit, PE / "tests" / "test_win32_kernel32_console.c"),
                                (loader, PE / "src" / "main.c")):
                wrap = []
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
            self.assertRegex(p.stdout, r"test_win32_kernel32_console: \d+ checks, 0 failures")

            def run(path):
                return subprocess.run([str(loader), "--run", "--force-relocate", str(path)],
                                      capture_output=True, text=True, env=env, cwd=tmp, timeout=60)

            p = run(image)
            self.assertEqual(p.returncode, 23, p.stdout + p.stderr)
            self.assertEqual(p.stdout, "console ok\n")
            self.assertEqual(p.stderr, "")

            master, slave = pty.openpty()
            proc = None
            try:
                fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 100, 0, 0))
                before = termios.tcgetattr(slave)
                proc = subprocess.Popen(
                    [str(loader), "--run", "--force-relocate", str(image) + ".tty"],
                    stdin=slave, stdout=slave, stderr=subprocess.PIPE, env=env, cwd=tmp)
                output = b""
                deadline = time.monotonic() + 20
                answered = False
                while time.monotonic() < deadline:
                    ready, _, _ = select.select([master], [], [], 0.1)
                    if ready:
                        try:
                            chunk = os.read(master, 4096)
                        except OSError:
                            break
                        output += chunk
                        if not answered and b"\x1b[6n" in output:
                            os.write(master, b"\x1b[4;6R")
                            answered = True
                    if proc.poll() is not None and not ready:
                        break
                if proc.poll() is None:
                    proc.kill()
                _, errors = proc.communicate(timeout=10)
                self.assertEqual(proc.returncode, 23, repr(output) + errors.decode(errors="replace"))
                self.assertTrue(answered)
                self.assertIn(b"console ok\r\n", output)
                self.assertEqual(errors, b"")
                self.assertEqual(termios.tcgetattr(slave), before)
            finally:
                if proc is not None and proc.poll() is None:
                    proc.kill()
                    proc.wait()
                os.close(master)
                os.close(slave)

    def test_normal(self):
        self.run_unit(False)

    def test_sanitizers(self):
        self.run_unit(True)


if __name__ == "__main__":
    unittest.main()
