#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Self-contained contract for bcrypt.dll hash functions."""

import hashlib
import hmac
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PE = ROOT / "compat" / "peloader"
CORE = [PE / "src" / n for n in ("pe.c", "loader.c", "win32.c")]
ALGS = {"MD5": "md5", "SHA1": "sha1", "SHA256": "sha256",
        "SHA384": "sha384", "SHA512": "sha512"}


class TestBcryptHashContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="wcos-bcrypt-contract-")
        cls.dir = Path(cls.tmp.name)
        cls.env = dict(os.environ)
        cls.env["ASAN_OPTIONS"] = "detect_leaks=1"
        cls.env["UBSAN_OPTIONS"] = "halt_on_error=1"
        cls.binaries = {}
        for name, flags in (
            ("normal", []),
            ("sanitized", ["-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                           "-fno-omit-frame-pointer"]),
        ):
            out = cls.dir / name
            cmd = ["gcc", "-O1", "-g", "-std=c11", "-Wall", "-Wextra", "-Werror", *flags,
                   f"-I{PE / 'src'}", "-o", str(out), *map(str, CORE),
                   str(PE / "tests" / "test_win32_bcrypt.c")]
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            if p.returncode:
                raise AssertionError(p.stdout + p.stderr)
            cls.binaries[name] = out

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_binary(self, name, args=(), data=None):
        p = subprocess.run([str(self.binaries[name]), *args], input=data,
                           capture_output=True, text=True, env=self.env, timeout=60)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return p.stdout

    def check_unit(self, name):
        out = self.run_binary(name)
        self.assertRegex(out, r"test_win32_bcrypt: \d+ checks, 0 failures")

    def check_vectors(self, name):
        lines, expected = [], []
        lengths = [0, 1, 3, 55, 56, 57, 63, 64, 65, 111, 112, 113, 127, 128, 129, 255, 1000]
        for alg, py in ALGS.items():
            for length in lengths:
                data = bytes((i * 31 + length) % 256 for i in range(length))
                for chunk in (0, 1 if length <= 129 else 63):
                    lines.append(f"{alg} 0 {chunk} - {data.hex() or '-'}")
                    expected.append(hashlib.new(py, data).hexdigest())
            for keylen in (0, 1, 20, 63, 64, 65, 127, 128, 129, 300):
                key = bytes((i * 17 + 5) % 256 for i in range(keylen))
                for length in (0, 56, 200):
                    data = bytes((i * 7) % 256 for i in range(length))
                    lines.append(f"{alg} 1 17 {key.hex() or '-'} {data.hex() or '-'}")
                    expected.append(hmac.new(key, data, py).hexdigest())
        out = self.run_binary(name, ["--vectors"], "\n".join(lines) + "\n")
        actual = out.splitlines()
        self.assertEqual(len(actual), len(expected))
        for line, got, want in zip(lines, actual, expected):
            self.assertEqual(got, want, " ".join(line.split()[:3]) + f" vector length {len(line)}")

    def test_normal(self):
        self.check_unit("normal")
        self.check_vectors("normal")

    def test_sanitizers(self):
        self.check_unit("sanitized")
        self.check_vectors("sanitized")


if __name__ == "__main__":
    unittest.main()
