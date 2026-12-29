#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host regression: pinned 7za.exe round-trips .zip and .7z under `wcos-peload --run`.

Builds wcos-peload from compat/peloader/src into a temp dir, generates a 300 KB
deterministic payload plus a small text file, and for both .zip and .7z runs
create (a), list (l), test (t) and extract (x), comparing every extracted file
with `cmp`. Skips only when the git-ignored pinned binary is missing or does not
match its pinned SHA-256. Read-only: never edits compat/.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "compat/peloader/src"
SEVENZA = ROOT / "kernel/boot/work/apps/7za.exe"
SEVENZA_SHA256 = "dd3757f31c97e33776f2590317d4fb12f2da075db3dbb1e3f94d0f2a01d84ffa"
WARN = ["-std=c11", "-Wall", "-Wextra", "-Wno-unused-parameter", "-Werror", f"-I{SRC}"]
PAYLOAD_SIZE = 300 * 1024


class Peloader7zaArchiveRoundtripContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not SEVENZA.is_file():
            raise unittest.SkipTest("pinned 7za.exe is not staged on this host")
        if hashlib.sha256(SEVENZA.read_bytes()).hexdigest() != SEVENZA_SHA256:
            raise unittest.SkipTest("staged 7za.exe does not match the pinned SHA-256")
        for tool in ("gcc", "cmp"):
            if shutil.which(tool) is None:
                raise AssertionError(f"{tool} is required")
        cls._td = tempfile.TemporaryDirectory(prefix="wcos-7za-roundtrip-")
        cls.addClassCleanup(cls._td.cleanup)
        cls.base = Path(cls._td.name).resolve()
        cls.peload = cls.base / "wcos-peload"
        srcs = [str(SRC / n) for n in ("pe.c", "loader.c", "win32.c", "main.c")]
        res = subprocess.run(
            ["gcc", "-O2", "-g", *WARN, *srcs, "-o", str(cls.peload)],
            capture_output=True, text=True, timeout=300,
        )
        if res.returncode:
            raise AssertionError(res.stderr[-2000:])

    def setUp(self) -> None:
        self.work = Path(tempfile.mkdtemp(prefix="case-", dir=self.base))
        rng = random.Random(0x7A7A)
        self.files = {
            "big.bin": rng.randbytes(PAYLOAD_SIZE),
            "hello.txt": b"hello wcos peloader\n",
        }
        for name, data in self.files.items():
            (self.work / name).write_bytes(data)
        self.assertEqual((self.work / "big.bin").stat().st_size, PAYLOAD_SIZE)

    def _7za(self, *args: str) -> subprocess.CompletedProcess[str]:
        res = subprocess.run(
            [str(self.peload), "--run", str(SEVENZA), *args],
            cwd=self.work, capture_output=True, text=True, timeout=180,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/nonexistent", "LC_ALL": "C"},
        )
        self.assertEqual(
            res.returncode, 0,
            f"7za {' '.join(args)}: rc={res.returncode} stdout={res.stdout[-600:]!r} stderr={res.stderr[-600:]!r}",
        )
        return res

    def _roundtrip(self, archive: str, create_args: tuple[str, ...]) -> None:
        self._7za("a", *create_args, archive, "big.bin", "hello.txt")
        self.assertTrue((self.work / archive).is_file())
        listing = self._7za("l", archive).stdout
        for name in self.files:
            self.assertIn(name, listing)
        self.assertIn("Everything is Ok", self._7za("t", archive).stdout)
        out = self.work / f"out-{archive.replace('.', '-')}"
        self.assertIn("Everything is Ok", self._7za("x", f"-o{out.name}", archive).stdout)
        for name in self.files:
            r = subprocess.run(["cmp", str(self.work / name), str(out / name)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"{archive}/{name}: {r.stdout}{r.stderr}")

    def test_zip_create_list_test_extract(self) -> None:
        self._roundtrip("rt.zip", ("-tzip", "-mmt1"))
        with zipfile.ZipFile(self.work / "rt.zip") as z:
            self.assertEqual(sorted(z.namelist()), sorted(self.files))
            for name, data in self.files.items():
                self.assertEqual(z.read(name), data)

    def test_7z_create_list_test_extract_single_thread(self) -> None:
        self._roundtrip("rt1.7z", ("-t7z", "-mmt1"))

    def test_7z_create_list_test_extract_default_threads(self) -> None:
        self._roundtrip("rt.7z", ("-t7z",))


if __name__ == "__main__":
    unittest.main()
