#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host contract: the archive scan hook against .7z archives built by the real pinned 7za.exe.

Pinned 7za.exe runs under the clean-room loader (`wcos-peload --run`) to build archives from
files generated at test time, including EICAR (assembled in memory, written only to a temp dir,
never committed). The scan-before-open hook must:
  * pass clean members (bytes identical),
  * block EICAR in every 7z variant 7za produces (solid LZMA2, store, non-solid, BZip2, Deflate),
    including a .7z nested inside a 7za-built .zip, and block a whole-folder extract,
  * fail closed (non-zero, nothing staged, no traceback) on anything it cannot read:
    PPMd, AES-encrypted data, encrypted headers, a truncated archive.
Skips only when the pinned binary or a C compiler is missing.
"""
from __future__ import annotations

import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
PROTO = Path(__file__).resolve().parents[1]
ROOT = PROTO.parents[1]
HOOK = PROTO / "archive_scan_hook.py"
SRC = ROOT / "compat/peloader/src"
SEVENZA = ROOT / "kernel/boot/work/apps/7za.exe"
SEVENZA_SHA256 = "dd3757f31c97e33776f2590317d4fb12f2da075db3dbb1e3f94d0f2a01d84ffa"
CLEAN = b"synthetic clean document\n"
SEVENZA_ENV = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/nonexistent", "LC_ALL": "C"}


def eicar() -> bytes:
    return b"".join((b"X5O!P%@AP[4\\PZX54(P^)7CC)7}", b"$EICAR-STANDARD-",
                     b"ANTIVIRUS-TEST-FILE!$H+H*"))


DETECTABLE = {  # archive name -> 7za switches; every one holds clean.txt + eicar.com
    "solid-lzma2.7z": ("-t7z", "-mmt1"),
    "store.7z": ("-t7z", "-mx0"),
    "nonsolid.7z": ("-t7z", "-ms=off", "-mmt1"),
    "bzip2.7z": ("-t7z", "-m0=BZip2", "-mmt1"),
    "deflate.7z": ("-t7z", "-m0=Deflate", "-mmt1"),
}
UNREADABLE = {  # archive name -> (7za switches, expected reason fragment)
    "ppmd.7z": (("-t7z", "-m0=PPMd", "-mmt1"), "unsupported"),
    "aes.7z": (("-t7z", "-pwcos-test-only", "-mmt1"), "encrypted"),
    "aes-headers.7z": (("-t7z", "-pwcos-test-only", "-mhe=on", "-mmt1"), "encrypted"),
}


class RealSevenZaArchiveScanContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not SEVENZA.is_file():
            raise unittest.SkipTest("pinned 7za.exe is not staged on this host")
        if hashlib.sha256(SEVENZA.read_bytes()).hexdigest() != SEVENZA_SHA256:
            raise unittest.SkipTest("staged 7za.exe does not match the pinned SHA-256")
        cc = shutil.which("gcc") or shutil.which("cc")
        if not cc:
            raise unittest.SkipTest("no C compiler to build wcos-peload")
        cls._td = tempfile.TemporaryDirectory(prefix="wcos-7za-scan-")
        cls.base = Path(cls._td.name)
        cls.peload = cls.base / "wcos-peload"
        srcs = [str(SRC / n) for n in ("pe.c", "loader.c", "win32.c", "main.c")]
        subprocess.run([cc, "-O2", "-std=c11", f"-I{SRC}", *srcs, "-o", str(cls.peload)],
                       check=True, capture_output=True, timeout=300)
        cls.work = cls.base / "work"
        cls.work.mkdir()
        cls.files = {"clean.txt": CLEAN, "eicar.com": eicar(),
                     "big.bin": random.Random(0x5EC).randbytes(300 * 1024)}
        for name, data in cls.files.items():
            (cls.work / name).write_bytes(data)
        cls._7za("a", "-t7z", "-mmt1", "clean.7z", "clean.txt", "big.bin")
        cls._7za("a", "-t7z", "-mmt1", "mixed.7z", "clean.txt", "eicar.com", "big.bin")
        for name, switches in DETECTABLE.items():
            cls._7za("a", *switches, name, "clean.txt", "eicar.com")
        for name, (switches, _) in UNREADABLE.items():
            cls._7za("a", *switches, name, "clean.txt", "eicar.com")
        (cls.work / "truncated.7z").write_bytes((cls.work / "mixed.7z").read_bytes()[:200])
        cls._7za("a", "-tzip", "-mmt1", "outer.zip", "mixed.7z", "clean.7z", "ppmd.7z")
        (cls.work / "eicar.com").unlink()  # only archived copies remain

    @classmethod
    def tearDownClass(cls) -> None:
        cls._td.cleanup()

    @classmethod
    def _7za(cls, *args: str) -> None:
        res = subprocess.run([str(cls.peload), "--run", str(SEVENZA), *args], cwd=cls.work,
                             capture_output=True, text=True, timeout=300, env=SEVENZA_ENV)
        if res.returncode != 0:
            raise AssertionError(f"7za {' '.join(args)} rc={res.returncode}: {res.stdout[-400:]}")

    def setUp(self) -> None:
        self.stage = Path(tempfile.mkdtemp(prefix="stage-", dir=self.base))
        os.chmod(self.stage, 0o700)
        self.env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        self.env.update({"HOME": str(self.base / "home"), "XDG_STATE_HOME": str(self.base / "state"),
                         "PYTHONDONTWRITEBYTECODE": "1"})

    def hook(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-B", str(HOOK), *args], cwd=self.work, env=self.env,
                              capture_output=True, text=True, timeout=300)

    def extract(self, archive: str, member: str) -> subprocess.CompletedProcess:
        return self.hook("extract", "--staging-root", str(self.stage), "--", archive, member)

    def assert_blocked(self, res: subprocess.CompletedProcess, code: int | None = None) -> None:
        if code is None:
            self.assertNotEqual(res.returncode, 0, res.stdout)
        else:
            self.assertEqual(res.returncode, code, res.stdout + res.stderr)
        self.assertEqual(res.stdout, "")
        self.assertNotIn("Traceback", res.stderr)
        self.assertEqual(list(self.stage.iterdir()), [], "blocked extract left files behind")

    def test_clean_members_pass_byte_identical(self) -> None:
        for archive in ("clean.7z", "mixed.7z", *DETECTABLE):
            for member in ("clean.txt", "big.bin"):
                if member == "big.bin" and archive in DETECTABLE:
                    continue
                with self.subTest(archive=archive, member=member):
                    res = self.extract(archive, member)
                    self.assertEqual(res.returncode, 0, res.stderr)
                    doc = json.loads(res.stdout)
                    self.assertEqual(doc["verdict"], "clean")
                    path = Path(doc["extracted_path"])
                    self.assertEqual(path.read_bytes(), self.files[member])
                    self.assertEqual(doc["sha256"], hashlib.sha256(self.files[member]).hexdigest())
                    shutil.rmtree(path.parent)

    def test_listing_matches_7za_contents(self) -> None:
        res = self.hook("inspect", "mixed.7z")
        self.assertEqual(res.returncode, 0, res.stderr)
        doc = json.loads(res.stdout)
        sizes = {e["name"]: e["size"] for e in doc["entries"]}
        self.assertEqual(sizes, {n: len(d) for n, d in self.files.items()})

    def test_eicar_blocked_in_every_readable_7z_variant(self) -> None:
        for archive in ("mixed.7z", *DETECTABLE):
            with self.subTest(archive=archive):
                res = self.extract(archive, "eicar.com")
                self.assert_blocked(res, 1)
                self.assertIn("malicious", res.stderr)

    def test_whole_folder_extract_is_all_or_nothing(self) -> None:
        res = self.hook("extract-many", "--staging-root", str(self.stage), "--",
                        "mixed.7z", "clean.txt", "eicar.com", "big.bin")
        self.assert_blocked(res, 1)
        ok = self.hook("extract-many", "--staging-root", str(self.stage), "--",
                       "clean.7z", "clean.txt", "big.bin")
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(json.loads(ok.stdout)["verdict"], "clean")

    def test_nested_7z_inside_zip(self) -> None:
        clean = self.extract("outer.zip", "clean.7z")
        self.assertEqual(clean.returncode, 0, clean.stderr)
        shutil.rmtree(Path(json.loads(clean.stdout)["extracted_path"]).parent)
        self.assert_blocked(self.extract("outer.zip", "mixed.7z"), 1)
        self.assert_blocked(self.extract("outer.zip", "ppmd.7z"), 3)

    def test_unreadable_formats_fail_closed(self) -> None:
        cases = {name: reason for name, (_, reason) in UNREADABLE.items()}
        cases["truncated.7z"] = "corrupt"
        for archive, reason in cases.items():
            with self.subTest(archive=archive):
                listing = self.hook("inspect", archive)
                self.assertNotEqual(listing.returncode, 0)
                self.assertIn(reason, listing.stderr)
                self.assertNotIn("Traceback", listing.stderr)
                for member in ("clean.txt", "eicar.com"):
                    res = self.extract(archive, member)
                    self.assert_blocked(res)
                    self.assertIn(reason, res.stderr)

    def test_no_raw_eicar_in_this_contract_source(self) -> None:
        self.assertNotIn(eicar(), Path(__file__).read_bytes())


if __name__ == "__main__":
    unittest.main()
