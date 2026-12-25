#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-hardening contract tests for testing/appdb/gen_list.py,
testing/docs/check_docs_consistency.py, testing/privacy/privacy_lint.py, and
testing/preview/check_image_contents.py. Zero network, zero QEMU."""
import os
import pathlib
import struct
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
GEN_LIST = REPO / "testing/appdb/gen_list.py"
DOCS_CHECK = REPO / "testing/docs/check_docs_consistency.py"
PRIVACY_LINT = REPO / "testing/privacy/privacy_lint.py"
IMAGE_CONTENTS = REPO / "testing/preview/check_image_contents.py"

sys.path.insert(0, str(REPO / "testing/preview"))
import check_image_contents  # noqa: E402


class AppdbGenListStrictBoundaryTest(unittest.TestCase):
    def test_empty_and_control_char_cli_paths_and_fifo_out_exit_2(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fifo = root / "out.fifo"
            os.mkfifo(fifo, 0o600)
            for argv in (
                ["--corpus", ""],
                ["--map", ""],
                ["--results-dir", ""],
                ["--out", ""],
                ["--check", ""],
                ["--corpus", f"{root}/bad\nname.toml"],
                ["--run", "run\x1fid"],
                ["--out", str(fifo)],
            ):
                with self.subTest(argv=argv):
                    r = subprocess.run([sys.executable, str(GEN_LIST), *argv],
                                       capture_output=True, text=True, check=False)
                    self.assertEqual(r.returncode, 2)


class DocsConsistencyStrictBoundaryTest(unittest.TestCase):
    def test_empty_and_control_char_repo_exit_2(self):
        for bad in ("", "/tmp/bad\nrepo", "/tmp/bad\x7frepo", "/dev/null", "/proc/self"):
            with self.subTest(bad=bad):
                r = subprocess.run([sys.executable, str(DOCS_CHECK), "--repo", bad],
                                   capture_output=True, text=True, check=False)
                self.assertEqual(r.returncode, 2)


class PrivacyLintStrictBoundaryTest(unittest.TestCase):
    def test_empty_control_char_paths_and_unsafe_rev_exit_2(self):
        for argv in (
            ["--no-gitleaks", "--repo", ""],
            ["--no-gitleaks", "--patterns", ""],
            ["--no-gitleaks", "--repo", "/tmp/bad\nrepo"],
            ["--no-gitleaks", "--patterns", "/tmp/bad\x7f.txt"],
            ["--no-gitleaks", "--rev", ""],
            ["--no-gitleaks", "--rev", "--exec=evil"],
            ["--no-gitleaks", "--rev", "HEAD\nfoo"],
            ["--no-gitleaks", "--rev", "HEAD foo"],
        ):
            with self.subTest(argv=argv):
                r = subprocess.run([sys.executable, str(PRIVACY_LINT), *argv],
                                   capture_output=True, text=True, check=False)
                self.assertEqual(r.returncode, 2)


class PreviewCheckImageContentsStrictBoundaryTest(unittest.TestCase):
    def test_empty_control_char_paths_unsafe_commit_and_corrupt_gpt_exit_2(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            bad_gpt = root / "corrupt.raw"
            # Minimal GPT header at LBA 1 with invalid partition entry size == 0
            header = bytearray(92)
            header[0:8] = b"EFI PART"
            struct.pack_into("<QII", header, 72, 2, 128, 0)
            bad_gpt.write_bytes(b"\x00" * 512 + bytes(header) + b"\x00" * 1024)
            with self.assertRaises(check_image_contents.CheckError):
                check_image_contents.root_offset(bad_gpt)

            for argv in (
                [""],
                ["--repo", "", str(root)],
                ["--commit", "", str(root)],
                ["--commit", "--upload-pack=evil", str(root)],
                ["--commit", "HEAD\nfoo", str(root)],
                [f"{root}/bad\nimg.tar.zst"],
            ):
                with self.subTest(argv=argv):
                    r = subprocess.run([sys.executable, str(IMAGE_CONTENTS), *argv],
                                       capture_output=True, text=True, check=False)
                    self.assertEqual(r.returncode, 2)


class StaticHardeningInvariantsTest(unittest.TestCase):
    def test_o_noctty_and_control_char_guards_present_and_zero_network(self):
        for path in (GEN_LIST, DOCS_CHECK, PRIVACY_LINT, IMAGE_CONTENTS):
            src = path.read_text(encoding="utf-8")
            with self.subTest(path=str(path)):
                self.assertIn("O_NOFOLLOW", src)
                self.assertIn("O_NONBLOCK", src)
                self.assertIn("O_CLOEXEC", src)
                self.assertIn("O_NOCTTY", src)
                self.assertIn("_has_control_chars", src)
                for net in ("import urllib", "import requests", "import http.client"):
                    self.assertNotIn(net, src)


if __name__ == "__main__":
    unittest.main()
