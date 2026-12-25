#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract tests for:
  - testing/smoke/corpus_signoff.py
  - testing/smoke/data_partition_guest.py
  - testing/smoke/data_partition_layout.py
  - testing/smoke/desktop_screenshot.py
  - testing/smoke/desktop_window.py
Zero network, zero QEMU."""
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
CORPUS = REPO / "testing/smoke/corpus_signoff.py"
DP_GUEST = REPO / "testing/smoke/data_partition_guest.py"
DP_LAYOUT = REPO / "testing/smoke/data_partition_layout.py"
DSHOT = REPO / "testing/smoke/desktop_screenshot.py"
DWIN = REPO / "testing/smoke/desktop_window.py"

sys.path.insert(0, str(REPO / "testing/smoke"))
import corpus_signoff  # noqa: E402
import desktop_screenshot  # noqa: E402


class CorpusSignoffStrictBoundaryTest(unittest.TestCase):
    def test_empty_control_char_virtual_fs_and_bad_sha_exit_2(self):
        for argv in (
            ["--verdict-only", ""],
            ["--verdict-only", "/tmp/bad\nserial.log"],
            ["--verdict-only", "/dev/null"],
            ["--image", ""],
            ["--image", "/tmp/bad\x7f.img"],
            ["--image-sha256", "not-a-sha"],
            ["--criterion2", ""],
            ["--criterion2", "/proc/self"],
        ):
            with self.subTest(argv=argv):
                r = subprocess.run([sys.executable, str(CORPUS), *argv],
                                   capture_output=True, text=True, check=False)
                self.assertEqual(r.returncode, 2)

    def test_write_json_atomic_refuses_fifo_target(self):
        with tempfile.TemporaryDirectory() as td:
            fifo = pathlib.Path(td) / "run.json"
            os.mkfifo(fifo, 0o600)
            with self.assertRaises(ValueError):
                corpus_signoff._write_json_atomic_0600(fifo, {"ok": True})


class DataPartitionGuestStrictBoundaryTest(unittest.TestCase):
    def test_empty_control_char_and_virtual_fs_cli_args_exit_2(self):
        for argv in (
            ["--stage-only", ""],
            ["--stage-only", "/tmp/bad\ndir"],
            ["--verdict-only", ""],
            ["--verdict-only", "/dev/null"],
            ["--image", ""],
            ["--image", "/tmp/bad\x7f.img"],
            ["--image", "/tmp/foo.img", "--results-dir", ""],
        ):
            with self.subTest(argv=argv):
                r = subprocess.run([sys.executable, str(DP_GUEST), *argv],
                                   capture_output=True, text=True, check=False)
                self.assertEqual(r.returncode, 2)


class DataPartitionLayoutStrictBoundaryTest(unittest.TestCase):
    def test_empty_control_char_virtual_fs_and_bad_uuid_exit_2(self):
        for argv in (
            ["--image", ""],
            ["--image", "/tmp/bad\n.img"],
            ["--image", "/proc/self/mem"],
            ["--data-uuid", "not-a-uuid"],
            ["--data-uuid", "0fc63daf-0000-4000-8000-00000000da7a\n"],
            ["--min-free-mib", "nan"],
        ):
            with self.subTest(argv=argv):
                r = subprocess.run([sys.executable, str(DP_LAYOUT), *argv],
                                   capture_output=True, text=True, check=False)
                self.assertEqual(r.returncode, 2)


class DesktopScreenshotAndWindowStrictBoundaryTest(unittest.TestCase):
    def test_empty_control_char_and_virtual_fs_cli_args_exit_2(self):
        for script in (DSHOT, DWIN):
            for argv in (
                ["--image", ""],
                ["--image", "/tmp/bad\n.img"],
                ["--verdict-only", ""],
                ["--verdict-only", "/tmp/bad\x7fdir"],
                ["--verdict-only", "/dev/null"],
            ):
                with self.subTest(script=script.name, argv=argv):
                    r = subprocess.run([sys.executable, str(script), *argv],
                                       capture_output=True, text=True, check=False)
                    self.assertEqual(r.returncode, 2)

    def test_write_bytes_atomic_refuses_fifo_target(self):
        with tempfile.TemporaryDirectory() as td:
            fifo = pathlib.Path(td) / "out.png"
            os.mkfifo(fifo, 0o600)
            with self.assertRaises(ValueError):
                desktop_screenshot._write_bytes_atomic_0600(fifo, b"png")


class StaticHardeningInvariantsTest(unittest.TestCase):
    def test_o_noctty_control_chars_and_zero_network(self):
        for path in (CORPUS, DP_LAYOUT, DSHOT):
            src = path.read_text(encoding="utf-8")
            with self.subTest(path=str(path)):
                self.assertIn("O_NOFOLLOW", src)
                self.assertIn("O_NONBLOCK", src)
                self.assertIn("O_CLOEXEC", src)
                self.assertIn("O_NOCTTY", src)
                self.assertIn("_has_control_chars", src)
        for path in (CORPUS, DP_GUEST, DP_LAYOUT, DSHOT, DWIN):
            src = path.read_text(encoding="utf-8")
            for net in ("import urllib", "import requests", "import http.client"):
                self.assertNotIn(net, src)


if __name__ == "__main__":
    unittest.main()
