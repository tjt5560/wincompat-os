#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only boundary-hardening contract tests for guest_corpus.py, guest_data_partition.py,
guest_desktop.py, and guest_window.py. Zero network, zero QEMU."""
import contextlib
import io
import math
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import types
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
CORPUS_DIR = REPO / "testing/smoke/corpus"
DESKTOP_DIR = REPO / "testing/smoke/desktop"
for _p in (str(CORPUS_DIR), str(DESKTOP_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import guest_corpus  # noqa: E402
import guest_data_partition  # noqa: E402
import guest_desktop  # noqa: E402
import guest_window  # noqa: E402

TARGET_FILES = (
    CORPUS_DIR / "guest_corpus.py",
    DESKTOP_DIR / "guest_data_partition.py",
    DESKTOP_DIR / "guest_desktop.py",
    DESKTOP_DIR / "guest_window.py",
)


class GuestCorpusBoundaryTest(unittest.TestCase):
    def test_assert_safe_path_rejects_unsafe_inputs(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real = root / "real.txt"
            real.write_text("ok", encoding="utf-8")
            link = root / "link.txt"
            link.symlink_to(real)
            dir_real = root / "dreal"
            dir_real.mkdir()
            dir_link = root / "dlink"
            dir_link.symlink_to(dir_real)
            fifo = root / "pipe"
            os.mkfifo(fifo, 0o600)

            for bad in (
                "",
                "a\x00b",
                "a\nb",
                "a\x7fb",
                f"{root}/../etc/passwd",
                "/dev/null",
                "/proc/self/environ",
                "/sys/kernel/notes",
                str(link),
                str(dir_link / "child.txt"),
                str(fifo),
            ):
                with self.subTest(bad=bad):
                    with self.assertRaises(ValueError):
                        guest_corpus._assert_safe_path(bad, "test")

    def test_read_regular_bytes_enforces_size_cap(self):
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "blob.bin"
            p.write_bytes(b"0123456789")
            self.assertEqual(guest_corpus._read_regular_bytes(p, 10), b"0123456789")
            with self.assertRaises(ValueError):
                guest_corpus._read_regular_bytes(p, 9)

    def test_packages_missing_packages_disk_and_donor_member_bounds(self):
        with self.assertRaises(ValueError):
            guest_corpus.packages("Package: a\x00b\n")
        with self.assertRaises(ValueError):
            guest_corpus.missing_packages("", "", want=("../evil",))
        with self.assertRaises(ValueError):
            guest_corpus.disk("../bad")
        with self.assertRaises(ValueError):
            guest_corpus.disk("bad serial")

        self.assertTrue(guest_corpus._is_safe_donor_member("/usr/bin/Xvfb"))
        for bad in ("", "/.", "relative/path", "/usr/../etc/shadow", "/dev/sda", "/proc/1/mem", "/sys/bus", "/usr/bin/x\ny"):
            self.assertFalse(guest_corpus._is_safe_donor_member(bad), bad)

    def test_cli_rejects_unexpected_args_with_exit_2(self):
        r = subprocess.run([sys.executable, str(CORPUS_DIR / "guest_corpus.py"), "--bogus"],
                           capture_output=True, text=True, check=False)
        self.assertEqual(r.returncode, 2)


class GuestDataPartitionBoundaryTest(unittest.TestCase):
    def test_token_and_path_validation_fail_closed(self):
        for bad_tok in ("", "a b", "tok\n", "tok\x00", "x" * 257):
            with self.subTest(bad_tok=bad_tok):
                with self.assertRaises(ValueError):
                    guest_data_partition._validate_token(bad_tok)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            target = root / "sentinel.txt"
            guest_data_partition.write_persist_sentinel(target, "boot-token-123")
            mode = stat.S_IMODE(target.lstat().st_mode)
            self.assertEqual(mode, 0o600)
            self.assertEqual(guest_data_partition.check_persist_sentinel(target, "boot-token-123"), [])

            link = root / "sym.txt"
            link.symlink_to(target)
            with self.assertRaises(ValueError):
                guest_data_partition.write_persist_sentinel(link, "tok")
            self.assertTrue(guest_data_partition.check_persist_sentinel(link, "boot-token-123"))

            fifo = root / "fifo.txt"
            os.mkfifo(fifo, 0o600)
            self.assertTrue(guest_data_partition.check_persist_sentinel(fifo, "boot-token-123"))

    def test_numeric_and_mountinfo_bounds(self):
        with self.assertRaises(ValueError):
            guest_data_partition.parse_mountinfo("x\x00y")
        with self.assertRaises(ValueError):
            guest_data_partition.check_unwritable_paths("/tmp", True, 0)
        with self.assertRaises(ValueError):
            guest_data_partition.check_unwritable_paths("/tmp", -1, 0)
        with self.assertRaises(ValueError):
            guest_data_partition.check_grow("/tmp", min_mib=math.nan)
        with self.assertRaises(ValueError):
            guest_data_partition.check_grow("/tmp", min_mib=True)
        with self.assertRaises(ValueError):
            guest_data_partition.check_full_by_size("/tmp", chunk_bytes=0)
        with self.assertRaises(ValueError):
            guest_data_partition.check_full_by_inodes("/tmp", max_files=0)

    def test_cli_exit_2_on_bad_args_and_tokens(self):
        script = str(DESKTOP_DIR / "guest_data_partition.py")
        for argv in (
            [],
            ["mounts", "extra"],
            ["persist-write", "bad token"],
            ["persist-check", "bad\ntoken"],
            ["unknown-cmd"],
        ):
            with self.subTest(argv=argv):
                r = subprocess.run([sys.executable, script, *argv], capture_output=True, text=True, check=False)
                self.assertEqual(r.returncode, 2)


class GuestDesktopBoundaryTest(unittest.TestCase):
    def test_strict_json_and_path_and_pid_guards(self):
        with self.assertRaises(ValueError):
            guest_desktop._strict_json_loads('{"a": 1, "a": 2}')
        with self.assertRaises(ValueError):
            guest_desktop._strict_json_loads('{"a": NaN}')
        with self.assertRaises(ValueError):
            guest_desktop.tty_nr("../1")
        with self.assertRaises(ValueError):
            guest_desktop.tty_nr(True)
        with self.assertRaises(ValueError):
            guest_desktop.type_into("/etc/passwd")
        with self.assertRaises(ValueError):
            guest_desktop.wait_for_go("/etc/passwd", 1)
        with self.assertRaises(ValueError):
            guest_desktop.wait_for_go("/dev/ttyS1", math.nan)
        with self.assertRaises(ValueError):
            guest_desktop.wait_for_go("/dev/ttyS1", True)

    def test_judge_and_atomic_write_and_cli_exit_2(self):
        self.assertTrue(guest_desktop.judge_app("not-a-dict", 1001))
        self.assertTrue(guest_desktop.judge_control("not-a-dict", True))
        with self.assertRaises(ValueError):
            guest_desktop.judge_app({}, True)

        with tempfile.TemporaryDirectory() as td:
            out = pathlib.Path(td) / "conf.txt"
            guest_desktop._atomic_write_text(out, "hello\n", mode=0o600)
            self.assertEqual(stat.S_IMODE(out.lstat().st_mode), 0o600)
            self.assertEqual(guest_desktop._read_regular_text(out, 64), "hello\n")

        r = subprocess.run([sys.executable, str(DESKTOP_DIR / "guest_desktop.py"), "--unexpected"],
                           capture_output=True, text=True, check=False)
        self.assertEqual(r.returncode, 2)


class GuestWindowBoundaryTest(unittest.TestCase):
    def test_npp_loader_rejects_unsafe_paths_and_runs_with_mock_module(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            helper = root / "wcos-npp.py"
            helper.write_text('TITLE = "Notepad++"\n', encoding="utf-8")
            link = root / "link.py"
            link.symlink_to(helper)
            fifo = root / "pipe.py"
            os.mkfifo(fifo, 0o600)

            for bad in ("", "a\x00b", "a\nb", f"{root}/../x.py", "/dev/null", "/proc/self/cmdline", str(link), str(fifo)):
                with self.subTest(bad=bad):
                    with self.assertRaises(ValueError):
                        guest_window._assert_safe_npp_path(bad)

            mod = guest_window.load_npp(helper)
            self.assertEqual(mod.TITLE, "Notepad++")

            # Synthetic mock npp module for main() and opened()
            waits = []
            mock = types.SimpleNamespace(
                TITLE="Notepad++",
                wintext=lambda *_a: ("ok-text", 0),
                judge_window=lambda *_a: [],
                judge_text=lambda *_a: [],
                tried=lambda _name, fn: not fn(),
                files=lambda: [],
                app_processes=lambda: [],
                prove=lambda: True,
                judge_wayland=lambda _p: [],
                desktop_windows=lambda: [],
                judge_compositor=lambda _w: [],
                gone=lambda: True,
                report=lambda _n, _b: False,
                Host=lambda: types.SimpleNamespace(wait=lambda w: waits.append(w)),
            )
            with contextlib.redirect_stdout(io.StringIO()) as buf:
                rc = guest_window.main([], npp_mod=mock)
            self.assertEqual(rc, 0)
            self.assertEqual(waits, ["begin", "opened", "moved", "closed"])
            self.assertIn("NPP-GUEST: done", buf.getvalue())

    def test_cli_exit_2_on_unexpected_args(self):
        r = subprocess.run([sys.executable, str(DESKTOP_DIR / "guest_window.py"), "--extra"],
                           capture_output=True, text=True, check=False)
        self.assertEqual(r.returncode, 2)


class StaticHardeningInvariantsTest(unittest.TestCase):
    def test_hardening_primitives_and_zero_network_imports(self):
        for path in TARGET_FILES:
            src = path.read_text(encoding="utf-8")
            with self.subTest(path=str(path)):
                self.assertIn("O_NOFOLLOW", src)
                self.assertIn("O_NONBLOCK", src)
                self.assertIn("O_CLOEXEC", src)
                self.assertIn("O_NOCTTY", src)
                for net in ("import urllib", "import requests", "import http.client"):
                    self.assertNotIn(net, src)


if __name__ == "__main__":
    unittest.main()
