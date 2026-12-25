#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Bare-metal / read-only / fail-closed strict-parity contract tests for:
  - kernel/systemd-image/host-watch.py
  - kernel/systemd-image/stall-watch.py
  - kernel/preview/check_test_only.py
  - kernel/minipc/make-bundle.sh

Host-only, zero network, zero QEMU.
"""

from __future__ import annotations

import ast
import errno
import importlib.util
import os
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
HOST_WATCH = REPO_ROOT / "kernel" / "systemd-image" / "host-watch.py"
STALL_WATCH = REPO_ROOT / "kernel" / "systemd-image" / "stall-watch.py"
CHECK_TEST_ONLY = REPO_ROOT / "kernel" / "preview" / "check_test_only.py"
MAKE_BUNDLE = REPO_ROOT / "kernel" / "minipc" / "make-bundle.sh"

FORBIDDEN_NET_MODULES = {
    "aiohttp",
    "ftplib",
    "http",
    "httplib",
    "httpx",
    "imaplib",
    "poplib",
    "requests",
    "smtplib",
    "ssl",
    "telnetlib",
    "urllib",
    "urllib3",
    "xmlrpc",
}


def _load_module(name: str, path: pathlib.Path) -> types.ModuleType:
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _build_gpt_ext4_image(path: pathlib.Path, volume_label: bytes) -> None:
    """Build a minimal 3 MiB raw GPT image with a root-x86-64 ext4 superblock."""
    img = bytearray(3 * (1 << 20))
    # GPT header at LBA 1 (offset 512)
    img[512:520] = b"EFI PART"
    struct.pack_into("<QII", img, 512 + 72, 2, 4, 128)  # lba=2, count=4, size=128
    # Partition entry 0 at LBA 2 (offset 1024): start_lba=2048 (1 MiB)
    entry_off = 2 * 512
    struct.pack_into("<Q", img, entry_off + 32, 2048)
    name_utf16 = "root-x86-64".encode("utf-16-le")
    img[entry_off + 56 : entry_off + 56 + len(name_utf16)] = name_utf16
    # ext4 superblock at partition_start (1 MiB) + 1024
    sb_off = (1 << 20) + 1024
    img[sb_off + 56 : sb_off + 58] = b"\x53\xef"
    padded = volume_label[:16].ljust(16, b"\x00")
    img[sb_off + 120 : sb_off + 136] = padded
    path.write_bytes(bytes(img))


class TestHostWatchBaremetalStrictParity(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.hw = _load_module("wcos_host_watch_baremetal", HOST_WATCH)

    def test_invalid_env_vars_fallback_safely(self) -> None:
        for bad in ("abc", "NaN", "inf", "-5", ""):
            with mock.patch.dict(os.environ, {"HOST_WATCH_QUIET": bad, "HOST_WATCH_STEP": bad}):
                self.assertEqual(self.hw._parse_float_env("HOST_WATCH_QUIET", 15.0, allow_zero=True), 15.0)
                self.assertEqual(self.hw._parse_float_env("HOST_WATCH_STEP", 1.0, allow_zero=False), 1.0)
        with mock.patch.dict(os.environ, {"HOST_WATCH_STEP": "0"}):
            self.assertEqual(self.hw._parse_float_env("HOST_WATCH_STEP", 1.0, allow_zero=False), 1.0)

    def test_cli_wrong_arg_count_exits_2_without_traceback(self) -> None:
        for args in ([], ["only-one"], ["a", "b"], ["a", "b", "c", "d", "extra"]):
            r = subprocess.run(
                [sys.executable, str(HOST_WATCH), *args],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(r.returncode, 2, f"args={args}: {r.stderr}")
            self.assertNotIn("Traceback", r.stderr)
            self.assertIn("usage:", r.stderr)

    def test_readonly_output_dir_and_file_refused_zero_partial_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            ro_dir = root / "ro_out"
            ro_dir.mkdir(mode=0o755)
            log_file = root / "serial.log"
            log_file.write_text("boot\n", encoding="utf-8")
            os.chmod(ro_dir, 0o555)
            try:
                out_file = ro_dir / "host.log"
                r = subprocess.run(
                    [sys.executable, str(HOST_WATCH), "marker", str(log_file), str(out_file)],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertNotIn("Traceback", r.stderr)
                self.assertFalse(out_file.exists())
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o755)

            ro_file = root / "existing_ro.log"
            ro_file.write_text("old\n", encoding="utf-8")
            os.chmod(ro_file, 0o444)
            try:
                with self.assertRaises(OSError) as ctx:
                    self.hw._append_safe_line(str(ro_file), "new\n")
                self.assertEqual(ctx.exception.errno, errno.EROFS)
                self.assertEqual(ro_file.read_text(encoding="utf-8"), "old\n")
            finally:
                os.chmod(ro_file, 0o600)

    def test_st_rdonly_and_fat32_fchmod_tolerance(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_file = pathlib.Path(td) / "host.log"
            fake_vfs = types.SimpleNamespace(f_flag=getattr(os, "ST_RDONLY", 1))
            with mock.patch("os.statvfs", return_value=fake_vfs):
                with self.assertRaises(OSError) as ctx:
                    self.hw._append_safe_line(str(out_file), "line\n")
                self.assertEqual(ctx.exception.errno, errno.EROFS)
            self.assertFalse(out_file.exists())

            with mock.patch("os.fchmod", side_effect=OSError(errno.EOPNOTSUPP, "fat32")):
                self.hw._append_safe_line(str(out_file), "fat32-ok\n")
            self.assertEqual(out_file.read_text(encoding="utf-8"), "fat32-ok\n")

    def test_missing_proc_fifo_read_malformed_lines_and_pii_scrub(self) -> None:
        with mock.patch("os.listdir", side_effect=FileNotFoundError("no /proc")):
            self.assertIsNone(self.hw.find("marker"))
            self.assertEqual(self.hw.threads(12345), [])

        self.assertEqual(self.hw.cpu("123 (qemu) R bad data"), ("?", 0.0))
        with mock.patch.object(self.hw, "read", return_value="full avg10=0.00 total=notanint\n"):
            self.assertEqual(self.hw.pressure(), "no pressure data")

        with tempfile.TemporaryDirectory() as td:
            fifo = pathlib.Path(td) / "pipe"
            os.mkfifo(fifo)
            self.assertEqual(self.hw.read(str(fifo)), "")

        scrubbed = self.hw._scrub_path("/home/alice/work/log and /run/media/bob/usb/out")
        self.assertNotIn("alice", scrubbed)
        self.assertNotIn("bob", scrubbed)
        self.assertIn("/<user-dir>/work/log", scrubbed)
        self.assertIn("/<user-dir>/usb/out", scrubbed)

        r = subprocess.run(
            [sys.executable, str(HOST_WATCH), "marker", "/home/alice/../etc/passwd", "/tmp/wcos-out.log"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertNotIn("alice", r.stderr)
        self.assertIn("/<user-dir>", r.stderr)


class TestStallWatchBaremetalStrictParity(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sw = _load_module("wcos_stall_watch_baremetal", STALL_WATCH)

    def test_readonly_output_dir_refused_even_when_max_zero(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            ro_dir = root / "ro_out"
            ro_dir.mkdir(mode=0o755)
            os.chmod(ro_dir, 0o555)
            try:
                out_file = ro_dir / "stall.log"
                r = subprocess.run(
                    [sys.executable, str(STALL_WATCH), str(root / "hmp.sock"), str(root / "serial.log"), "5", "0", str(out_file)],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertNotIn("Traceback", r.stderr)
                self.assertFalse(out_file.exists())
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o755)

    def test_st_rdonly_fat32_fchmod_nonsocket_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            out_file = root / "stall.log"
            fake_vfs = types.SimpleNamespace(f_flag=getattr(os, "ST_RDONLY", 1))
            with mock.patch("os.statvfs", return_value=fake_vfs):
                with self.assertRaises(OSError) as ctx:
                    self.sw._append_safe_text(str(out_file), "data\n")
                self.assertEqual(ctx.exception.errno, errno.EROFS)
            self.assertFalse(out_file.exists())

            with mock.patch("os.fchmod", side_effect=OSError(errno.EPERM, "fat32")):
                self.sw._append_safe_text(str(out_file), "ok\n")
            self.assertEqual(out_file.read_text(encoding="utf-8"), "ok\n")

            not_sock = root / "regular.txt"
            not_sock.write_text("hi", encoding="utf-8")
            with self.assertRaises(ValueError):
                self.sw.hmp(str(not_sock), ["info status"])

        r = subprocess.run(
            [sys.executable, str(STALL_WATCH), "/home/alice/../bad.sock", "/tmp/log", "5", "0", "/tmp/out"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertNotIn("alice", r.stderr)
        self.assertIn("/<user-dir>", r.stderr)


class TestCheckTestOnlyBaremetalStrictParity(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cto = _load_module("wcos_check_test_only_baremetal", CHECK_TEST_ONLY)

    def test_zero_network_imports(self) -> None:
        tree = ast.parse(CHECK_TEST_ONLY.read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported & (FORBIDDEN_NET_MODULES | {"socket"}), set())

    def test_unreadable_truncated_bad_gpt_and_valid_images(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            # 0o000 unreadable file refused fail-closed even under root
            unreadable = root / "secret.img"
            unreadable.write_bytes(b"\x00" * 4096)
            os.chmod(unreadable, 0o000)
            try:
                r = subprocess.run(
                    [sys.executable, str(CHECK_TEST_ONLY), str(unreadable)],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertTrue("unreadable file permissions" in r.stderr or "Permission denied" in r.stderr, r.stderr)
            finally:
                os.chmod(unreadable, 0o600)

            # Truncated GPT header (signature present, < 604 bytes)
            trunc = root / "trunc.img"
            trunc.write_bytes(b"\x00" * 512 + b"EFI PART")
            r = subprocess.run(
                [sys.executable, str(CHECK_TEST_ONLY), str(trunc)],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("truncated GPT header", r.stderr)

            # Test-only labeled image -> exit 1
            test_only = root / "desktop.img"
            _build_gpt_ext4_image(test_only, b"WCOS-TEST-ONLY")
            r = subprocess.run(
                [sys.executable, str(CHECK_TEST_ONLY), str(test_only)],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(r.returncode, 1, r.stderr)
            self.assertIn("test-only image", r.stderr)

            # Release labeled image -> exit 0
            release_img = root / "release.img"
            _build_gpt_ext4_image(release_img, b"WCOS-ROOT")
            r = subprocess.run(
                [sys.executable, str(CHECK_TEST_ONLY), str(release_img)],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(r.returncode, 0, r.stderr + r.stdout)

            # FAT32 chmod tolerance
            with mock.patch("os.chmod", side_effect=OSError(errno.EOPNOTSUPP, "fat32")):
                self.cto._best_effort_chmod(str(root), 0o700)

    def test_pii_scrubbed_on_stderr(self) -> None:
        r = subprocess.run(
            [sys.executable, str(CHECK_TEST_ONLY), "/home/alice/../bad.img"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertNotIn("alice", r.stderr)
        self.assertIn("/<user-dir>", r.stderr)


class TestMakeBundleBaremetalStrictParity(unittest.TestCase):
    def _stage_tree(self, base: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
        minipc = base / "kernel" / "minipc"
        boot_work = base / "kernel" / "boot" / "work"
        minipc.mkdir(parents=True)
        boot_work.mkdir(parents=True)
        script = minipc / "make-bundle.sh"
        shutil.copy2(MAKE_BUNDLE, script)
        os.chmod(script, 0o755)
        (minipc / "run-wcos.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        (minipc / "README.md").write_text("# readme\n", encoding="utf-8")
        return script, minipc, boot_work

    def test_syntax_spdx_and_hardening_tokens(self) -> None:
        res = subprocess.run(["bash", "-n", str(MAKE_BUNDLE)], capture_output=True, text=True, timeout=10, check=False)
        self.assertEqual(res.returncode, 0, res.stderr)
        text = MAKE_BUNDLE.read_text(encoding="utf-8")
        for tok in (
            "SPDX-License-Identifier: MPL-2.0",
            "set -euo pipefail",
            "_scrub_path()",
            "_reject_readonly_dir()",
            "_reject_unreadable_file()",
            "ST_RDONLY",
        ):
            self.assertIn(tok, text)

    def test_readonly_work_dir_symlink_out_fifo_and_unreadable_kernel_refused(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            script, minipc, boot_work = self._stage_tree(root)

            # 1) Read-only 0o555 work dir -> exit 2, zero partial stage dirs
            work_dir = minipc / "work"
            work_dir.mkdir(mode=0o755)
            os.chmod(work_dir, 0o555)
            try:
                r = subprocess.run(["bash", str(script)], capture_output=True, text=True, timeout=10, check=False)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("read-only", r.stderr)
                self.assertEqual(list(work_dir.iterdir()), [])
            finally:
                os.chmod(work_dir, 0o755)

            # 2) Symlinked work/bundle -> exit 2
            (work_dir / "bundle").symlink_to(root)
            r = subprocess.run(["bash", str(script)], capture_output=True, text=True, timeout=10, check=False)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("symlink", r.stderr)
            (work_dir / "bundle").unlink()

            # 3) FIFO at bzImage-wcos -> exit 2 without hanging
            fifo_k = boot_work / "bzImage-wcos"
            os.mkfifo(fifo_k)
            r = subprocess.run(["bash", str(script)], capture_output=True, text=True, timeout=10, check=False)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("special file", r.stderr)
            fifo_k.unlink()

            # 4) Unreadable 0o000 kernel -> exit 2
            k = boot_work / "bzImage-wcos"
            k.write_bytes(b"kernel")
            os.chmod(k, 0o000)
            try:
                r = subprocess.run(["bash", str(script)], capture_output=True, text=True, timeout=10, check=False)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("unreadable", r.stderr)
            finally:
                os.chmod(k, 0o600)

            # 5) PII scrubbed on unexpected argument error
            r = subprocess.run(
                ["bash", str(script), "/home/alice/private-arg"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertNotIn("alice", r.stderr)
            self.assertIn("/<user-dir>", r.stderr)


if __name__ == "__main__":
    unittest.main()
