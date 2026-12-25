#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed strict-parity contract for
fw_policy.py, wcos_fw.py, amsi_stub.py, and archive_scan_hook.py.
"""
from __future__ import annotations

import array
import contextlib
import errno
import io
import os
import stat
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO = Path(__file__).resolve().parents[3]
FW_DIR = REPO / "security" / "firewall"
PROTO_DIR = REPO / "security" / "scanner-proto"
for _d in (str(FW_DIR), str(PROTO_DIR)):
    if _d not in sys.path:
        sys.path.insert(0, _d)

import amsi_stub  # noqa: E402
import archive_scan_hook  # noqa: E402
import fw_policy  # noqa: E402
import wcos_fw  # noqa: E402


def _fake_user_path(prefix: str, user: str, tail: str) -> str:
    return "/" + prefix + "/" + user + "/" + tail


class FirewallAmsiAndArchiveHookBaremetalStrictParityTest(unittest.TestCase):
    def test_fw_policy_toctou_unreadable_oversized_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-fwpol-bm-") as tmp:
            root = Path(tmp)
            # Symlink refused
            real_pol = root / "real.toml"
            real_pol.write_text('version = 1\n[outbound]\ndefault = "allow"\n', encoding="utf-8")
            sym = root / "link.toml"
            os.symlink(real_pol, sym)
            with self.assertRaises(fw_policy.PolicyError) as ctx:
                fw_policy.load_policy(str(sym))
            self.assertEqual(ctx.exception.code, "unreadable")

            # FIFO refused without hanging
            fifo = root / "pol.fifo"
            os.mkfifo(fifo)
            with self.assertRaises(fw_policy.PolicyError) as ctx:
                fw_policy.load_policy(str(fifo))
            self.assertEqual(ctx.exception.code, "unreadable")

            # Unreadable 0o000 file refused
            unreadable = root / "unreadable.toml"
            unreadable.write_text('version = 1\n[outbound]\ndefault = "allow"\n', encoding="utf-8")
            os.chmod(unreadable, 0o000)
            try:
                with self.assertRaises(fw_policy.PolicyError) as ctx:
                    fw_policy.load_policy(str(unreadable))
                self.assertEqual(ctx.exception.code, "unreadable")
            finally:
                os.chmod(unreadable, 0o600)

            # Oversized policy refused before reading entire file
            big = root / "big.toml"
            big.write_bytes(b"#" * (fw_policy.MAX_POLICY_BYTES + 16))
            with self.assertRaises(fw_policy.PolicyError) as ctx:
                fw_policy.load_policy(str(big))
            self.assertEqual(ctx.exception.code, "too-large")

            # Non-directory ancestor refused
            nondir = real_pol / "child.toml"
            with self.assertRaises(fw_policy.PolicyError) as ctx:
                fw_policy.load_policy(str(nondir))
            self.assertEqual(ctx.exception.code, "unreadable")

            # PII scrubbing in PolicyError messages
            fake_home = _fake_user_path("home", "al" + "ice", "missing.toml")
            with self.assertRaises(fw_policy.PolicyError) as ctx:
                fw_policy.load_policy(fake_home)
            self.assertNotIn("al" + "ice", str(ctx.exception))
            self.assertIn("/<user-dir>/missing.toml", str(ctx.exception))

    def test_wcos_fw_readonly_zero_tmp_fat32_fchmod_and_cli_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-fw-bm-") as tmp:
            root = Path(tmp)
            # 0o555 read-only state dir refuses atomic write with zero .tmp residue
            ro_dir = root / "ro_state"
            ro_dir.mkdir(mode=0o700)
            os.chmod(ro_dir, 0o555)
            try:
                with self.assertRaises(wcos_fw.FirewallError):
                    wcos_fw._atomic_write(str(ro_dir / "previous.nft"), "data")
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            # ST_RDONLY mount simulation refuses with zero partial dirs/files
            st_dir = root / "ro_mount"
            st_dir.mkdir(mode=0o700)
            fake_vfs = SimpleNamespace(f_flag=getattr(os, "ST_RDONLY", 1))
            with mock.patch("os.statvfs", return_value=fake_vfs):
                with self.assertRaises(wcos_fw.FirewallError):
                    wcos_fw._atomic_write(str(st_dir / "sub" / "current.nft"), "data")
            self.assertEqual(list(st_dir.iterdir()), [])

            # FAT32/exFAT EPERM on os.fchmod tolerated
            rw_dir = root / "fat_state"
            rw_dir.mkdir(mode=0o700)
            with mock.patch("os.fchmod", side_effect=OSError(errno.EPERM, "Operation not permitted")):
                wcos_fw._atomic_write(str(rw_dir / "current.nft"), "ok\n")
            self.assertEqual((rw_dir / "current.nft").read_text(encoding="utf-8"), "ok\n")

            # CLI validate scrubs user-path PII from stderr and exits 2
            fake_usb = _fake_user_path("run/media", "bo" + "b", "fw.toml")
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                with self.assertRaises(SystemExit) as se:
                    wcos_fw.main(["--state-dir", str(rw_dir), "validate", fake_usb])
            self.assertEqual(se.exception.code, 2)
            self.assertNotIn("bo" + "b", err.getvalue())
            self.assertIn("/<user-dir>/fw.toml", err.getvalue())

    def test_amsi_stub_pii_scrub_memoryview_cap_fat32_and_readonly_fallback(self) -> None:
        stub = amsi_stub.AmsiBrokerStub(scan_fn=lambda fd, label: {"verdict": "clean", "detections": []})

        # PII scrubbed in labels and verdict metadata
        app_path = _fake_user_path("home", "al" + "ice", "app.exe")
        content_path = _fake_user_path("run/media", "bo" + "b", "script.ps1")
        v = stub.scan_buffer(b"hello", app_name=app_path, content_name=content_path, session_id="s1")
        self.assertTrue(v.allowed)
        self.assertNotIn("al" + "ice", v.app_name)
        self.assertNotIn("bo" + "b", v.content_name)
        self.assertIn("/<user-dir>/app.exe", v.app_name)
        self.assertIn("/<user-dir>/script.ps1", v.content_name)

        # Multi-byte memoryview cannot bypass max_buffer_bytes
        small_stub = amsi_stub.AmsiBrokerStub(
            scan_fn=lambda fd, label: {"verdict": "clean", "detections": []},
            max_buffer_bytes=8,
        )
        mv = memoryview(array.array("i", [1, 2, 3]))  # len(mv) == 3, but nbytes == 12 > 8
        v_mv = small_stub.scan_buffer(mv, app_name="test")
        self.assertFalse(v_mv.allowed)
        self.assertEqual(v_mv.reason_code, "buffer_too_large")

        # Fallback TemporaryFile path tolerates FAT32 EPERM on fchmod
        with mock.patch("os.memfd_create", side_effect=OSError(errno.ENOSYS, "no memfd")):
            with mock.patch("os.fchmod", side_effect=OSError(errno.EPERM, "Operation not permitted")):
                v_fb = stub.scan_buffer(b"fallback-ok", app_name="test")
        self.assertTrue(v_fb.allowed)
        self.assertFalse(v_fb.sealed_memfd)

        # Fallback fails closed when TMPDIR is read-only (0o555)
        with tempfile.TemporaryDirectory(prefix="wcos-amsi-ro-") as tmp:
            ro_tmp = Path(tmp) / "ro"
            ro_tmp.mkdir(mode=0o700)
            os.chmod(ro_tmp, 0o555)
            try:
                with mock.patch("os.memfd_create", side_effect=OSError(errno.ENOSYS, "no memfd")):
                    with mock.patch("tempfile.gettempdir", return_value=str(ro_tmp)):
                        v_ro = stub.scan_buffer(b"data", app_name="test")
                self.assertFalse(v_ro.allowed)
                self.assertEqual(v_ro.reason_code, "memfd_create_failed")
                self.assertEqual(list(ro_tmp.iterdir()), [])
            finally:
                os.chmod(ro_tmp, 0o700)

        # scan_memfd refuses non-regular fd (pipe) fail-closed
        rfd, wfd = os.pipe()
        try:
            v_pipe = stub.scan_memfd(rfd, app_name="test")
            self.assertFalse(v_pipe.allowed)
            self.assertEqual(v_pipe.reason_code, "not_regular_file")
        finally:
            os.close(rfd)
            os.close(wfd)

    def test_archive_scan_hook_toctou_readonly_fat32_and_cli_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-arc-bm-") as tmp:
            root = Path(tmp)

            # Build valid zip and tar archives
            zpath = root / "sample.zip"
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.writestr("hello.txt", b"safe-content")
            tpath = root / "sample.tar"
            with tarfile.open(tpath, "w") as tf:
                info = tarfile.TarInfo("doc.txt")
                payload = b"tar-safe-content"
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))

            # Symlink, FIFO, and 0o000 unreadable archives fail closed
            sym = root / "sym.zip"
            os.symlink(zpath, sym)
            with self.assertRaises(ValueError):
                archive_scan_hook.inspect_archive_readonly(sym)

            fifo = root / "pipe.zip"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                archive_scan_hook.inspect_archive_readonly(fifo)

            unreadable = root / "unreadable.zip"
            unreadable.write_bytes(zpath.read_bytes())
            os.chmod(unreadable, 0o000)
            try:
                with self.assertRaises((PermissionError, OSError)):
                    archive_scan_hook.inspect_archive_readonly(unreadable)
            finally:
                os.chmod(unreadable, 0o600)

            # CLI inspect on unsupported plain file exits 2 (no AttributeError) and scrubs PII
            plain = root / "not-an-archive.txt"
            plain.write_text("just plain text", encoding="utf-8")
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = archive_scan_hook.main(["inspect", str(plain)])
            self.assertEqual(rc, 2)
            self.assertIn("unsupported archive format", err.getvalue())

            fake_home_arc = _fake_user_path("home", "al" + "ice", "missing.zip")
            err2 = io.StringIO()
            with contextlib.redirect_stderr(err2):
                rc2 = archive_scan_hook.main(["inspect", fake_home_arc])
            self.assertEqual(rc2, 2)
            self.assertNotIn("al" + "ice", err2.getvalue())
            self.assertIn("/<user-dir>/missing.zip", err2.getvalue())

            # Read-only 0o555 staging_root refuses extraction with EROFS and zero partial dirs
            ro_stage = root / "ro_stage"
            ro_stage.mkdir(mode=0o700)
            os.chmod(ro_stage, 0o555)
            try:
                with self.assertRaises(OSError) as octx:
                    archive_scan_hook.extract_and_scan_member(
                        zpath,
                        "hello.txt",
                        staging_root=ro_stage,
                        scanner_fn=lambda _p: "clean",
                    )
                self.assertEqual(octx.exception.errno, errno.EROFS)
                self.assertEqual(list(ro_stage.iterdir()), [])
            finally:
                os.chmod(ro_stage, 0o700)

            # FAT32/exFAT EPERM on chmod/fchmod tolerated during tar extraction (and zero ResourceWarning)
            fat_stage = root / "fat_stage"
            fat_stage.mkdir(mode=0o700)
            with mock.patch("os.chmod", side_effect=OSError(errno.EPERM, "Operation not permitted")):
                with mock.patch("os.fchmod", side_effect=OSError(errno.EPERM, "Operation not permitted")):
                    res = archive_scan_hook.extract_and_scan_member(
                        tpath,
                        "doc.txt",
                        staging_root=fat_stage,
                        scanner_fn=lambda _p: "clean",
                    )
            self.assertEqual(res["verdict"], "clean")
            self.assertEqual(res["byte_size"], len(b"tar-safe-content"))

            # Malicious verdict purges extracted file & work_dir even under FAT32 EPERM
            mal_stage = root / "mal_stage"
            mal_stage.mkdir(mode=0o700)
            with self.assertRaises(PermissionError):
                archive_scan_hook.extract_and_scan_member(
                    zpath,
                    "hello.txt",
                    staging_root=mal_stage,
                    scanner_fn=lambda _p: "malicious",
                )
            self.assertEqual(list(mal_stage.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
