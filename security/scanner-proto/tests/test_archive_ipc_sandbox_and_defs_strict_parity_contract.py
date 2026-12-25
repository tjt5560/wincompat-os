#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Executable strict boundary parity contract tests for archive_scan, ipc, sandbox, and wcos_defs."""
from __future__ import annotations

import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PROTO = ROOT / "security" / "scanner-proto"
if str(PROTO) not in sys.path:
    sys.path.insert(0, str(PROTO))

import archive_scan  # noqa: E402
import definitions  # noqa: E402
import ipc  # noqa: E402
import sandbox  # noqa: E402
import wcos_defs  # noqa: E402


def _make_zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


class ArchiveScanStrictParityTest(unittest.TestCase):
    def test_clean_name_rejects_bool_and_non_positive_limit_and_scrubs_controls(self) -> None:
        with self.assertRaises(ValueError):
            archive_scan.clean_name("a.txt", True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            archive_scan.clean_name("a.txt", 0)
        with self.assertRaises(TypeError):
            archive_scan.clean_name(b"a.txt", 32)  # type: ignore[arg-type]
        cleaned = archive_scan.clean_name("ok\x00\x07\x1b\x7fname.txt", 64)
        self.assertEqual(cleaned, "ok????name.txt")

    def test_validate_limits_rejects_non_finite_and_excessive_bounds(self) -> None:
        with self.assertRaises(ValueError):
            archive_scan.scan_archive(b"not an archive", lambda _: [], archive_scan.Limits(max_seconds=float("nan")))
        with self.assertRaises(ValueError):
            archive_scan.scan_archive(b"not an archive", lambda _: [], archive_scan.Limits(max_depth=65))
        with self.assertRaises(ValueError):
            archive_scan.scan_archive(b"not an archive", lambda _: [], archive_scan.Limits(max_name_len=70000))

    def test_malformed_scan_blob_return_fails_closed_as_engine_error(self) -> None:
        zbytes = _make_zip_bytes({"hello.txt": b"hello world"})
        res_str = archive_scan.scan_archive(zbytes, lambda _: "not-a-list")
        self.assertIsNotNone(res_str)
        assert res_str is not None
        self.assertTrue(any(p.get("code") == "engine_error" for p in res_str["problems"]))

        res_elem = archive_scan.scan_archive(zbytes, lambda _: ["not-a-dict"])
        self.assertIsNotNone(res_elem)
        assert res_elem is not None
        self.assertTrue(any(p.get("code") == "engine_error" for p in res_elem["problems"]))


class IpcStrictParityTest(unittest.TestCase):
    def test_send_msg_rejects_none_socket_and_invalid_fds(self) -> None:
        with self.assertRaises(ipc.IpcError):
            ipc.send_msg(None, {"op": "ping"})  # type: ignore[arg-type]
        s1, s2 = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            with self.assertRaises(ipc.IpcError):
                ipc.send_msg(s1, {"op": "ping"}, fds="12")  # type: ignore[arg-type]
            with self.assertRaises(ipc.IpcError):
                ipc.send_msg(s1, {"op": "ping"}, fds=[True])
            with self.assertRaises(ipc.IpcError):
                ipc.send_msg(s1, {"op": "ping"}, fds=[-1])
            with self.assertRaises(ipc.IpcError):
                ipc.send_msg(s1, {"op": "ping"}, fds=[2_000_000])
        finally:
            s1.close()
            s2.close()

    def test_recv_msg_marks_received_fd_cloexec_and_rejects_duplicate_and_nan(self) -> None:
        s1, s2 = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        rfd, wfd = os.pipe()
        try:
            ipc.send_msg(s1, {"op": "scan"}, fds=[rfd])
            msg, fds = ipc.recv_msg(s2, expect_fds=(1,))
            self.assertEqual(msg, {"op": "scan"})
            self.assertEqual(len(fds), 1)
            try:
                self.assertFalse(os.get_inheritable(fds[0]))
            finally:
                for fd in fds:
                    os.close(fd)

            with self.assertRaises(ipc.IpcError):
                ipc.encode({"n": float("nan")})
            raw_dup = b'{"a":1,"a":2}'
            s1.sendall(len(raw_dup).to_bytes(4, "big") + raw_dup)
            with self.assertRaises(ipc.IpcError):
                ipc.recv_msg(s2, expect_fds=(0,))
        finally:
            os.close(rfd)
            os.close(wfd)
            s1.close()
            s2.close()


class SandboxStrictParityTest(unittest.TestCase):
    def test_read_file_refuses_controls_symlinks_and_fifos_and_uses_noctty(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            reg = tdp / "ok.txt"
            reg.write_text("hello", encoding="utf-8")
            self.assertEqual(sandbox._read_file(str(reg), 64), "hello")
            self.assertEqual(sandbox._read_file(str(reg) + "\x07", 64), "")
            self.assertEqual(sandbox._read_file(str(tdp / ".." / "ok.txt"), 64), "")

            link = tdp / "link.txt"
            link.symlink_to(reg)
            self.assertEqual(sandbox._read_file(str(link), 64), "")

            fifo = tdp / "pipe.fifo"
            os.mkfifo(fifo)
            self.assertEqual(sandbox._read_file(str(fifo), 64), "")

        src = (PROTO / "sandbox.py").read_text(encoding="utf-8")
        self.assertIn("O_NOCTTY", src)
        self.assertIn("stat.S_ISREG", src)

    def test_write_proc_and_apply_validate_inputs(self) -> None:
        with self.assertRaises(ValueError):
            sandbox._write_proc("/tmp/not-proc", "deny")
        with self.assertRaises(ValueError):
            sandbox._write_proc("/proc/self/setgroups", "")
        with self.assertRaises(ValueError):
            sandbox._write_proc("/proc/self/setgroups", "deny\n")
        with self.assertRaises(sandbox.SandboxError):
            sandbox.apply(want_net_ns="no")  # type: ignore[arg-type]
        with self.assertRaises(sandbox.SandboxError):
            sandbox.apply(require_uid_drop=1)  # type: ignore[arg-type]


class WcosDefsStrictParityTest(unittest.TestCase):
    def test_check_safe_path_refuses_controls_symlinks_virtual_fs_and_fifo(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            fifo = tdp / "defs.fifo"
            os.mkfifo(fifo)
            with self.assertRaises(definitions.DefinitionsError):
                wcos_defs._check_safe_path(str(fifo), "--dir")
            with self.assertRaises(definitions.DefinitionsError):
                wcos_defs._check_safe_path(str(tdp / "bad\x1bdir"), "--dir")
            with self.assertRaises(definitions.DefinitionsError):
                wcos_defs._check_safe_path("/proc/self", "--dir")
            link = tdp / "link"
            link.symlink_to(tdp)
            with self.assertRaises(definitions.DefinitionsError):
                wcos_defs._check_safe_path(str(link), "--dir")

    def test_cli_exits_2_on_control_char_or_fifo_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fifo = Path(td) / "defs.fifo"
            os.mkfifo(fifo)
            for bad in ("", f"{td}/bad\x07dir", str(fifo), "/dev/null"):
                proc = subprocess.run(
                    [sys.executable, str(PROTO / "wcos_defs.py"), "status", "--keys", td, "--store", bad, "--json"],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(proc.returncode, 2, f"expected exit 2 for {bad!r}: {proc.stdout} {proc.stderr}")
                combined = (proc.stdout or "") + (proc.stderr or "")
                self.assertIn("invalid_path", combined)


if __name__ == "__main__":
    unittest.main()
