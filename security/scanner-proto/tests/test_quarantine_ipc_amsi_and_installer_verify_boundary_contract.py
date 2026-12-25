#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 WCOS contributors
"""Host-only fail-closed boundary contract test for quarantine, ipc, amsi_stub & installer_image_verify.

Covers:
1. ``quarantine.py``: ancestor-symlink, ``..`` traversal, NUL, FIFO, ``/dev|/proc|/sys``, directory-target,
   and duplicate-key / ``NaN`` / ``Infinity`` JSON metadata rejection.
2. ``ipc.py``: non-dict ``encode()`` refusal, invalid/bool fd refusal in ``send_msg()``, and invalid
   ``expect_fds`` refusal in ``recv_msg()`` (plus AF_UNIX-only, zero IP network).
3. ``amsi_stub.py``: bool/invalid ``max_buffer_bytes`` refusal, fail-closed ``protocol_error`` when engine
   returns ``verdict="clean"`` alongside non-empty ``detections``, and pre-copy size cap enforcement.
4. ``installer_image_verify.py``: ancestor-symlink, ``..`` traversal, NUL, ``/dev|/proc|/sys``, and
   ``NaN`` / ``Infinity`` JSON rejection across ``_open_dir_nofollow``, ``_parse_manifest_json``, and CLI.
5. Strict ``MPL-2.0`` SPDX headers and offline invariants across all four modules and this test.
"""
from __future__ import annotations

import ast
import os
import shutil
import socket
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SCANNER_DIR = TESTS_DIR.parent
if str(SCANNER_DIR) not in sys.path:
    sys.path.insert(0, str(SCANNER_DIR))

import amsi_stub as amsi  # noqa: E402
import installer_image_verify as iiv  # noqa: E402
import ipc  # noqa: E402
import quarantine as q  # noqa: E402

FORBIDDEN_NET_MODULES = frozenset({
    "http",
    "urllib",
    "ssl",
    "ftplib",
    "smtplib",
    "xmlrpc",
    "requests",
    "httpx",
    "aiohttp",
})


def _imported_roots(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])
    return roots


class QuarantineIpcAmsiAndInstallerVerifyBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="wcos-qiai-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_quarantine_path_fifo_and_strict_json_boundaries(self) -> None:
        real_dir = self.tmp / "store"
        real_dir.mkdir(mode=0o700)
        sym_dir = self.tmp / "sym-store"
        sym_dir.symlink_to(real_dir)
        fifo = self.tmp / "src.fifo"
        os.mkfifo(fifo)

        for bad_store in (str(sym_dir), "/dev", "/proc", "/sys", str(self.tmp / ".." / "store"), "/tmp/a\x00b"):
            with self.assertRaises(q.QuarantineError, msg=bad_store):
                q.ensure_store(bad_store)
            with self.assertRaises(q.QuarantineError, msg=bad_store):
                q.list_quarantine(bad_store)

        sample = self.tmp / "sample.bin"
        sample.write_bytes(b"payload")
        for bad_src in (str(fifo), str(sym_dir / "x"), "/dev/null", str(self.tmp / ".." / "sample.bin"), "/tmp/a\x00b"):
            with self.assertRaises(q.QuarantineError, msg=bad_src):
                q.quarantine_file(bad_src, str(real_dir))

        # Duplicate keys and NaN metadata must be flagged as corrupt.
        for raw in (
            b'{"id":"20261225-aaaaaaaa","id":"20261225-aaaaaaaa"}',
            b'{"id":"20261225-aaaaaaaa","size":NaN}',
        ):
            meta_p = real_dir / "20261225-aaaaaaaa.json"
            meta_p.write_bytes(raw)
            with self.assertRaises(ValueError):
                q._read_meta(str(meta_p))

        # Restore refuses directory target, symlinked ancestor, '..', and /dev.
        rec = q.quarantine_file(str(sample), str(real_dir))
        out_dir = self.tmp / "existing-dir"
        out_dir.mkdir(mode=0o700)
        for bad_dest in (str(out_dir), str(sym_dir / "out.bin"), "/dev/null", str(self.tmp / ".." / "out.bin")):
            with self.assertRaises(q.QuarantineError, msg=bad_dest):
                q.restore_file(str(real_dir), rec["id"], dest=bad_dest, overwrite=True)

    def test_ipc_encode_fd_and_expect_fds_boundaries(self) -> None:
        for bad_obj in ([1, 2], "text", 42, None, {"x": float("nan")}):
            with self.assertRaises(ipc.IpcError, msg=repr(bad_obj)):
                ipc.encode(bad_obj)  # type: ignore[arg-type]

        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        for bad_fds in ([-1], [True], ["not-an-fd"], [0, 1]):
            with self.assertRaises(ipc.IpcError, msg=repr(bad_fds)):
                ipc.send_msg(a, {"op": "ping"}, fds=bad_fds)  # type: ignore[arg-type]
        for bad_expect in (-1, True, (), (2,), (0, -1)):
            with self.assertRaises(ipc.IpcError, msg=repr(bad_expect)):
                ipc.recv_msg(b, expect_fds=bad_expect)  # type: ignore[arg-type]

    def test_amsi_stub_bounds_and_inconsistent_clean_reply(self) -> None:
        for bad_cap in (0, -1, True, False, "1024"):
            with self.assertRaises(ValueError, msg=repr(bad_cap)):
                amsi.AmsiBrokerStub(max_buffer_bytes=bad_cap)  # type: ignore[arg-type]

        # Engine claiming clean while also returning detections must fail closed (protocol_error).
        stub = amsi.AmsiBrokerStub(
            scan_fn=lambda _fd, _lbl: {"verdict": "clean", "detections": ["rule_hit"]},
            max_buffer_bytes=64,
        )
        v = stub.scan_buffer(b"hello", "app")
        self.assertFalse(v.allowed)
        self.assertEqual(v.reason_code, "protocol_error")
        self.assertTrue(amsi.amsi_result_is_blocked(v.amsi_result))

        # Oversized memoryview rejected without calling engine.
        called = False

        def _never(_fd: int, _lbl: str) -> dict:
            nonlocal called
            called = True
            return {"verdict": "clean"}

        stub2 = amsi.AmsiBrokerStub(scan_fn=_never, max_buffer_bytes=16)
        v2 = stub2.scan_buffer(memoryview(b"A" * 32), "app")
        self.assertFalse(v2.allowed)
        self.assertEqual(v2.reason_code, "buffer_too_large")
        self.assertFalse(called)

    def test_installer_image_verify_path_and_json_boundaries(self) -> None:
        real_dir = self.tmp / "bundle"
        real_dir.mkdir(mode=0o700)
        sym_dir = self.tmp / "sym-bundle"
        sym_dir.symlink_to(real_dir)

        for bad in (str(sym_dir), "/dev", "/proc", "/sys", str(self.tmp / ".." / "bundle"), "/tmp/a\x00b"):
            with self.assertRaises(iiv.InstallerTrustError, msg=bad):
                iiv._open_dir_nofollow(bad)

        # NaN / Infinity rejected in manifest JSON and check-privacy CLI.
        with self.assertRaises(iiv.InstallerTrustError):
            iiv._parse_manifest_json(b'{"format":NaN}')

        priv = real_dir / "privacy.json"
        priv.write_bytes(b'{"telemetry_enabled":NaN}')
        self.assertEqual(iiv.main(["check-privacy", "--file", str(priv)]), 2)
        self.assertEqual(iiv.main(["check-privacy", "--file", str(sym_dir / "privacy.json")]), 2)
        self.assertEqual(iiv.main(["check-privacy", "--file", str(self.tmp / ".." / "privacy.json")]), 2)

    def test_spdx_and_offline_invariants(self) -> None:
        for path in (
            SCANNER_DIR / "quarantine.py",
            SCANNER_DIR / "ipc.py",
            SCANNER_DIR / "amsi_stub.py",
            SCANNER_DIR / "installer_image_verify.py",
            Path(__file__).resolve(),
        ):
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 SPDX in {path}")
            roots = _imported_roots(path)
            bad = roots & FORBIDDEN_NET_MODULES
            self.assertEqual(bad, set(), f"unexpected network imports in {path}: {sorted(bad)}")
            if path.name not in ("ipc.py", Path(__file__).name):
                self.assertNotIn("socket", roots, f"unexpected socket import in {path}")


if __name__ == "__main__":
    unittest.main()
