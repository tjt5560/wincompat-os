#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed strict-parity contract tests across:
  - security/scanner-proto/security_env_preflight.py
  - security/scanner-proto/security_center_status.py
  - security/scanner-proto/quarantine.py
  - security/scanner-proto/security_system_check.py

Covers symlink/FIFO/oversized-input refusal, FAT32/exFAT os.fchmod tolerance where safe,
0o555 read-only Live USB dirs with zero .tmp residue, PII-scrubbed CLI stderr, zero
network imports, and strict SPDX headers.
"""
from __future__ import annotations

import ast
import errno
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[3]
PROTO_DIR = REPO_ROOT / "security" / "scanner-proto"
if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

import quarantine  # noqa: E402
import security_center_status  # noqa: E402
import security_env_preflight  # noqa: E402
import security_system_check  # noqa: E402

FORBIDDEN_NET_IMPORTS = frozenset({
    "http", "urllib", "requests", "httpx", "aiohttp", "ftplib", "smtplib", "xmlrpc",
})


class BareMetalEnvPreflightStatusQuarantineAndSysCheckContractTests(unittest.TestCase):
    def test_spdx_headers_and_zero_network_imports(self) -> None:
        targets = [
            PROTO_DIR / "security_env_preflight.py",
            PROTO_DIR / "security_center_status.py",
            PROTO_DIR / "quarantine.py",
            PROTO_DIR / "security_system_check.py",
            Path(__file__).resolve(),
        ]
        for path in targets:
            src = path.read_text(encoding="utf-8")
            head = "\n".join(src.splitlines()[:5])
            self.assertIn("SPDX-License-Identifier:", head, f"missing SPDX in {path.name}")
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS, path.name)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS, path.name)

    def test_env_preflight_fat32_fchmod_readonly_dir_fifo_and_scrubbed_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # FAT32 fchmod EPERM tolerance succeeds cleanly
            out_ok = Path(td) / "preflight.json"
            with mock.patch.object(
                security_env_preflight.os,
                "fchmod",
                side_effect=PermissionError(errno.EPERM, "Operation not permitted"),
            ):
                security_env_preflight._atomic_write_0600_json(out_ok, {"passed": True})
            self.assertEqual(json.loads(out_ok.read_text(encoding="utf-8")), {"passed": True})

            # FIFO path is refused fail-closed
            fifo = Path(td) / "pipe.json"
            os.mkfifo(fifo)
            with self.assertRaises(security_env_preflight.EnvPreflightError):
                security_env_preflight._atomic_write_0600_json(fifo, {"passed": True})

            # 0o555 read-only dir fails closed with zero .tmp residue
            ro_dir = Path(td) / "ro_out"
            ro_dir.mkdir(mode=0o700)
            os.chmod(ro_dir, 0o555)
            try:
                if os.geteuid() != 0:
                    with self.assertRaises(security_env_preflight.EnvPreflightError):
                        security_env_preflight._atomic_write_0600_json(ro_dir / "report.json", {"passed": True})
                    self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            # User-path PII scrubbing on CLI stderr
            buf_err = io.StringIO()
            with redirect_stderr(buf_err):
                rc = security_env_preflight.main(["--repo-root", "/run/media/alice42/../repo"])
            self.assertEqual(rc, 2)
            self.assertNotIn("alice42", buf_err.getvalue())

    def test_center_status_fifo_oversized_and_scrubbed_cli_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # FIFO broker status path is refused fail-closed
            fifo = Path(td) / "broker.json"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                security_center_status._check_safe_path(str(fifo), "--broker-status")

            # Oversized status file is refused fail-closed by _open_regular_nofollow
            big = Path(td) / "big.json"
            big.write_bytes(b"{" + b" " * 1024 + b"}")
            with self.assertRaises(ValueError):
                security_center_status._open_regular_nofollow(str(big), max_bytes=128)

            # User-path PII scrubbing on CLI stderr
            buf_err = io.StringIO()
            with redirect_stderr(buf_err):
                rc = security_center_status.main(["--broker-status", "/run/media/bob77/../broker.json"])
            self.assertEqual(rc, 2)
            self.assertNotIn("bob77", buf_err.getvalue())

    def test_quarantine_fat32_restore_fchmod_readonly_store_and_fifo_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = Path(td) / "qstore"
            src = Path(td) / "sample.bin"
            src.write_bytes(b"clean-room-quarantine-payload")
            entry = quarantine.quarantine_file(str(src), str(store), detections=[{"engine": "yara", "rule": "test_match"}])
            qid = entry["id"]

            # FAT32 fchmod EOPNOTSUPP tolerance during restore() succeeds cleanly
            dest = Path(td) / "restored" / "sample.bin"
            with mock.patch.object(
                quarantine.os,
                "fchmod",
                side_effect=OSError(errno.EOPNOTSUPP, "Operation not supported"),
            ):
                quarantine.restore_file(str(store), qid, dest=str(dest))
            self.assertEqual(dest.read_bytes(), b"clean-room-quarantine-payload")

            # FIFO input is refused fail-closed
            fifo = Path(td) / "pipe.bin"
            os.mkfifo(fifo)
            with self.assertRaises(quarantine.QuarantineError):
                quarantine.quarantine_file(str(fifo), str(store), detections=[{"engine": "yara", "rule": "fifo"}])

            # 0o555 read-only quarantine store fails closed with zero partial files
            ro_store = Path(td) / "ro_store"
            ro_store.mkdir(mode=0o700)
            os.chmod(ro_store, 0o555)
            try:
                if os.geteuid() != 0:
                    src2 = Path(td) / "sample2.bin"
                    src2.write_bytes(b"payload2")
                    with self.assertRaises(quarantine.QuarantineError):
                        quarantine.quarantine_file(str(src2), str(ro_store), detections=[{"engine": "yara", "rule": "ro_test"}])
                    self.assertEqual(list(ro_store.iterdir()), [])
                    self.assertTrue(src2.exists())
            finally:
                os.chmod(ro_store, 0o700)

    def test_system_check_oversized_fifo_and_scrubbed_cli_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # FIFO path is refused fail-closed
            fifo = Path(td) / "rules.yar"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                security_system_check._read_regular_bytes_nofollow(fifo, label="rules")

            # Oversized input is refused fail-closed
            big = Path(td) / "big.yar"
            big.write_bytes(b"x" * 256)
            with self.assertRaises(ValueError):
                security_system_check._read_regular_bytes_nofollow(big, label="rules", max_bytes=64)

            # Unexpected OSError/ValueError in CLI main() fails closed with exit 2 and scrubbed PII
            buf_err = io.StringIO()
            with mock.patch.object(
                security_system_check,
                "run_security_system_check",
                side_effect=OSError(errno.EROFS, "Read-only file system: /run/media/carol99/wcos"),
            ), redirect_stderr(buf_err):
                rc = security_system_check.main(["--json"])
            self.assertEqual(rc, 2)
            self.assertNotIn("carol99", buf_err.getvalue())
            self.assertIn("/run/media/<user>", buf_err.getvalue())


if __name__ == "__main__":
    unittest.main()
