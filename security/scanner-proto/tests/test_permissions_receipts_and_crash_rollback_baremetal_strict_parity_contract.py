#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed strict-parity contract tests across:
  - security/scanner-proto/app_permissions.py
  - security/scanner-proto/app_receipts.py
  - security/scanner-proto/crash_rollback.py

Covers 0o555 read-only state/receipt dirs with zero .tmp residue, FAT32/exFAT os.fchmod
tolerance, malformed/truncated JSON failing closed cleanly, symlink/traversal rejection,
user-path PII scrubbing on CLI stderr, zero network imports, and strict MPL-2.0 SPDX headers.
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

import app_permissions  # noqa: E402
import app_receipts  # noqa: E402
import crash_rollback  # noqa: E402

FORBIDDEN_NET_IMPORTS = frozenset({
    "http", "urllib", "requests", "httpx", "aiohttp", "ftplib", "smtplib", "xmlrpc",
})


class BareMetalPermissionsReceiptsAndCrashRollbackContractTests(unittest.TestCase):
    def test_spdx_headers_and_zero_network_imports(self) -> None:
        targets = [
            PROTO_DIR / "app_permissions.py",
            PROTO_DIR / "app_receipts.py",
            PROTO_DIR / "crash_rollback.py",
            Path(__file__).resolve(),
        ]
        for path in targets:
            src = path.read_text(encoding="utf-8")
            head = "\n".join(src.splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 in {path.name}")
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS, path.name)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS, path.name)

    def test_app_permissions_readonly_dir_fat32_fchmod_corrupt_json_and_scrubbed_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Truncated / corrupt JSON fails closed
            bad = Path(td) / "corrupt.json"
            bad.write_bytes(b'{"schema": "wcos-app-permissions-v1"')
            with self.assertRaises(ValueError):
                app_permissions.load_store(bad)

            # FAT32 fchmod EPERM tolerance succeeds cleanly
            store_ok = Path(td) / "perms.json"
            doc = app_permissions.empty_store(timestamp_unix=1700000000)
            app_permissions.register_app(doc, "notepad", display_name="Notepad", timestamp_unix=1700000000)
            with mock.patch.object(
                app_permissions.os,
                "fchmod",
                side_effect=PermissionError(errno.EPERM, "Operation not permitted"),
            ):
                app_permissions.save_store_atomic(store_ok, doc)
            reloaded = app_permissions.load_store(store_ok)
            self.assertIn("notepad", reloaded["apps"])

            # 0o555 read-only state dir fails closed with zero .tmp residue
            ro_dir = Path(td) / "ro_perms"
            ro_dir.mkdir(mode=0o700)
            os.chmod(ro_dir, 0o555)
            try:
                if os.geteuid() != 0:
                    with self.assertRaises(OSError):
                        app_permissions.save_store_atomic(ro_dir / "perms.json", doc)
                    self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            # User-path PII scrubbing on CLI stderr
            buf_err = io.StringIO()
            with redirect_stderr(buf_err):
                rc = app_permissions.main(["--store", "/run/media/alice42/../perms.json", "validate"])
            self.assertEqual(rc, 2)
            self.assertNotIn("alice42", buf_err.getvalue())

    def test_app_receipts_readonly_dir_fat32_fchmod_corrupt_jsonl_and_scrubbed_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Corrupt / truncated JSONL lines are skipped fail-closed while valid lines survive
            rpath = Path(td) / "receipts.jsonl"
            rpath.write_bytes(b"{truncated\nnot-json\n")
            self.assertEqual(app_receipts.query_receipts(rpath), [])

            # FAT32 fchmod EOPNOTSUPP tolerance succeeds cleanly
            rec = app_receipts.build_receipt(
                app_id="7zip",
                app_name="7-Zip",
                event_type=sorted(app_receipts.EVENT_TYPES)[0],
                resource="/home/tester/doc.txt",
                outcome=sorted(app_receipts.VALID_OUTCOMES)[0],
                summary="opened archive",
                timestamp_unix=1700000001,
            )
            with mock.patch.object(
                app_receipts.os,
                "fchmod",
                side_effect=OSError(errno.EOPNOTSUPP, "Operation not supported"),
            ):
                app_receipts.append_receipt(rpath, rec)
            rows = app_receipts.query_receipts(rpath)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["app_id"], "7zip")

            # 0o555 read-only receipt dir fails closed with zero .tmp residue
            ro_dir = Path(td) / "ro_receipts"
            ro_dir.mkdir(mode=0o700)
            os.chmod(ro_dir, 0o555)
            try:
                if os.geteuid() != 0:
                    with self.assertRaises(OSError):
                        app_receipts.append_receipt(ro_dir / "receipts.jsonl", rec)
                    self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            # User-path PII scrubbing on CLI stderr
            buf_err = io.StringIO()
            with redirect_stderr(buf_err):
                rc = app_receipts.main(["--path", "/run/media/bob77/../receipts.jsonl", "query"])
            self.assertEqual(rc, 2)
            self.assertNotIn("bob77", buf_err.getvalue())

    def test_crash_rollback_readonly_dir_fat32_fchmod_corrupt_json_and_scrubbed_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Corrupt / truncated crash_guard.json degrades cleanly to safe None
            bad_state = Path(td) / "crash_guard.json"
            bad_state.write_bytes(b'{"schema": "wcos.crash_rollback.state.v1"')
            self.assertIsNone(crash_rollback._read_json_nofollow(str(bad_state)))

            # FAT32 fchmod EPERM tolerance succeeds cleanly
            state_ok = Path(td) / "guard_ok.json"
            sample = {
                "schema": crash_rollback.SCHEMA_VERSION,
                "tracked_slot": "A",
                "tracked_sequence": 2,
                "crash_count": 1,
                "crash_timestamps": [1700000000],
                "stabilized_slot": None,
                "stabilized_sequence": None,
                "last_rollback": None,
            }
            with mock.patch.object(
                crash_rollback.os,
                "fchmod",
                side_effect=PermissionError(errno.EPERM, "Operation not permitted"),
            ):
                crash_rollback._write_json_atomic(str(state_ok), sample)
            loaded = crash_rollback._read_json_nofollow(str(state_ok))
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(loaded["crash_count"], 1)

            # 0o555 read-only state dir fails closed with zero .tmp residue
            ro_dir = Path(td) / "ro_guard"
            ro_dir.mkdir(mode=0o700)
            os.chmod(ro_dir, 0o555)
            try:
                if os.geteuid() != 0:
                    with self.assertRaises(OSError):
                        crash_rollback._write_json_atomic(str(ro_dir / "crash_guard.json"), sample)
                    self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            # User-path PII scrubbing on CLI stderr
            keys_dir = Path(td) / "keys"
            keys_dir.mkdir(mode=0o700)
            buf_err = io.StringIO()
            with redirect_stderr(buf_err):
                rc = crash_rollback.main(["status", "--store", "/run/media/carol88/../store", "--keys-dir", str(keys_dir)])
            self.assertEqual(rc, 2)
            self.assertNotIn("carol88", buf_err.getvalue())


if __name__ == "__main__":
    unittest.main()
