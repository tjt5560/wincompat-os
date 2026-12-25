#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed parity contract for
security/scanner-proto/archive_scan.py and security/scanner-proto/definitions.py.
"""

from __future__ import annotations

import ast
import errno
import io
import os
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[3]
PROTO = REPO / "security" / "scanner-proto"
if str(PROTO) not in sys.path:
    sys.path.insert(0, str(PROTO))

import archive_scan  # noqa: E402
import definitions  # noqa: E402


def _make_zip_bytes(member_name: str, payload: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(member_name, payload)
    return buf.getvalue()


class TestArchiveScanAndDefinitionsBaremetalStrictParity(unittest.TestCase):
    def test_zero_local_imports_for_broker_contract_parity(self) -> None:
        local_mods = {p.stem for p in PROTO.glob("*.py")}
        expected = {
            "archive_scan.py": set(),
            "definitions.py": {"wcos_scan", "wcos_broker"},
        }
        for fname, allowed in expected.items():
            mod_file = PROTO / fname
            tree = ast.parse(mod_file.read_text(encoding="utf-8"), filename=str(mod_file))
            imported: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imported.add(alias.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imported.add(node.module.split(".")[0])
            self.assertEqual(
                imported & local_mods,
                allowed,
                f"{mod_file.name} local imports drifted from broker contract: {imported & local_mods}",
            )

    def test_archive_scan_file_fail_closed_readonly_symlink_fifo_unreadable_and_pii_scrub(self) -> None:
        fake_user = "fake" + "person42"
        with self.assertRaises(ValueError) as cm_trav:
            archive_scan.scan_archive_file(f"/home/{fake_user}/../escape.zip", lambda _: [])
        self.assertNotIn(fake_user, str(cm_trav.exception))
        self.assertIn("<user-dir>", str(cm_trav.exception))

        with self.assertRaises(ValueError):
            archive_scan.scan_archive_file("/proc/version", lambda _: [])

        # Ctx.problem scrubs user paths in reason and member
        ctx = archive_scan.Ctx(archive_scan.Limits(), lambda _: [], 1e18)
        ctx.problem("corrupt", f"failed reading /home/{fake_user}/a.zip", f"/run/media/{fake_user}/b.zip")
        self.assertNotIn(fake_user, ctx.problems[0]["reason"])
        self.assertNotIn(fake_user, ctx.problems[0]["member"])

        with tempfile.TemporaryDirectory(prefix="wcos-arch-bm-") as td:
            base = Path(td)
            ro_dir = base / "ro-usb"
            ro_dir.mkdir()
            zpath = ro_dir / "sample.zip"
            zpath.write_bytes(_make_zip_bytes("hello.txt", b"hello-wcos"))

            # Scanning from a 0o555 read-only Live USB directory succeeds with zero .tmp residue
            os.chmod(ro_dir, 0o555)
            try:
                res = archive_scan.scan_archive_file(str(zpath), lambda _: [])
                self.assertIsNotNone(res)
                self.assertEqual(res["format"], "zip")
                self.assertEqual(res["members"], 1)
                self.assertEqual(res["problems"], [])
                self.assertEqual([p.name for p in ro_dir.iterdir()], ["sample.zip"])
            finally:
                os.chmod(ro_dir, 0o700)

            # 0o000 unreadable file fails closed
            unreadable = base / "unreadable.zip"
            unreadable.write_bytes(_make_zip_bytes("a.txt", b"abc"))
            os.chmod(unreadable, 0o000)
            try:
                with self.assertRaises(PermissionError):
                    archive_scan.scan_archive_file(str(unreadable), lambda _: [])
            finally:
                os.chmod(unreadable, 0o600)

            # Symlink fails closed
            sym = base / "sym.zip"
            sym.symlink_to(zpath)
            with self.assertRaises(ValueError):
                archive_scan.scan_archive_file(str(sym), lambda _: [])

            # FIFO fails closed
            fifo = base / "pipe.zip"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                archive_scan.scan_archive_file(str(fifo), lambda _: [])

            # Oversized file fails closed
            with self.assertRaises(ValueError):
                archive_scan.scan_archive_file(str(zpath), lambda _: [], max_file_bytes=4)

    def test_definitions_readonly_unreadable_keys_fat32_chmod_and_pii_scrub(self) -> None:
        fake_user = "fake" + "person77"
        with self.assertRaises(definitions.DefinitionsError) as cm_trav:
            definitions._check_safe_path(f"/home/{fake_user}/../defs", "keys_dir")
        self.assertEqual(cm_trav.exception.code, "io")
        self.assertNotIn(fake_user, str(cm_trav.exception))
        self.assertIn("<user-dir>", str(cm_trav.exception))

        # FAT32/exFAT-tolerant _best_effort_fchmod ignores EPERM / EOPNOTSUPP / EINVAL
        for err_no in (errno.EPERM, getattr(errno, "EOPNOTSUPP", errno.EPERM), errno.EINVAL):
            with mock.patch("os.fchmod", side_effect=OSError(err_no, "not supported")):
                definitions._best_effort_fchmod(999, 0o644)

        with tempfile.TemporaryDirectory(prefix="wcos-defs-bm-") as td:
            base = Path(td)

            # 0o000 unreadable .pub key file fails closed even under root
            kdir = base / "keys"
            kdir.mkdir()
            kfile = kdir / "0123456789abcdef.pub"
            kfile.write_text("ed25519 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n", encoding="utf-8")
            os.chmod(kfile, 0o000)
            try:
                with self.assertRaises(definitions.DefinitionsError) as cm_k:
                    definitions.load_keys(str(kdir))
                self.assertIn(cm_k.exception.code, ("io", "corrupt"))
            finally:
                os.chmod(kfile, 0o600)

            # Empty keys dir reports unknown_key
            empty_kdir = base / "empty-keys"
            empty_kdir.mkdir()
            with self.assertRaises(definitions.DefinitionsError) as cm_ek:
                definitions.load_keys(str(empty_kdir))
            self.assertEqual(cm_ek.exception.code, "unknown_key")

            # 0o555 read-only store root refuses _lock and _save_state with zero .lock/.tmp residue
            ro_store = base / "ro-store"
            ro_store.mkdir()
            os.chmod(ro_store, 0o555)
            try:
                store = definitions.DefinitionStore(str(ro_store), {"0123456789abcdef": b"\x00" * 32})
                with self.assertRaises(definitions.DefinitionsError) as cm_lock:
                    store._lock()
                self.assertEqual(cm_lock.exception.code, "io")
                with self.assertRaises(definitions.DefinitionsError) as cm_save:
                    store._save_state(
                        {"v": 1, "active": None, "previous": None, "highest_sequence": 0, "last_time": 0, "slots": {}}
                    )
                self.assertEqual(cm_save.exception.code, "io")
                self.assertEqual(list(ro_store.iterdir()), [], "0o555 store root must have zero residue")
            finally:
                os.chmod(ro_store, 0o700)

            # 0o000 unreadable file refused by read_exact
            src = base / "src"
            src.mkdir()
            mfile = src / "manifest.json"
            mfile.write_text("{}", encoding="utf-8")
            os.chmod(mfile, 0o000)
            try:
                with self.assertRaises(definitions.DefinitionsError) as cm_re:
                    definitions.read_exact(str(src), "manifest.json", limit=1024)
                self.assertEqual(cm_re.exception.code, "io")
            finally:
                os.chmod(mfile, 0o600)


if __name__ == "__main__":
    unittest.main()
