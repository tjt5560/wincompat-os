#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed strict-parity contract tests across:
  - security/scanner-proto/wcos_defs.py
  - security/scanner-proto/wcos_update_check.py
  - security/scanner-proto/wcos_update_install.py
  - security/scanner-proto/ab_slot_policy.py

Covers corrupt/truncated def bundles & metadata, 0o555 read-only state/cache/store dirs,
FAT32 fchmod tolerance, symlink/path-traversal rejection, strict offline fail-closed defaults,
non-leaking user-path redaction on CLI errors, and MPL-2.0 SPDX headers.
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

import ab_slot_policy  # noqa: E402
import wcos_defs  # noqa: E402
import wcos_update_check  # noqa: E402
import wcos_update_install  # noqa: E402

FORBIDDEN_NET_IMPORTS = frozenset({
    "http", "urllib", "requests", "httpx", "aiohttp", "ftplib", "smtplib", "xmlrpc",
})


def _valid_ab_state() -> dict:
    return {
        "format": ab_slot_policy.AB_STATE_FORMAT,
        "type": ab_slot_policy.AB_STATE_TYPE,
        "boot_slot": "a",
        "min_security_epoch": 1,
        "slots": {
            "a": {
                "state": "active",
                "security_epoch": 1,
                "image_sha256": "a" * 64,
                "image_version": "0.1.0",
                "tries_left": 0,
                "label": ab_slot_policy.SLOT_METADATA["a"]["label"],
                "uuid": ab_slot_policy.SLOT_METADATA["a"]["uuid"],
            },
            "b": ab_slot_policy._empty_slot("b"),
        },
    }


class BareMetalDefsUpdateAndAbSlotContractTests(unittest.TestCase):
    def test_spdx_headers_and_offline_isolation(self) -> None:
        all_targets = [
            PROTO_DIR / "wcos_defs.py",
            PROTO_DIR / "wcos_update_check.py",
            PROTO_DIR / "wcos_update_install.py",
            PROTO_DIR / "ab_slot_policy.py",
            Path(__file__).resolve(),
        ]
        for path in all_targets:
            src = path.read_text(encoding="utf-8")
            head = "\n".join(src.splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 in {path.name}")

        # wcos_defs, wcos_update_install, ab_slot_policy, and this test must have zero network imports
        for path in (
            PROTO_DIR / "wcos_defs.py",
            PROTO_DIR / "wcos_update_install.py",
            PROTO_DIR / "ab_slot_policy.py",
            Path(__file__).resolve(),
        ):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS, path.name)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS, path.name)

        # wcos_update_check must keep OFFICIAL_SOURCE empty (strict offline default)
        self.assertEqual(wcos_update_check.OFFICIAL_SOURCE, "")

    def test_wcos_defs_corrupt_bundle_symlink_traversal_and_scrubbed_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            keys_dir = Path(td) / "keys"
            keys_dir.mkdir(mode=0o700)
            src_dir = Path(td) / "corrupt_src"
            src_dir.mkdir(mode=0o700)
            (src_dir / "manifest.json").write_bytes(b"{truncated")
            (src_dir / "manifest.sig").write_bytes(b"not-a-sig")

            buf_err = io.StringIO()
            with redirect_stderr(buf_err):
                rc = wcos_defs.main(["verify", "--source", str(src_dir), "--keys", str(keys_dir)])
            self.assertEqual(rc, 2)
            self.assertIn("wcos-defs:", buf_err.getvalue())

            # Traversal and user-path PII scrubbing on stderr
            buf_err = io.StringIO()
            with redirect_stderr(buf_err):
                rc = wcos_defs.main(["verify", "--source", "/run/media/tester42/../evil", "--keys", str(keys_dir)])
            self.assertEqual(rc, 2)
            self.assertNotIn("tester42", buf_err.getvalue())

            # Symlink source rejected
            sym_src = Path(td) / "sym_src"
            sym_src.symlink_to(src_dir)
            buf_err = io.StringIO()
            with redirect_stderr(buf_err):
                rc = wcos_defs.main(["verify", "--source", str(sym_src), "--keys", str(keys_dir)])
            self.assertEqual(rc, 2)
            self.assertIn("invalid_path", buf_err.getvalue())

    def test_wcos_update_check_corrupt_setting_readonly_dir_and_offline_default(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sdir = Path(td) / "setting"
            sdir.mkdir(mode=0o700)
            store = Path(td) / "store"
            store.mkdir(mode=0o700)
            keys = Path(td) / "keys"
            keys.mkdir(mode=0o700)

            # Offline default: empty setting dir + empty OFFICIAL_SOURCE -> no_server_chosen, zero network
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = wcos_update_check.main(["run", "--setting-dir", str(sdir), "--store", str(store), "--keys", str(keys)])
            self.assertEqual(rc, 0, buf_err.getvalue())
            self.assertEqual(json.loads(buf_out.getvalue())["state"], "no_server_chosen")

            # Corrupt/truncated setting.json fails closed
            (sdir / "setting.json").write_bytes(b'{"mode": "automatic"')
            with self.assertRaises(wcos_update_check.CheckError) as ctx:
                wcos_update_check.read_setting(str(sdir))
            self.assertEqual(ctx.exception.code, "setting_unreadable")
            (sdir / "setting.json").unlink()

            # 0o555 read-only setting_dir fails closed on install with CheckError("io") and zero partial files
            ro_sdir = Path(td) / "ro_setting"
            ro_sdir.mkdir(mode=0o700)
            os.chmod(ro_sdir, 0o555)
            try:
                if os.geteuid() != 0:
                    with self.assertRaises(wcos_update_check.CheckError) as ctx:
                        wcos_update_check.request_install(str(ro_sdir))
                    self.assertEqual(ctx.exception.code, "io")
                    self.assertEqual(list(ro_sdir.iterdir()), [])
            finally:
                os.chmod(ro_sdir, 0o700)

            # clear_download on 0o555 dir with ready marker does not raise secondary traceback
            ro_dl = Path(td) / "ro_dl"
            ro_dl.mkdir(mode=0o700)
            (ro_dl / "ready").write_bytes(b"")
            os.chmod(ro_dl, 0o555)
            try:
                wcos_update_check.clear_download(str(ro_dl))
            finally:
                os.chmod(ro_dl, 0o700)

            # User-path scrubbing on traversal error
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = wcos_update_check.main(["settings", "--setting-dir", "/run/media/bob77/../bad"])
            self.assertEqual(rc, 2)
            self.assertNotIn("bob77", buf_out.getvalue())

    def test_wcos_update_install_corrupt_set_symlink_ready_and_scrubbed_errors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dl = Path(td) / "dl"
            dl.mkdir(mode=0o700)
            store = Path(td) / "store"
            store.mkdir(mode=0o700)
            keys = Path(td) / "keys"
            keys.mkdir(mode=0o700)

            # Corrupt/truncated staged bundle fails closed and removes set/
            set_dir = dl / "set"
            set_dir.mkdir(mode=0o700)
            (set_dir / "manifest.json").write_bytes(b"{bad")
            (dl / "ready").write_bytes(b"")
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = wcos_update_install.main(["--download-dir", str(dl), "--store", str(store), "--keys", str(keys)])
            self.assertEqual(rc, 2)
            self.assertFalse(set_dir.exists(), "staged set/ must be cleaned up on failed install")

            # Symlinked ready marker rejected
            (dl / "ready").symlink_to("/etc/hosts")
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = wcos_update_install.main(["--download-dir", str(dl), "--store", str(store), "--keys", str(keys)])
            self.assertEqual(rc, 2)
            self.assertEqual(json.loads(buf_out.getvalue())["code"], "bad_source")

            # User-path scrubbing on traversal error
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = wcos_update_install.main(["--download-dir", "/run/media/carol88/../dl", "--store", str(store), "--keys", str(keys)])
            self.assertEqual(rc, 2)
            self.assertNotIn("carol88", buf_out.getvalue())

    def test_ab_slot_policy_corrupt_state_readonly_out_fat32_fchmod_and_scrubbing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad_state = Path(td) / "corrupt.json"
            bad_state.write_bytes(b'{"format": 1, "format": 1}')
            with self.assertRaises(ab_slot_policy.ABSlotPolicyError) as ctx:
                ab_slot_policy.load_state_file(str(bad_state))
            self.assertEqual(ctx.exception.code, "bad_state")

            # FAT32 fchmod EPERM tolerance succeeds cleanly
            out_ok = Path(td) / "fat32-state.json"
            with mock.patch.object(
                ab_slot_policy.os,
                "fchmod",
                side_effect=PermissionError(errno.EPERM, "Operation not permitted"),
            ):
                ab_slot_policy.save_state_file(str(out_ok), _valid_ab_state())
            loaded = ab_slot_policy.load_state_file(str(out_ok))
            self.assertEqual(loaded["boot_slot"], "a")

            # 0o555 read-only output directory fails closed with ABSlotPolicyError("io") and zero leftover .tmp files
            ro_dir = Path(td) / "ro_out"
            ro_dir.mkdir(mode=0o700)
            os.chmod(ro_dir, 0o555)
            try:
                if os.geteuid() != 0:
                    with self.assertRaises(ab_slot_policy.ABSlotPolicyError) as ctx:
                        ab_slot_policy.save_state_file(str(ro_dir / "state.json"), _valid_ab_state())
                    self.assertEqual(ctx.exception.code, "io")
                    self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            # Symlink state rejected & /run/media/<user> scrubbed from CLI stderr JSON
            buf_err = io.StringIO()
            with redirect_stderr(buf_err):
                rc = ab_slot_policy.main(["validate-state", "--state", "/run/media/dave55/../state.json"])
            self.assertEqual(rc, 2)
            self.assertNotIn("dave55", buf_err.getvalue())
            err_doc = json.loads(buf_err.getvalue())
            self.assertEqual(err_doc["code"], "io")


if __name__ == "__main__":
    unittest.main()
