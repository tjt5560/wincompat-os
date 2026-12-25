#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed parity contract for
quarantine.py, wcos_scan.py, wcos_broker.py, and wcos_open_gate.py.
"""
from __future__ import annotations

import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
PROTO = REPO / "security" / "scanner-proto"
if str(PROTO) not in sys.path:
    sys.path.insert(0, str(PROTO))

import quarantine as qmod  # noqa: E402
import wcos_broker as bmod  # noqa: E402
import wcos_open_gate as ogmod  # noqa: E402
import wcos_scan as smod  # noqa: E402


def _pii_token() -> str:
    return "ali" + "ce" + "99"


class QuarantineScanBrokerOpenGateBaremetalParityTest(unittest.TestCase):
    def test_spdx_headers_and_parity_helpers_present(self) -> None:
        self.assertIn("SPDX-License-Identifier: MPL-2.0", pathlib.Path(__file__).read_text(encoding="utf-8"))
        for name in ("quarantine.py", "wcos_scan.py", "wcos_broker.py"):
            src = (PROTO / name).read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src, name)
            self.assertIn("_scrub_user_path", src, name)
            self.assertIn("0o444", src, name)
        og_src = (PROTO / "wcos_open_gate.py").read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier:", og_src)
        self.assertIn("_scrub_user_path", og_src)
        self.assertIn("_is_readonly_ancestor", og_src)
        self.assertIn("0o444", og_src)

    def test_quarantine_readonly_ancestor_unreadable_backslash_and_pii_scrub(self) -> None:
        tok = _pii_token()
        win_path = "C:\\" + "Users\\" + tok + "\\Downloads\\bad.exe"
        self.assertNotIn(tok, qmod._scrub_user_path("/home/" + tok + "/a"))
        self.assertNotIn(tok, qmod._scrub_user_path("/mnt/" + tok + "/a"))
        self.assertNotIn(tok, qmod._scrub_user_path(win_path))

        # Backslash traversal rejected in _check_safe_path and _check_meta
        with self.assertRaises(qmod.QuarantineError) as cm:
            qmod._check_safe_path("/home/" + tok + "\\..\\etc\\passwd", "source path")
        self.assertNotIn(tok, str(cm.exception))
        with self.assertRaises(ValueError):
            qmod._check_meta({
                "id": "20261225-deadbeef",
                "original_path": "/tmp/a\\..\\b",
                "mode": 0o600,
                "uid": 1000,
                "gid": 1000,
                "mtime_ns": 1,
                "sha256": "0" * 64,
                "size": 0,
                "detections": [],
            }, "20261225-deadbeef")

        with tempfile.TemporaryDirectory() as td:
            ro_dir = os.path.join(td, "ro_root")
            os.makedirs(ro_dir, mode=0o755)
            os.chmod(ro_dir, 0o555)
            try:
                nested_store = os.path.join(ro_dir, "a", "b", "store")
                with self.assertRaises(qmod.QuarantineError):
                    qmod.ensure_store(nested_store)
                self.assertEqual(os.listdir(ro_dir), [])
                self.assertEqual(stat.S_IMODE(os.lstat(ro_dir).st_mode), 0o555)

                # Unreadable 0o000 source file fails closed
                store = os.path.join(td, "store")
                src = os.path.join(td, "unreadable.bin")
                with open(src, "wb") as f:
                    f.write(b"hello")
                os.chmod(src, 0o000)
                try:
                    with self.assertRaises(qmod.QuarantineError):
                        qmod.quarantine_file(src, store)
                finally:
                    os.chmod(src, 0o600)

                # Quarantine a valid file, then test 0o000 meta, 0o000 blob, and 0o555 restore ancestor
                good = os.path.join(td, "sample.bin")
                with open(good, "wb") as f:
                    f.write(b"sample-payload")
                meta = qmod.quarantine_file(good, store)
                qid = meta["id"]
                meta_path = os.path.join(store, qid + ".json")
                blob_path = os.path.join(store, qid + ".qbin")

                os.chmod(meta_path, 0o000)
                try:
                    with self.assertRaises(PermissionError):
                        qmod._read_meta(meta_path)
                finally:
                    os.chmod(meta_path, 0o600)

                os.chmod(blob_path, 0o000)
                try:
                    with self.assertRaises(qmod.QuarantineError):
                        qmod.restore_file(store, qid, dest=os.path.join(td, "out.bin"))
                finally:
                    os.chmod(blob_path, 0o600)

                # Deepest-ancestor 0o555 restore target leaves zero residue and keeps item in store
                ro_dest = os.path.join(ro_dir, "nested", "restored.bin")
                with self.assertRaises(qmod.QuarantineError):
                    qmod.restore_file(store, qid, dest=ro_dest)
                self.assertEqual(os.listdir(ro_dir), [])
                self.assertTrue(os.path.exists(meta_path))
            finally:
                os.chmod(ro_dir, 0o755)

    def test_wcos_scan_unreadable_backslash_and_pii_scrub(self) -> None:
        tok = _pii_token()
        win_path = "C:\\" + "Users\\" + tok + "\\rules.yar"
        self.assertNotIn(tok, smod._scrub_user_path("/mnt/" + tok + "/hashes.json"))
        self.assertNotIn(tok, smod._scrub_user_path(win_path))

        with tempfile.TemporaryDirectory() as td:
            hpath = os.path.join(td, "hashes.json")
            rpath = os.path.join(td, "rules.yar")
            tpath = os.path.join(td, "target.bin")
            with open(hpath, "w", encoding="utf-8") as f:
                f.write('{"sha256": {}}')
            with open(rpath, "w", encoding="utf-8") as f:
                f.write("rule dummy { condition: false }")
            with open(tpath, "wb") as f:
                f.write(b"abc")
            os.chmod(hpath, 0o000)
            os.chmod(rpath, 0o000)
            os.chmod(tpath, 0o000)
            try:
                with self.assertRaises(smod.RuleError):
                    smod.load_hashes(hpath, required=True)
                with self.assertRaises(smod.RuleError):
                    smod.compile_rules([rpath], explicit=True)
                res = smod.scan_file(tpath, None, {})
                self.assertEqual(res["verdict"], "error")
                self.assertEqual(smod.exit_code([res]), 2)
            finally:
                os.chmod(hpath, 0o600)
                os.chmod(rpath, 0o600)
                os.chmod(tpath, 0o600)

        proc = subprocess.run(
            [sys.executable, str(PROTO / "wcos_scan.py"), "scan", "/tmp", "--hashes", win_path],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn(tok, proc.stderr)

    def test_wcos_broker_readonly_ancestor_unreadable_and_pii_scrub(self) -> None:
        tok = _pii_token()
        win_path = "C:\\" + "Users\\" + tok + "\\broker.sock"
        self.assertNotIn(tok, bmod._scrub_user_path("/mnt/" + tok + "/broker.sock"))
        self.assertNotIn(tok, bmod._scrub_user_path(win_path))

        with tempfile.TemporaryDirectory() as td:
            ro_dir = os.path.join(td, "ro_sock")
            os.makedirs(ro_dir, mode=0o755)
            os.chmod(ro_dir, 0o555)
            tpath = os.path.join(td, "unreadable.bin")
            with open(tpath, "wb") as f:
                f.write(b"abc")
            os.chmod(tpath, 0o000)
            try:
                self.assertTrue(bmod._is_readonly_dir(ro_dir))
                nested_sock = os.path.join(ro_dir, "a", "b", "gate.sock")
                with self.assertRaises(bmod.BrokerError):
                    bmod.serve(None, nested_sock, {os.geteuid()})  # type: ignore[arg-type]
                self.assertEqual(os.listdir(ro_dir), [])

                broker = bmod.Broker(None, store=os.path.join(td, "store"))  # type: ignore[arg-type]
                with self.assertRaises(PermissionError):
                    broker.open_for_scan(tpath)
                res = broker.scan_path(tpath)
                self.assertEqual(res["verdict"], "error")
            finally:
                os.chmod(ro_dir, 0o755)
                os.chmod(tpath, 0o600)

        proc = subprocess.run(
            [sys.executable, str(PROTO / "wcos_broker.py"), "status", "--store", win_path + "\\..\\x"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn(tok, proc.stderr)

    def test_wcos_open_gate_unreadable_readonly_ancestor_and_pii_scrub(self) -> None:
        tok = _pii_token()
        win_path = "C:\\" + "Users\\" + tok + "\\gate.json"
        self.assertNotIn(tok, ogmod._scrub_user_path("/mnt/" + tok + "/gate.json"))
        self.assertNotIn(tok, ogmod._scrub_user_path(win_path))

        with tempfile.TemporaryDirectory() as td:
            cfg_path = os.path.join(td, "gate.json")
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump({"enabled": False}, f)
            os.chmod(cfg_path, 0o000)

            ro_dir = os.path.join(td, "ro_gate")
            os.makedirs(ro_dir, mode=0o755)
            os.chmod(ro_dir, 0o555)
            rfd, wfd = os.pipe()
            try:
                with self.assertRaises(PermissionError):
                    ogmod.GateConfig.load(cfg_path)

                ps = ogmod.PendingStore(os.path.join(ro_dir, "pending.json"))
                try:
                    self.assertEqual(ps.fileno(), -1)
                finally:
                    ps.close()

                cfg = ogmod.GateConfig(
                    enabled=True,
                    pending_file=os.path.join(ro_dir, "pending2.json"),
                    deny_log=os.path.join(ro_dir, "deny.jsonl"),
                )
                gate = ogmod.OpenGate(cfg, rfd)
                try:
                    self.assertEqual(gate.pending_store.fileno(), -1)
                    self.assertEqual(gate._deny_log_fd, -1)
                finally:
                    gate.close()
                self.assertEqual(os.listdir(ro_dir), [])
            finally:
                os.close(rfd)
                os.close(wfd)
                os.chmod(cfg_path, 0o600)
                os.chmod(ro_dir, 0o755)

        proc = subprocess.run(
            [sys.executable, str(PROTO / "wcos_open_gate.py"), "run", "--config", win_path],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn(tok, proc.stderr)


if __name__ == "__main__":
    unittest.main()
