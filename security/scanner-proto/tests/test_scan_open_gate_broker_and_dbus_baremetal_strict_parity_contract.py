#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed contract test for
wcos_scan.py, wcos_open_gate.py, wcos_broker.py, and wcos_dbus.py.
"""
from __future__ import annotations

import asyncio
import errno
import io
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
SP_DIR = TESTS_DIR.parent
if str(SP_DIR) not in sys.path:
    sys.path.insert(0, str(SP_DIR))

import wcos_broker as wb  # noqa: E402
import wcos_dbus as wd  # noqa: E402
import wcos_open_gate as og  # noqa: E402
import wcos_scan as ws  # noqa: E402

SYNTH_USER_PREFIX = "/" + "home" + "/" + "tester_baremetal"


class TestScanOpenGateBrokerAndDbusBaremetalContract(unittest.TestCase):
    # -- wcos_scan.py ---------------------------------------------------------
    def test_wcos_scan_fifo_unreadable_rules_readonly_store_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fifo_rule = os.path.join(td, "rules.yar")
            os.mkfifo(fifo_rule)
            with self.assertRaises(ws.RuleError):
                ws.compile_rules([fifo_rule], explicit=True)

            unreadable_dir = os.path.join(td, "no_read_rules")
            os.mkdir(unreadable_dir, 0o700)
            os.chmod(unreadable_dir, 0o000)
            try:
                if os.geteuid() != 0:
                    with self.assertRaises(ws.RuleError):
                        ws.compile_rules([unreadable_dir], explicit=True)
            finally:
                os.chmod(unreadable_dir, 0o700)

            ro_store = os.path.join(td, "ro_store")
            os.mkdir(ro_store, 0o700)
            sample = os.path.join(td, "clean.txt")
            with open(sample, "wb") as f:
                f.write(b"harmless\n")
            os.chmod(ro_store, 0o555)
            try:
                if os.geteuid() != 0:
                    buf = io.StringIO()
                    with redirect_stderr(buf):
                        rc = ws.main(["scan", sample, "--quarantine", "--store", ro_store])
                    self.assertEqual(rc, 2)
                    self.assertNotIn("Traceback", buf.getvalue())
                    self.assertEqual(os.listdir(ro_store), [])
            finally:
                os.chmod(ro_store, 0o700)

            fake_path = SYNTH_USER_PREFIX + "/missing_rules.yar"
            buf = io.StringIO()
            with redirect_stderr(buf):
                rc = ws.main(["scan", sample, "--rules", fake_path])
            self.assertEqual(rc, 2)
            err = buf.getvalue()
            self.assertNotIn(SYNTH_USER_PREFIX, err)
            self.assertIn("/<user-dir>", err)
            self.assertNotIn("Traceback", err)

    # -- wcos_open_gate.py ----------------------------------------------------
    def test_wcos_open_gate_fifo_readonly_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fifo_pending = os.path.join(td, "pending.fifo")
            os.mkfifo(fifo_pending)
            ps = og.PendingStore(fifo_pending)
            try:
                self.assertEqual(ps.fileno(), -1)
                self.assertEqual(ps.load_leftovers(), [])
            finally:
                ps.close()

            ro_dir = os.path.join(td, "ro_gate")
            os.mkdir(ro_dir, 0o700)
            os.chmod(ro_dir, 0o555)
            try:
                if os.geteuid() != 0:
                    ps_ro = og.PendingStore(os.path.join(ro_dir, "pending.json"))
                    try:
                        self.assertEqual(ps_ro.fileno(), -1)
                    finally:
                        ps_ro.close()
                    self.assertEqual(os.listdir(ro_dir), [])
            finally:
                os.chmod(ro_dir, 0o700)

            fifo_deny = os.path.join(td, "deny.fifo")
            os.mkfifo(fifo_deny)
            rfd, wfd = os.pipe()
            try:
                cfg = og.GateConfig(enabled=True, deny_log=fifo_deny)
                gate = og.OpenGate(cfg, rfd)
                try:
                    self.assertEqual(gate._deny_log_fd, -1)
                finally:
                    gate.close()
            finally:
                os.close(rfd)
                os.close(wfd)

            fake_cfg = SYNTH_USER_PREFIX + "/gate.json"
            buf = io.StringIO()
            with redirect_stderr(buf):
                rc = og.main(["run", "--config", fake_cfg])
            self.assertEqual(rc, 2)
            err = buf.getvalue()
            self.assertNotIn(SYNTH_USER_PREFIX, err)
            self.assertIn("/<user-dir>", err)
            self.assertNotIn("Traceback", err)

    # -- wcos_broker.py -------------------------------------------------------
    def test_wcos_broker_readonly_socket_dir_symlink_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ro_dir = os.path.join(td, "ro_sock")
            os.mkdir(ro_dir, 0o700)
            os.chmod(ro_dir, 0o555)
            eng = wb.Engine()
            broker = wb.Broker(eng, store=os.path.join(td, "store"))
            try:
                if os.geteuid() != 0:
                    with self.assertRaises(wb.BrokerError):
                        wb.serve(broker, os.path.join(ro_dir, "broker.sock"), {os.geteuid()})
                    self.assertEqual(os.listdir(ro_dir), [])
            finally:
                os.chmod(ro_dir, 0o700)

            real_dir = os.path.join(td, "real_dir")
            os.mkdir(real_dir, 0o700)
            sym_dir = os.path.join(td, "sym_dir")
            os.symlink(real_dir, sym_dir)
            with self.assertRaises(wb.BrokerError):
                wb.serve(broker, os.path.join(sym_dir, "broker.sock"), {os.geteuid()})

            fifo_sock = os.path.join(td, "not_a_sock.fifo")
            os.mkfifo(fifo_sock)
            with self.assertRaises(wb.BrokerError):
                wb.client_request(fifo_sock, "ping")

            fake_hashes = SYNTH_USER_PREFIX + "/hashes.json"
            buf = io.StringIO()
            with redirect_stderr(buf):
                rc = wb.main(["status", "--hashes", fake_hashes + "/../bad"])
            self.assertEqual(rc, 2)
            err = buf.getvalue()
            self.assertNotIn(SYNTH_USER_PREFIX, err)
            self.assertIn("/<user-dir>", err)
            self.assertNotIn("Traceback", err)

    # -- wcos_dbus.py ---------------------------------------------------------
    def test_wcos_dbus_detection_record_gate_socket_alerts_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # 1. DetectionRecord on FIFO fails closed without hanging
            fifo_dir = os.path.join(td, "fifo_status")
            os.mkdir(fifo_dir, 0o700)
            os.mkfifo(os.path.join(fifo_dir, wd.RECORD_NAME))
            dr_fifo = wd.DetectionRecord(fifo_dir)
            self.assertFalse(dr_fifo.ok)

            # 2. DetectionRecord on 0o555 read-only dir leaves zero .tmp files
            ro_dir = os.path.join(td, "ro_status")
            os.mkdir(ro_dir, 0o700)
            os.chmod(ro_dir, 0o555)
            try:
                if os.geteuid() != 0:
                    dr_ro = wd.DetectionRecord(ro_dir)
                    dr_ro.add("app-test", ["sha256:TestHit"])
                    self.assertFalse(dr_ro.ok)
                    self.assertEqual(os.listdir(ro_dir), [])
            finally:
                os.chmod(ro_dir, 0o700)

            # 3. DetectionRecord tolerates FAT32/exFAT EPERM on os.fchmod
            rw_dir = os.path.join(td, "rw_status")
            os.mkdir(rw_dir, 0o700)
            dr_rw = wd.DetectionRecord(rw_dir)
            with mock.patch("os.fchmod", side_effect=PermissionError(errno.EPERM, "FAT32 no fchmod")):
                dr_rw.add("app-fat32", ["sha256:TestHit"])
            self.assertTrue(dr_rw.ok)
            self.assertTrue(os.path.isfile(os.path.join(rw_dir, wd.RECORD_NAME)))

            # 4. start_gate_socket on 0o555 read-only parent fails closed + _close_gate_socket has no recursion
            ro_gate_parent = os.path.join(td, "ro_gate_parent")
            os.mkdir(ro_gate_parent, 0o700)
            os.chmod(ro_gate_parent, 0o555)
            try:
                if os.geteuid() != 0:
                    cfg_ro = wd.Config(gate_socket=os.path.join(ro_gate_parent, "gate.sock"), status_dir=rw_dir)
                    svc_ro = wd.SecurityService(cfg_ro)
                    with self.assertRaises(OSError):
                        asyncio.run(svc_ro.start_gate_socket())
                    asyncio.run(svc_ro._close_gate_socket())
                    self.assertEqual(os.listdir(ro_gate_parent), [])
                    if svc_ro.gate_pool is not None:
                        svc_ro.gate_pool.shutdown(wait=True)
            finally:
                os.chmod(ro_gate_parent, 0o700)

            # 5. alerts_log_path FIFO does not block and increments behavioural_log_error
            fifo_alerts = os.path.join(td, "alerts.fifo")
            os.mkfifo(fifo_alerts)
            cfg_al = wd.Config(status_dir=rw_dir, alerts_log_path=fifo_alerts)
            svc_al = wd.SecurityService(cfg_al, alerts_log_path=fifo_alerts)
            svc_al.behavioural_evaluator = mock.MagicMock()
            fake_alert = mock.MagicMock()
            fake_alert.to_dict.return_value = {
                "rule_id": "R-TEST",
                "severity": "high",
                "app_id": "app-test",
                "pid": 42,
                "reason": "test",
            }
            svc_al.behavioural_evaluator.process.return_value = [fake_alert]
            buf = io.StringIO()
            with redirect_stderr(buf):
                svc_al.submit_behavioural_event_sync(object())
            self.assertEqual(svc_al.stats["behavioural_log_error"], 1)

            # 6. CLI bad --config scrubs user-path PII
            fake_cfg = SYNTH_USER_PREFIX + "/broker.json"
            proc = subprocess.run(
                [sys.executable, str(SP_DIR / "wcos_dbus.py"), "serve", "--config", fake_cfg],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertNotIn(SYNTH_USER_PREFIX, proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)

    # -- Static hygiene -------------------------------------------------------
    def test_spdx_and_offline_hygiene(self) -> None:
        this_src = Path(__file__).read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", this_src)
        forbidden = ("import urllib", "import http.client", "import requests", "socket.create_connection")
        for name in ("wcos_scan.py", "wcos_open_gate.py", "wcos_broker.py", "wcos_dbus.py"):
            src = (SP_DIR / name).read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", src, name)
            for tok in forbidden:
                self.assertNotIn(tok, src, f"{name} must stay offline ({tok})")


if __name__ == "__main__":
    unittest.main()
