#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for optional scan receipts written by the real security broker."""
from __future__ import annotations

import asyncio
import contextlib
import io
import importlib.util
import json
import os
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
PROTO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROTO))

try:
    from dbus_next import Message, MessageType, Variant
    from dbus_next.aio import MessageBus
    HAVE_DBUS = shutil.which("dbus-daemon") is not None
except ImportError:
    HAVE_DBUS = False


def eicar() -> bytes:
    return b"".join((b"X5O!P%@AP[4\\PZX54(P^)7CC)7}", b"$EICAR-STANDARD-", b"ANTIVIRUS-TEST-FILE!$H+H*"))


def load(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, PROTO / filename)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class ConfigContract(unittest.TestCase):
    def test_disabled_by_default_and_validated(self):
        wd = load("wcos_dbus", "wcos_dbus.py") if "wcos_dbus" not in sys.modules else sys.modules["wcos_dbus"]
        self.assertEqual(wd.Config().receipts_store, "")
        self.assertEqual(wd.Config(receipts_store="").receipts_store, "")
        for bad in (True, 1, None, "relative.jsonl", "/tmp/../receipts.jsonl", "/proc/receipts", "/tmp/a\x00b"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                wd.Config(receipts_store=bad)
        guest = json.loads((PROTO / "dbus/broker.guest.json").read_text(encoding="utf-8"))
        self.assertFalse(guest.get("receipts_store"))


@unittest.skipUnless(HAVE_DBUS, "dbus-daemon and python3-dbus-next are required")
class BrokerScanReceipts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.wd = sys.modules.get("wcos_dbus") or load("wcos_dbus", "wcos_dbus.py")
        cls.td = tempfile.TemporaryDirectory(prefix="wcos-broker-receipts-")
        cls.addClassCleanup(cls.td.cleanup)
        cls.tmp = Path(cls.td.name).resolve()
        cls.store = cls.tmp / "receipts" / "receipts.jsonl"
        cls.loop = asyncio.new_event_loop()
        cls.thread = threading.Thread(target=cls.loop.run_forever, daemon=True)
        cls.thread.start()
        cls.addClassCleanup(cls.stop_loop)

        conf = cls.tmp / "bus.conf"
        conf.write_text(
            '<busconfig><type>session</type>'
            f'<listen>unix:path={cls.tmp / "bus"}</listen><auth>EXTERNAL</auth>'
            '<policy context="default"><allow send_destination="*" eavesdrop="true"/>'
            '<allow eavesdrop="true"/><allow own="*"/></policy></busconfig>',
            encoding="utf-8",
        )
        cls.daemon = subprocess.Popen(
            ["dbus-daemon", f"--config-file={conf}", "--nofork", "--nopidfile", "--print-address=1"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        cls.addClassCleanup(cls.stop_daemon)
        ready, _, _ = select.select([cls.daemon.stdout], [], [], 10)
        if not ready:
            raise RuntimeError("private bus did not start")
        address = cls.daemon.stdout.readline().decode().strip()

        cls.proc = cls.tmp / "proc"
        (cls.proc / str(os.getpid())).mkdir(parents=True)
        cls.base_cfg = {
            "status_dir": str(cls.tmp / "state"),
            "status_gids": [os.getgid()],
            "max_file_size": 64 * 1024,
            "gate_socket": str(cls.tmp / "gate.sock"),
        }
        (cls.tmp / "state").mkdir(mode=0o700)
        cls.svc = cls.wd.SecurityService(cls.wd.Config(**cls.base_cfg))
        cls.svc.proc_root = str(cls.proc)
        cls.addClassCleanup(lambda: cls.run_async(cls.svc.stop()))
        cls.run_async(cls.svc.start(address=address))

        async def connect():
            return await MessageBus(bus_address=address, negotiate_unix_fd=True).connect()
        cls.client = cls.run_async(connect())
        cls.addClassCleanup(lambda: cls.run_async(cls.wd.close_bus(cls.client)))

        cls.clean = cls.tmp / "private-clean-sample.txt"
        cls.clean.write_bytes(b"harmless synthetic content\n")
        cls.bad = cls.tmp / "private-detected-sample.com"
        cls.bad.write_bytes(eicar())

    @classmethod
    def run_async(cls, coro):
        return asyncio.run_coroutine_threadsafe(coro, cls.loop).result(timeout=30)

    @classmethod
    def stop_daemon(cls):
        if cls.daemon.poll() is None:
            cls.daemon.terminate()
            try:
                cls.daemon.wait(timeout=10)
            except subprocess.TimeoutExpired:
                cls.daemon.kill()
                cls.daemon.wait()
        for stream in (cls.daemon.stdout, cls.daemon.stderr):
            if stream is not None:
                stream.close()

    @classmethod
    def stop_loop(cls):
        async def drain():
            tasks = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        cls.run_async(drain())
        cls.loop.call_soon_threadsafe(cls.loop.stop)
        cls.thread.join(timeout=10)
        cls.loop.close()

    def setUp(self):
        logs = io.StringIO()
        redirect = contextlib.redirect_stderr(logs)
        redirect.__enter__()
        self.addCleanup(redirect.__exit__, None, None, None)
        if self.store.is_symlink() or self.store.is_file():
            self.store.unlink()
        elif self.store.is_dir():
            self.store.rmdir()
        self.set_app("synthetic_editor")
        self.svc.cfg = self.wd.Config(**self.base_cfg, receipts_store=str(self.store))
        self.svc.cache.clear()

    def set_app(self, app):
        (self.proc / str(os.getpid()) / "cgroup").write_text(
            f"0::/wcos.slice/app-{app}.scope\n" if app else "0::/\n", encoding="utf-8")

    def call(self, member, signature="", body=(), fds=()):
        msg = Message(destination=self.wd.NAME, path=self.wd.PATH, interface=self.wd.IFACE,
                      member=member, signature=signature, body=list(body), unix_fds=list(fds))
        async def go():
            return await asyncio.wait_for(self.client.call(msg), 20)
        return self.run_async(go())

    def context(self, **extra):
        data = {
            "app_id": "spoofed-app",
            "exe_path": "/home/synthetic-user/private-caller.exe",
            "purpose": "self-check",
        }
        data.update(extra)
        return {k: Variant("s", v) for k, v in data.items()}

    def scan(self, path, method="Scan"):
        if method == "ScanPath":
            return self.call(method, "sa{sv}", [str(path), {}])
        if method == "ScanBuffer":
            return self.call(method, "aya{sv}", [Path(path).read_bytes(), self.context(content_name="private-content")])
        fd = os.open(path, os.O_RDONLY)
        try:
            return self.call(method, "ha{sv}", [0, self.context()], [fd])
        finally:
            os.close(fd)

    def result(self, rep):
        self.assertEqual(rep.message_type, MessageType.METHOD_RETURN, (rep.error_name, rep.body))
        return {k: v.value for k, v in rep.body[0].items()}

    def rows(self):
        if not self.store.exists():
            return []
        return [json.loads(line) for line in self.store.read_text(encoding="utf-8").splitlines()]

    def test_default_disabled_writes_nothing_and_reload_toggles(self):
        self.svc.cfg = self.wd.Config(**self.base_cfg)
        with mock.patch.object(self.wd, "_load_broker_app_receipts", side_effect=AssertionError("loaded while disabled")):
            previous = self.svc._receipts_module
            self.svc._receipts_module = None
            try:
                self.assertEqual(self.result(self.scan(self.clean))["verdict"], "clean")
            finally:
                self.svc._receipts_module = previous
        self.assertFalse(self.store.exists())

        config = self.tmp / "broker.json"
        self.svc.config_path = str(config)
        try:
            config.write_text(json.dumps(dict(self.base_cfg, receipts_store=str(self.store))), encoding="utf-8")
            self.assertEqual(self.svc.reload_config()[0], "reloaded")
            self.assertEqual(self.result(self.scan(self.clean))["verdict"], "clean")
            self.assertEqual(len(self.rows()), 1)
            config.write_text(json.dumps(self.base_cfg), encoding="utf-8")
            self.assertEqual(self.svc.reload_config()[0], "reloaded")
            self.assertEqual(self.result(self.scan(self.clean))["verdict"], "clean")
            self.assertEqual(len(self.rows()), 1)
        finally:
            self.svc.config_path = None

    def test_all_dbus_scans_record_derived_identity_without_paths(self):
        methods = ("Scan", "ScanPath", "ScanMemfd", "ScanBuffer")
        expected = []
        for method in methods:
            for path, verdict, outcome in ((self.clean, "clean", "clean"), (self.bad, "malicious", "denied")):
                with self.subTest(method=method, verdict=verdict):
                    self.assertEqual(self.result(self.scan(path, method))["verdict"], verdict)
                    expected.append((method, outcome))
        # A cached result is still a caller-initiated scan.
        self.assertTrue(self.result(self.scan(self.clean)).get("cached"))
        expected.append(("Scan", "clean"))
        rows = self.rows()
        self.assertEqual([(r["resource"], r["outcome"]) for r in rows], expected)
        for r in rows:
            self.assertEqual(r["event_type"], "scan_verdict")
            self.assertEqual(r["app_id"], "synthetic_editor")
            self.assertEqual(r["app_name"], "synthetic_editor")
        raw = self.store.read_text(encoding="utf-8")
        for secret in (str(self.tmp), self.clean.name, self.bad.name, "synthetic-user",
                       "private-caller", "private-content", "spoofed-app"):
            self.assertNotIn(secret, raw)

        report = subprocess.run(
            [sys.executable, "-B", str(PROTO / "security_center_status.py"), "--receipts-store", str(self.store),
             "--defs-dir", str(self.tmp / "defs"), "--keys-dir", str(self.tmp / "keys"),
             "--quarantine-dir", str(self.tmp / "quarantine"), "--alerts-log", str(self.tmp / "alerts"),
             "--exclusions-file", str(self.tmp / "exclusions")],
            capture_output=True, text=True, timeout=30,
        )
        doc = json.loads(report.stdout)
        self.assertEqual(doc["app_receipts"]["status"], "ok", report.stdout + report.stderr)
        self.assertEqual(doc["app_receipts"]["total_count"], len(rows))

    def test_unknown_and_sensitive_app_ids_are_redacted(self):
        self.set_app(None)
        self.result(self.scan(self.clean))
        self.set_app("ghp_" + "a" * 20)
        self.result(self.scan(self.clean))
        self.assertEqual([r["app_id"] for r in self.rows()], ["unknown", "unknown"])
        self.assertNotIn("ghp_", self.store.read_text(encoding="utf-8"))

    def test_unscannable_and_failed_scans_are_denied(self):
        rep = self.scan(self.tmp / "missing-private-file", "ScanPath")
        self.assertEqual(self.result(rep)["verdict"], "error")
        rep = self.scan(self.tmp, "ScanPath")
        self.assertEqual(self.result(rep)["verdict"], "skipped")

        rep = self.call("Scan", "ha{sv}", [0, {}], [])
        self.assertEqual(rep.message_type, MessageType.ERROR)

        rep = self.call("ScanBuffer", "aya{sv}", [b"a" * (64 * 1024 + 1), {}])
        self.assertEqual(rep.message_type, MessageType.ERROR)

        engine = self.svc.engine
        with mock.patch.object(engine, "scan_fd", return_value={
            "verdict": "unscannable", "detections": [], "sha256": None, "reason_code": "file_changed",
            "reason": "/home/synthetic-user/private-reason",
        }):
            self.assertEqual(self.result(self.scan(self.clean))["verdict"], "unscannable")
        with mock.patch.object(self.svc, "_scan_path_sync", side_effect=RuntimeError("/home/synthetic-user/private-error")):
            rep = self.scan(self.clean, "ScanPath")
            self.assertEqual(rep.message_type, MessageType.ERROR)
        with mock.patch.object(self.svc, "_scan_path_sync", side_effect=self.wd.ScanError("EngineUnavailable", "unavailable")):
            rep = self.scan(self.clean, "ScanPath")
            self.assertEqual(rep.message_type, MessageType.ERROR)

        self.svc.cfg.broker_uid = os.geteuid() + 1
        rep = self.scan(self.clean)
        self.assertEqual(rep.message_type, MessageType.ERROR)
        self.assertEqual(rep.error_name, self.wd.ERR + "AccessDenied")

        rows = self.rows()
        self.assertEqual(len(rows), 8, rows)
        self.assertTrue(all(r["outcome"] == "denied" for r in rows), rows)
        self.assertTrue(all(r["app_id"] == "synthetic_editor" for r in rows), rows)
        self.assertNotIn("private-", self.store.read_text(encoding="utf-8"))

        for verdict in ({}, {"verdict": "unknown"}, {"verdict": "unscannable"}, {"verdict": "error"},
                        {"verdict": "clean", "allowed": False}, {"verdict": "clean", "reason_code": "engine_error"}):
            self.assertEqual(self.wd._receipt_outcome(verdict)[0], "denied")
        self.assertEqual(self.wd._receipt_outcome({"verdict": "clean", "reason_code": "excluded"})[0], "info")
        self.assertEqual(self.wd._receipt_outcome({"verdict": "clean", "not_inspected": ["zip"]})[0], "info")

    def test_self_checks_and_status_do_not_write_receipts(self):
        before = self.result(self.call("GetStatus"))
        self.assertTrue(self.run_async(self.svc._in_pool(self.svc._self_check_sync)))
        self.assertFalse(self.store.exists())
        self.svc.cfg = self.wd.Config(**self.base_cfg)
        disabled = self.result(self.call("GetStatus"))
        self.assertEqual(before, disabled)
        self.svc.cfg = self.wd.Config(**self.base_cfg, receipts_store=str(self.store))
        self.assertEqual(before, self.result(self.call("GetStatus")))

    def test_write_failures_preserve_verdicts_and_status(self):
        clean = self.result(self.scan(self.clean))
        bad = self.result(self.scan(self.bad))
        failures = self.svc.receipt_write_failures

        def normalized():
            status = self.result(self.call("GetStatus"))
            status.pop("detections_total")
            status["detections"] = [
                {k: v.value for k, v in entry.items() if k != "time"}
                for entry in status["detections"]
            ]
            return status

        enabled = self.svc.cfg.receipts_store
        self.svc.cfg.receipts_store = ""
        try:
            self.result(self.scan(self.clean))
            self.result(self.scan(self.bad))
            status = normalized()
        finally:
            self.svc.cfg.receipts_store = enabled

        def check():
            before = self.result(self.call("GetStatus"))["detections_total"]
            c = self.result(self.scan(self.clean))
            b = self.result(self.scan(self.bad))
            self.assertEqual(c["verdict"], clean["verdict"])
            self.assertEqual(b["verdict"], bad["verdict"])
            self.assertEqual(b["detections"], bad["detections"])
            self.assertEqual(normalized(), status)
            self.assertEqual(self.result(self.call("GetStatus"))["detections_total"], before + 1)

        target = self.tmp / "untouched"
        target.write_text("untouched", encoding="utf-8")
        self.store.unlink()
        self.store.symlink_to(target)
        check()
        self.assertEqual(target.read_text(encoding="utf-8"), "untouched")
        self.store.unlink()

        self.store.write_bytes(b"corrupt\n")
        check()
        self.assertEqual(self.store.read_bytes(), b"corrupt\n")
        self.store.unlink()

        with mock.patch.object(self.svc, "_receipts_module", None), \
             mock.patch.object(self.wd, "_load_broker_app_receipts", side_effect=ImportError("unavailable")):
            check()

        self.svc.cfg.receipts_store = self.svc.record.path
        original = Path(self.svc.record.path).read_bytes() if Path(self.svc.record.path).exists() else None
        self.assertEqual(self.result(self.scan(self.clean))["verdict"], "clean")
        after = Path(self.svc.record.path).read_bytes() if Path(self.svc.record.path).exists() else None
        self.assertEqual(original, after)
        self.assertEqual(self.svc.receipt_write_failures, failures + 7)

    def test_gate_scans_are_recorded(self):
        ipc = self.wd.ipc

        def gate(path):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                conn.settimeout(20)
                conn.connect(self.svc.cfg.gate_socket)
                fd = os.open(path, os.O_RDONLY)
                try:
                    ipc.send_msg(conn, {"v": ipc.PROTO, "op": "scan_fd"}, [fd])
                finally:
                    os.close(fd)
                result, fds = ipc.recv_msg(conn, expect_fds=0)
                for received in fds:
                    os.close(received)
                return result

        self.assertEqual(gate(self.clean)["verdict"], "clean")
        self.assertEqual(gate(self.bad)["verdict"], "malicious")
        self.assertEqual(
            [(r["resource"], r["outcome"], r["app_id"]) for r in self.rows()],
            [("gate-scan", "clean", "synthetic_editor"), ("gate-scan", "denied", "synthetic_editor")],
        )


if __name__ == "__main__":
    unittest.main()
