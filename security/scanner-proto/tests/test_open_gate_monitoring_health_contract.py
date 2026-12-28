#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for optional monitoring health, using synthetic fanotify events."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import errno
import json
import os
import stat
import struct
import subprocess
import sys
import tempfile
import time
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
SP = Path(__file__).resolve().parents[1]


def load(name: str):
    spec = importlib.util.spec_from_file_location("wcos_test_" + name, SP / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


og = load("wcos_open_gate")
sc = load("security_center_status")
PID = 4201


class OpenGateMonitoringHealthContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-gate-events-")
        self.addCleanup(td.cleanup)
        self.base = Path(td.name).resolve()
        self.proc = self.base / "proc"
        (self.proc / "self" / "fdinfo").mkdir(parents=True)
        (self.proc / "self" / "fd").mkdir(parents=True)
        self.pdir = self.proc / str(PID)
        self.pdir.mkdir()
        self.write_stat(100)
        (self.pdir / "status").write_text(f"Name:\tsample\nPid:\t{PID}\nUid:\t1000\t1000\t1000\t1000\n")
        (self.pdir / "cgroup").write_text("0::/wcos.slice/app-example.scope\n")
        (self.pdir / "exe").symlink_to("/opt/example/app")
        self.data = self.base / "document.txt"
        self.data.write_bytes(b"synthetic document")
        self.exe = self.base / "program.bin"
        self.exe.write_bytes(b"MZ" + b"\0" * 64)
        self.out = self.base / "events.jsonl"
        os.chmod(self.base, 0o700)
        self.health = self.base / "health.json"
        self.responses = []
        self.err = io.StringIO()
        redirect = contextlib.redirect_stderr(self.err)
        redirect.__enter__()
        self.addCleanup(redirect.__exit__, None, None, None)

    def write_stat(self, start):
        fields = ["S", "77"] + ["0"] * 17 + [str(start)] + ["0"] * 5
        (self.pdir / "stat").write_text(f"{PID} (sample ) process) " + " ".join(fields) + "\n")

    def gate(self, enabled=True, worker=False, **kw):
        r, w = os.pipe()
        os.set_blocking(r, False)
        cfg = og.GateConfig(
            enabled=True,
            mark_paths=(),
            broker_socket=str(self.base / "missing-broker"),
            system_root="",
            events_out=str(self.out) if enabled else "",
            **kw,
        )
        g = og.OpenGate(
            cfg, r, proc_root=str(self.proc),
            write_response_fn=lambda _fd, payload: self.responses.append(struct.unpack("=iI", payload)[1]),
            events_worker=worker,
        )
        closed = [False]

        def close():
            if not closed[0]:
                closed[0] = True
                g.close()
                os.close(r)
                os.close(w)

        self.addCleanup(close)
        g._test_close = close
        g._test_write = w
        return g

    def send(self, g, mask=None, path=None, pid=PID, pidfd=False, reported=None):
        if mask is None:
            mask = og.FAN_CLOSE_WRITE
        fd = os.open(path or self.data, os.O_RDONLY)
        link = self.proc / "self" / "fd" / str(fd)
        if link.is_symlink():
            link.unlink()
        link.symlink_to(path or self.data)
        pfd = og.FAN_NOPIDFD
        if pidfd:
            pfd = os.open(self.data, os.O_RDONLY)
            (self.proc / "self" / "fdinfo" / str(pfd)).write_text(
                f"Pid:\t{pid if reported is None else reported}\n")
        ev = og.FanEvent(mask, fd, pid, pfd)
        g._handle_event(ev)
        for item in (fd, pfd):
            if item >= 0:
                with self.assertRaises(OSError):
                    os.fstat(item)

    def rows(self):
        if not self.out.exists():
            return []
        return [json.loads(line) for line in self.out.read_text(encoding="utf-8").splitlines()]

    def run_cli(self, script, *args):
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env.update(HOME="/nonexistent", PYTHONDONTWRITEBYTECODE="1")
        return subprocess.run(
            [sys.executable, "-B", "-W", "error::ResourceWarning", str(SP / script), *args],
            cwd=self.base, env=env, capture_output=True, text=True, timeout=30, check=False,
        )


    def health_doc(self):
        return og._decode_monitoring_health(self.health.read_bytes())[1]

    def wait_health(self, predicate):
        deadline = time.monotonic() + 5
        last = None
        while time.monotonic() < deadline:
            last = sc.summarize_monitoring_health(str(self.health))
            if predicate(last):
                return last
            time.sleep(0.01)
        self.fail(f"health record did not reach expected state: {last}")

    def status(self, *extra):
        result = self.run_cli("security_center_status.py", *extra)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_disabled_by_default(self):
        self.assertEqual(og.GateConfig.parse(b"{}").events_health, "")
        g = self.gate(worker=True)
        self.assertIsNone(g.event_output._health)
        g._handle_event(og.FanEvent(og.FAN_Q_OVERFLOW, -1, 0))
        g._test_close()
        self.assertFalse(self.health.exists())
        self.assertNotIn("monitoring", sc.build_status())
        config = self.base / "gate.json"
        config.write_text(json.dumps({"enabled": False, "events_out": str(self.out),
                                      "events_health": str(self.health)}))
        result = self.run_cli("wcos_open_gate.py", "run", "--config", str(config))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.health.exists())

    def test_final_drop_is_visible_before_shutdown(self):
        cfg = og.GateConfig.parse(json.dumps({
            "events_out": str(self.out), "events_health": str(self.health)}).encode())
        self.assertEqual(cfg.events_health, str(self.health))
        g = self.gate(worker=True, events_health=str(self.health))
        self.assertEqual(stat.S_IMODE(self.health.stat().st_mode), 0o600)
        self.send(g)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not self.rows():
            time.sleep(0.01)
        self.assertEqual(len(self.rows()), 1)
        healthy = self.status("--monitoring-health", str(self.health))
        self.assertEqual(healthy["monitoring"]["status"], "ok")

        g._handle_event(og.FanEvent(og.FAN_Q_OVERFLOW, -1, 0))
        self.wait_health(lambda h: h["dropped_events"] == 1)
        self.send(g, pid=9999)
        self.wait_health(lambda h: h["dropped_events"] == 2)
        self.assertEqual(len(self.rows()), 1)
        self.assertFalse(g.event_output._closed)
        status = self.status("--monitoring-health", str(self.health))
        self.assertEqual(status["overall"], "degraded")
        self.assertIn("monitoring_events_dropped", status["reasons"])
        self.assertEqual(status["monitoring"]["dropped_events"], 2)
        self.assertEqual(status["monitoring"]["state"], "running")
        self.assertNotIn(str(self.base), self.health.read_text())
        self.assertNotIn(str(self.base), json.dumps(status["monitoring"]))

        desktop = self.base / "desktop.json"
        result = self.run_cli("security_center_status.py", "--monitoring-health", str(self.health),
                              "--output", str(desktop))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(desktop.read_text())["monitoring"], status["monitoring"])
        before = self.health.read_bytes()
        result = self.run_cli("security_center_status.py", "--monitoring-health", str(self.health),
                              "--output", str(self.health))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.health.read_bytes(), before)
        g._test_close()
        self.assertEqual(self.health_doc()["state"], "stopped")
        self.assertEqual(self.health_doc()["dropped_events"], 2)

    def test_full_event_file_and_restart_preserve_counts(self):
        g = self.gate(worker=True, events_health=str(self.health))
        with self.out.open("r+b") as f:
            f.truncate(og.EVENT_MAX_FILE)
        self.send(g)
        self.wait_health(lambda h: h["output_failures"] == 1)
        self.send(g)
        health = self.wait_health(lambda h: h["output_failures"] == 2)
        self.assertEqual(health["dropped_events"], 2)
        self.assertEqual(health["last_output_failure"], "output_full")
        self.assertEqual(self.out.stat().st_size, og.EVENT_MAX_FILE)
        self.assertEqual(self.health.stat().st_size, 2048)
        g._test_close()

        g2 = self.gate(worker=True, events_health=str(self.health))
        self.assertEqual(self.health_doc()["dropped_events"], 2)
        self.send(g2)
        self.wait_health(lambda h: h["dropped_events"] == 3)
        status = sc.build_status(monitoring_health_path=str(self.health))
        self.assertIn("monitoring_output_failed", status["reasons"])

    def test_write_errors_and_unavailable_output(self):
        g = self.gate(events_health=str(self.health))
        original = os.write

        def fail(fd, data):
            if fd == g.event_output._fd:
                raise OSError(errno.EIO, "synthetic failure " + str(self.out))
            return original(fd, data)

        self.send(g)
        with mock.patch.object(og.os, "write", side_effect=fail):
            g.event_output.flush()
        health = self.wait_health(lambda h: h["output_failures"] == 1)
        self.assertEqual(health["last_output_failure"], "write_failed")
        self.assertNotIn(str(self.out), self.health.read_text())
        g._test_close()

        other = self.base / "other-health.json"
        g2 = self.gate(events_health=str(other))
        g2._test_close()
        other.unlink()
        cfg = og.GateConfig(events_out=str(self.out), events_health=str(other))
        output = og.GateEventOutput(cfg, deferred=True, start_worker=False)
        self.addCleanup(output.close)
        health = sc.summarize_monitoring_health(str(other))
        self.assertEqual(health["status"], "degraded")
        self.assertEqual(health["last_output_failure"], "output_unavailable")
        self.assertEqual(health["output_failures"], 1)

    def test_blocked_health_write_does_not_change_decisions(self):
        g = self.gate(worker=True, events_health=str(self.health))
        entered = threading.Event()
        release = threading.Event()
        health = g.event_output._health
        original = health._publish

        def slow(*args, **kwargs):
            entered.set()
            release.wait(timeout=10)
            return original(*args, **kwargs)

        health._publish = slow
        try:
            g._handle_event(og.FanEvent(og.FAN_Q_OVERFLOW, -1, 0))
            self.assertTrue(entered.wait(timeout=5))
            self.send(g, og.FAN_OPEN_PERM, self.data)
            self.send(g, og.FAN_OPEN_PERM, self.exe)
            self.send(g, og.FAN_OPEN_PERM | og.FAN_CLOSE_WRITE, self.exe)
            self.assertEqual(self.responses, [og.FAN_ALLOW, og.FAN_DENY, og.FAN_DENY])
        finally:
            release.set()
        self.wait_health(lambda h: h["dropped_events"] == 1)

    def test_health_write_failure_retries(self):
        g = self.gate(worker=True, events_health=str(self.health))
        fd = g.event_output._health._fd
        original = os.pwrite
        failed = threading.Event()

        def fail(target, data, offset):
            if target == fd:
                failed.set()
                raise OSError(errno.ENOSPC, "synthetic full disk")
            return original(target, data, offset)

        with mock.patch.object(og.os, "pwrite", side_effect=fail):
            g._handle_event(og.FanEvent(og.FAN_Q_OVERFLOW, -1, 0))
            self.assertTrue(failed.wait(timeout=5))
            self.send(g, og.FAN_OPEN_PERM, self.exe)
            self.assertEqual(self.responses, [og.FAN_DENY])
        self.wait_health(lambda h: h["dropped_events"] == 1)
        warnings = [line for line in self.err.getvalue().splitlines() if "monitoring health" in line]
        self.assertTrue(warnings)
        self.assertNotIn(str(self.base), "\n".join(warnings))

    def test_unsafe_files_and_fail_closed(self):
        target = self.base / "target"
        target.write_bytes(b"unchanged")
        os.chmod(target, 0o600)
        link = self.base / "link"
        link.symlink_to(target)
        public = self.base / "public"
        public.write_bytes(b"")
        os.chmod(public, 0o644)
        hard = self.base / "hard"
        os.link(target, hard)

        for path in (link, public, hard, self.out, Path("relative-health")):
            with self.subTest(path=path.name):
                g = self.gate(events_health=str(path))
                self.assertIsNone(g.event_output._health)
                self.send(g, og.FAN_OPEN_PERM, self.exe)
                self.assertEqual(self.responses[-1], og.FAN_DENY)
                g._test_close()
        self.assertEqual(target.read_bytes(), b"unchanged")
        self.assertEqual(public.read_bytes(), b"")

        g = self.gate(events_health=str(self.health))
        cfg = og.GateConfig(events_out=str(self.base / "second.jsonl"), events_health=str(self.health))
        second = og.GateEventOutput(cfg, start_worker=False)
        try:
            self.assertIsNone(second._health)
        finally:
            second.close()

        os.chmod(self.health, 0o644)
        self.assertEqual(sc.summarize_monitoring_health(str(self.health))["reasons"],
                         ["monitoring_health_not_private"])
        os.chmod(self.health, 0o600)
        for path in (self.base / "missing", link, public):
            status = sc.build_status(monitoring_health_path=str(path))
            self.assertEqual(status["overall"], "degraded")
            self.assertEqual(status["monitoring"]["status"], "degraded")
            self.assertNotIn(str(self.base), json.dumps(status["monitoring"]))

    def test_interrupted_update_uses_previous_copy(self):
        g = self.gate(events_health=str(self.health))
        g._handle_event(og.FanEvent(og.FAN_Q_OVERFLOW, -1, 0))
        self.wait_health(lambda h: h["dropped_events"] == 1)
        g._test_close()
        raw = bytearray(self.health.read_bytes())
        active, _ = og._decode_monitoring_health(bytes(raw))
        inactive = 1 - active
        raw[inactive * 1024] = ord("!")
        self.health.write_bytes(raw)
        self.assertEqual(sc.summarize_monitoring_health(str(self.health))["dropped_events"], 1)

        self.health.write_bytes(b"x" * 2048)
        status = sc.build_status(monitoring_health_path=str(self.health))
        self.assertIn("monitoring_health_malformed", status["reasons"])
        g2 = self.gate(events_health=str(self.health))
        self.assertIsNone(g2.event_output._health)
        self.assertEqual(self.health.read_bytes(), b"x" * 2048)

    def test_inherited_marked_filesystem_skips_health(self):
        r, w = os.pipe()
        os.set_blocking(r, False)
        cfg = og.GateConfig(enabled=True, mark_paths=(), broker_socket=str(self.base / "missing"),
                            system_root="", events_out=str(self.out), events_health=str(self.health))
        g = og.OpenGate(cfg, r, proc_root=str(self.proc), events_worker=False,
                        defer_events_health_open=True)
        try:
            self.assertIsNone(g.event_output._health)
            self.assertFalse(self.health.exists())
            self.send(g)
            g.event_output.flush()
            self.assertEqual(len(self.rows()), 1)
        finally:
            g.close()
            os.close(r)
            os.close(w)

    def test_cli_option(self):
        args = og.build_arg_parser().parse_args(["run", "--events-health", str(self.health)])
        self.assertEqual(args.events_health, str(self.health))
        self.assertIsNone(og.build_arg_parser().parse_args(["run"]).events_health)
        with mock.patch.object(og, "fanotify_init", side_effect=OSError("synthetic stop")):
            result = og.main(["run", "--enable", "--config", self._config(),
                              "--events-health", str(self.out)])
        self.assertEqual(result, 2)
        self.assertIn("invalid monitoring health settings", self.err.getvalue())

    def _config(self):
        config = self.base / "gate.json"
        config.write_text(json.dumps({"enabled": True, "events_out": str(self.out)}))
        return str(config)


if __name__ == "__main__":
    unittest.main()
