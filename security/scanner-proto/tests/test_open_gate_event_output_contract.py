#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for optional open-gate event output, using synthetic fanotify events."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import stat
import struct
import subprocess
import sys
import tempfile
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
ec = load("event_consumer")
PID = 4201


class OpenGateEventOutputContract(unittest.TestCase):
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

    def test_disabled_by_default(self):
        cfg = og.GateConfig.parse(b"{}")
        self.assertEqual(cfg.events_out, "")
        g = self.gate(enabled=False)
        self.assertIsNone(g.event_output)
        self.send(g)
        self.send(g, og.FAN_OPEN_PERM, self.exe)
        g._test_close()
        self.assertFalse(self.out.exists())
        self.assertEqual(self.responses, [og.FAN_DENY])
        config = self.base / "gate.json"
        config.write_text(json.dumps({"enabled": False, "events_out": str(self.out)}))
        result = self.run_cli("wcos_open_gate.py", "run", "--config", str(config), "--events-out", str(self.out))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.out.exists())

    def test_kernel_identity_and_consumer(self):
        g = self.gate()
        self.send(g, pidfd=True)
        self.send(g, og.FAN_OPEN_PERM, self.data)
        self.send(g, pid=os.getpid())
        g.event_output.flush()
        rows = self.rows()
        self.assertEqual(len(rows), 1)
        rec = rows[0]
        self.assertEqual(rec["schema"], "wcos.security.event.v1")
        self.assertEqual((rec["source"], rec["kind"]), ("fanotify", "write"))
        self.assertEqual((rec["pid"], rec["ppid"], rec["uid"]), (PID, 77, 1000))
        self.assertEqual(rec["app_id"], "app-example.scope")
        self.assertEqual(rec["exe"], "/opt/example/app")
        self.assertEqual(rec["path"], str(self.data))
        self.assertEqual(rec["ring_drops"], 0)
        self.assertNotIn("bytes_written", rec)
        self.assertEqual(stat.S_IMODE(self.out.stat().st_mode), 0o600)
        (self.pdir / "cgroup").write_text("0::/system.slice/other.service\n")
        self.send(g)
        g._test_close()
        self.assertEqual(self.rows()[1]["app_id"], "unknown")
        with self.out.open("rb") as f:
            consumer = ec.EventConsumer()
            summary = consumer.consume_jsonl_stream(f)
        self.assertEqual(summary["records"], 2)
        self.assertEqual(summary["malformed_lines"], 0)
        result = self.run_cli("event_consumer.py", str(self.out), "--strict")
        self.assertIn(result.returncode, (0, 1), result.stderr)
        self.assertEqual(json.loads(result.stdout)["records"], 2)

    def test_host_process_metadata(self):
        child = subprocess.Popen([sys.executable, "-B", "-c", "import sys; sys.stdin.read()"],
                                 stdin=subprocess.PIPE)
        try:
            cfg = og.GateConfig(events_out=str(self.out))
            output = og.GateEventOutput(cfg, start_worker=False)
            fd = os.open(self.data, os.O_RDONLY)
            pidfd = -1
            try:
                if hasattr(os, "pidfd_open"):
                    pidfd = os.pidfd_open(child.pid)
                output.submit(og.FanEvent(og.FAN_CLOSE_WRITE, fd, child.pid, pidfd))
            finally:
                os.close(fd)
                if pidfd >= 0:
                    os.close(pidfd)
                output.close()
            rows = self.rows()
            self.assertEqual(len(rows), 1, self.err.getvalue())
            self.assertEqual(rows[0]["pid"], child.pid)
            self.assertEqual(rows[0]["ppid"], os.getpid())
            self.assertEqual(rows[0]["uid"], os.getuid())
            self.assertEqual(rows[0]["exe"], os.path.realpath(sys.executable))
        finally:
            child.stdin.close()
            child.wait(timeout=10)

    def test_bounded_queue_records_drops(self):
        g = self.gate(events_queue_size=2)
        for _ in range(5):
            self.send(g)
        self.assertEqual(len(g.event_output._queue), 2)
        self.assertEqual(g.event_output.dropped, 3)
        g.event_output.flush()
        self.send(g)
        g._handle_event(og.FanEvent(og.FAN_Q_OVERFLOW, -1, 0))
        self.send(g)
        g._test_close()
        rows = self.rows()
        self.assertEqual([r["seq"] for r in rows], [0, 1, 2, 3])
        self.assertEqual(sum(r["ring_drops"] for r in rows), 4)
        with self.out.open("rb") as f:
            consumer = ec.EventConsumer()
            consumer.consume_jsonl_stream(f)
        self.assertEqual(consumer.total_ring_drops, 4)

    def test_unverifiable_identity_and_invalid_paths_are_dropped(self):
        g = self.gate()
        self.send(g, pidfd=True, reported=PID + 1)
        self.send(g, pid=0)
        self.send(g, pid=9999)
        bad = self.base / "bad\nname"
        bad.write_bytes(b"x")
        self.send(g, path=bad)
        fd = os.open(self.data, os.O_RDONLY)
        try:
            g.event_output.submit(og.FanEvent(og.FAN_CLOSE_WRITE, fd, PID, og.FAN_EPIDFD))
            with mock.patch.object(g.event_output, "_process_stat", side_effect=[(77, 100), (77, 101)]):
                g.event_output.submit(og.FanEvent(og.FAN_CLOSE_WRITE, fd, PID))
        finally:
            os.close(fd)
        self.send(g)
        g._test_close()
        rows = self.rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["ring_drops"], 6)

    def test_background_writer_does_not_block_gate(self):
        g = self.gate(worker=True, events_queue_size=1)
        entered = threading.Event()
        release = threading.Event()
        original = g.event_output._write_one

        def slow(rec):
            entered.set()
            release.wait(timeout=10)
            original(rec)

        g.event_output._write_one = slow
        try:
            self.send(g)
            self.assertTrue(entered.wait(timeout=5))
            self.send(g)
            self.send(g)
            self.send(g, og.FAN_OPEN_PERM, self.exe)
            self.assertEqual(self.responses, [og.FAN_DENY])
            self.assertEqual(g.event_output.dropped, 1)
        finally:
            release.set()
        g._test_close()
        self.assertFalse(g.event_output._thread.is_alive())
        self.assertEqual(len(self.rows()), 2)
        self.assertEqual(sum(r["ring_drops"] for r in self.rows()), 1)
        self.assertIn("dropped=1 unreported=0", self.err.getvalue())

    def test_output_failures_preserve_fail_closed_decisions(self):
        for enabled in (False, True):
            g = self.gate(enabled=enabled)
            if enabled:
                with mock.patch.object(og, "EVENT_MAX_FILE", 1):
                    self.send(g)
                    g.event_output.flush()
                self.assertEqual(g.event_output.dropped, 1)
            self.send(g, og.FAN_OPEN_PERM, self.exe)
            self.send(g, og.FAN_OPEN_PERM, self.data)
            g._test_close()
        self.assertEqual(self.responses, [og.FAN_DENY, og.FAN_ALLOW] * 2)

        self.responses.clear()
        g = self.gate()
        self.send(g, og.FAN_OPEN_PERM | og.FAN_CLOSE_WRITE, self.exe)
        self.assertEqual(self.responses, [og.FAN_DENY])
        g._test_close()

        self.out.unlink()
        target = self.base / "target"
        target.write_text("unchanged")
        self.out.symlink_to(target)
        self.responses.clear()
        g = self.gate()
        self.send(g)
        self.send(g, og.FAN_OPEN_PERM, self.exe)
        self.assertEqual(self.responses, [og.FAN_DENY])
        self.assertEqual(g.event_output.dropped, 1)
        g._test_close()
        self.assertEqual(target.read_text(), "unchanged")

    def test_partial_write_is_rolled_back(self):
        g = self.gate()
        self.send(g)
        g.event_output.flush()
        before = self.out.read_bytes()
        real_write = os.write
        output_fd = g.event_output._fd
        calls = [0]

        def failing(fd, data):
            if fd == output_fd:
                calls[0] += 1
                if calls[0] == 1:
                    return real_write(fd, bytes(data[:5]))
                raise OSError("synthetic write failure")
            return real_write(fd, data)

        self.send(g)
        with mock.patch.object(og.os, "write", side_effect=failing):
            g.event_output.flush()
        self.assertEqual(self.out.read_bytes(), before)
        self.send(g)
        g._test_close()
        self.assertEqual([r["ring_drops"] for r in self.rows()], [0, 1])

    def test_unsafe_outputs_and_configuration(self):
        self.out.write_text("existing")
        self.out.chmod(0o644)
        g = self.gate()
        self.send(g)
        g._test_close()
        self.assertEqual(self.out.read_text(), "existing")
        self.out.unlink()

        self.out.touch(mode=0o600)
        self.out.chmod(0o600)
        first = og.GateEventOutput(og.GateConfig(events_out=str(self.out)), start_worker=False)
        try:
            second = og.GateEventOutput(og.GateConfig(events_out=str(self.out)), start_worker=False)
            self.assertEqual(second._fd, -1)
            second.close()
        finally:
            first.close()

        for doc in (
            {"events_out": "relative.jsonl"},
            {"events_out": 3},
            {"events_queue_size": 0},
            {"events_queue_size": 4097},
            {"events_queue_size": True},
            {"events_out": str(self.out), "deny_log": str(self.out)},
        ):
            with self.subTest(doc=doc), self.assertRaises(ValueError):
                og.GateConfig.parse(json.dumps(doc).encode())

        deferred = og.GateEventOutput(
            og.GateConfig(events_out=str(self.base / "deferred.jsonl")), deferred=True, start_worker=False)
        self.assertFalse((self.base / "deferred.jsonl").exists())
        deferred.close()

    def test_cli_opens_output_before_marking(self):
        config = self.base / "gate.json"
        config.write_text(json.dumps({
            "enabled": True, "mark_paths": [], "system_root": "",
            "broker_socket": str(self.base / "missing-broker"),
        }))
        r, w = os.pipe()
        os.set_blocking(r, False)
        seen = []

        def marks(gate, **_kw):
            seen.append(self.out.exists())
            gate._stop = True
            return []

        old_umask = os.umask(0o077)
        try:
            with mock.patch.object(og, "inherited_fds", return_value={}), \
                 mock.patch.object(og, "fanotify_init", return_value=r), \
                 mock.patch.object(og, "sd_notify"), \
                 mock.patch.object(og.signal, "signal"), \
                 mock.patch.object(og.OpenGate, "refresh_marks", marks):
                code = og.main(["run", "--config", str(config), "--events-out", str(self.out)])
        finally:
            os.umask(old_umask)
            os.close(w)
        self.assertEqual(code, 0, self.err.getvalue())
        self.assertEqual(seen, [True])

        r2, w2 = os.pipe()
        os.set_blocking(r2, False)
        other = self.base / "restart.jsonl"
        old_umask = os.umask(0o077)
        try:
            with mock.patch.object(og, "inherited_fds", return_value={"fanotify": r2}), \
                 mock.patch.object(og, "_path_on_marked_fs", return_value=True), \
                 mock.patch.object(og, "sd_notify"), \
                 mock.patch.object(og.signal, "signal"), \
                 mock.patch.object(og.OpenGate, "refresh_marks", marks):
                code = og.main(["run", "--config", str(config), "--events-out", str(other)])
        finally:
            os.umask(old_umask)
            os.close(r2)
            os.close(w2)
        self.assertEqual(code, 0, self.err.getvalue())
        self.assertFalse(other.exists())


if __name__ == "__main__":
    unittest.main()
