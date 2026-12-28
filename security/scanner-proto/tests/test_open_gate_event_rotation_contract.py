#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for optional bounded rotation of open-gate events."""
from __future__ import annotations

import contextlib
import fcntl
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


class OpenGateEventRotationContract(unittest.TestCase):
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

    def rotating(self, worker=False, health=True, segments=3):
        kw = {"events_rotation": True, "events_segments": segments}
        if health:
            kw["events_health"] = str(self.health)
        return self.gate(worker=worker, **kw)

    def consume(self, *extra, ok=True):
        result = self.run_cli("event_consumer.py", str(self.out), "--rotated", *extra)
        if ok:
            self.assertIn(result.returncode, (0, 1), result.stderr)
            return json.loads(result.stdout)
        return result

    def normalized(self, name="normalized.jsonl", *extra):
        path = self.base / name
        summary = self.consume("--events-out", str(path), *extra)
        rows = [json.loads(x) for x in path.read_text().splitlines()]
        return summary, rows

    def wait_health(self, predicate):
        deadline = time.monotonic() + 5
        last = None
        while time.monotonic() < deadline:
            last = sc.summarize_monitoring_health(str(self.health))
            if predicate(last):
                return last
            time.sleep(.01)
        self.fail(f"unexpected health: {last}")

    def limit(self, value=700):
        patcher = mock.patch.object(og, "EVENT_MAX_FILE", value)
        patcher.start()
        self.addCleanup(patcher.stop)

    def meta(self):
        fd = os.open(str(self.out) + ".rotation", os.O_RDONLY)
        try:
            return og._rotation_read(fd)[1]
        finally:
            os.close(fd)

    def send_indexed(self, g, index):
        path = self.base / f"document-{index}.txt"
        if not path.exists():
            path.write_text("synthetic document")
        self.send(g, path=path)

    def indices(self, rows):
        result = []
        for row in rows:
            name = Path(row["path"]).name
            result.append(int(name.removeprefix("document-").removesuffix(".txt")))
        return result

    def test_disabled_by_default(self):
        cfg = og.GateConfig.parse(b"{}")
        self.assertFalse(cfg.events_rotation)
        self.assertEqual(cfg.events_segments, 4)
        self.limit()
        g = self.gate()
        for _ in range(10):
            self.send(g)
            g.event_output.flush()
        self.assertGreater(g.event_output.dropped, 0)
        self.assertFalse(Path(str(self.out) + ".rotation").exists())
        self.assertFalse(Path(str(self.out) + ".1").exists())

    def test_ordered_consumption_without_duplicates(self):
        self.limit()
        g = self.rotating()
        collected = []
        for i in range(18):
            self.send_indexed(g, i)
            g.event_output.flush()
            if i % 3 == 2:
                summary, rows = self.normalized()
                collected.extend(self.indices(rows))
        summary, rows = self.normalized()
        collected.extend(self.indices(rows))
        self.assertEqual(collected, list(range(18)))
        self.assertEqual(self.consume()["records"], 0)
        self.assertEqual(g.event_output.dropped, 0)
        self.assertEqual(len(self.meta()["segments"]), 3)
        for path in og._rotation_paths(str(self.out), 3):
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        for path in og._rotation_paths(str(self.out), 3)[:3]:
            self.assertLessEqual(os.stat(path).st_size, 700)
        self.assertEqual(sc.summarize_monitoring_health(str(self.health))["status"], "ok")

    def test_unconsumed_loss_and_restart(self):
        self.limit()
        g = self.rotating(worker=True)
        for i in range(15):
            self.send_indexed(g, i)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and g.event_output.written < 15:
            time.sleep(.01)
        self.assertEqual(g.event_output.written, 15)
        meta = self.meta()
        lost = meta["segments"][0]["start"]
        self.assertGreater(lost, 0)
        health = self.wait_health(lambda h: h.get("rotation_lost_events") == lost)
        self.assertEqual(health["rotation_lost_segments"], meta["lost_segments"])
        status = sc.build_status(monitoring_health_path=str(self.health))
        self.assertEqual(status["overall"], "degraded")
        self.assertIn("monitoring_rotation_loss", status["reasons"])
        self.assertNotIn(str(self.base), self.health.read_text())
        g._test_close()

        g2 = self.rotating()
        self.send_indexed(g2, 15)
        g2.event_output.flush()
        meta2 = self.meta()
        lost2 = meta2["segments"][0]["start"]
        summary, rows = self.normalized()
        self.assertEqual(self.indices(rows), list(range(lost2, 16)))
        self.assertEqual(summary["rotation_lost_events"], lost2)
        self.assertEqual(self.consume()["records"], 0)
        g2._test_close()
        self.assertEqual(sc.summarize_monitoring_health(str(self.health))["rotation_lost_events"], lost2)

    def test_partial_consumption_counts_only_unread_loss(self):
        self.limit()
        g = self.rotating(segments=2)
        self.send(g)
        g.event_output.flush()
        self.send(g)
        g.event_output.flush()
        first, rows = self.normalized("first.jsonl", "--max-lines", "1")
        self.assertEqual(first["records"], 1)
        self.assertEqual(first["rotation_remaining"], 1)
        while len(self.meta()["segments"]) < 2:
            self.send(g)
            g.event_output.flush()
        second_start = self.meta()["segments"][1]["start"]
        while self.meta()["segments"][0]["start"] == 0:
            self.send(g)
            g.event_output.flush()
        self.assertEqual(self.meta()["lost_events"], second_start - 1)

    def test_batches_and_output_failure(self):
        self.limit()
        g = self.rotating()
        for i in range(3):
            self.send_indexed(g, i)
            g.event_output.flush()
        bad = self.base / "output-directory"
        bad.mkdir()
        result = self.consume("--events-out", str(bad), ok=False)
        self.assertEqual(result.returncode, 2)
        for path in og._rotation_paths(str(self.out), 3):
            result = self.consume("--events-out", path, ok=False)
            self.assertEqual(result.returncode, 2)
        collected = []
        for _ in range(3):
            summary, rows = self.normalized("batch.jsonl", "--max-lines", "1")
            collected += self.indices(rows)
        self.assertEqual(collected, [0, 1, 2])
        self.assertEqual(self.consume()["records"], 0)

    def test_existing_events_and_interrupted_rotation(self):
        g = self.gate()
        self.send(g)
        g._test_close()
        g = self.rotating()
        self.send(g)
        g.event_output.flush()
        _, rows = self.normalized()
        self.assertEqual(len(rows), 2)

        # Simulate interruption after the new segment was recorded but before it was cleared.
        rot = g.event_output._rotation
        meta = json.loads(json.dumps(rot.meta))
        meta["segments"].append({"slot": 1, "start": g.event_output._seq})
        meta["clearing"] = True
        os.write(rot.fds[1], b"stale incomplete data")
        og._rotation_save(rot.meta_fd, meta)
        self.assertEqual(self.consume()["records"], 0)
        g._test_close()

        g2 = self.rotating()
        self.assertFalse(self.meta()["clearing"])
        self.send_indexed(g2, 2)
        g2.event_output.flush()
        _, rows = self.normalized()
        self.assertEqual(self.indices(rows), [2])
        g2._test_close()

        # Disabling rotation must not append to an older segment of a rotated set.
        g3 = self.gate()
        self.assertEqual(g3.event_output._fd, -1)

    def test_unsafe_files_preserve_fail_closed_decisions(self):
        target = self.base / "target"
        target.write_text("unchanged")
        os.chmod(target, 0o600)
        link = Path(str(self.out) + ".1")
        link.symlink_to(target)
        g = self.rotating()
        self.assertEqual(g.event_output._fd, -1)
        self.send(g, og.FAN_OPEN_PERM, self.data)
        self.send(g, og.FAN_OPEN_PERM, self.exe)
        self.assertEqual(self.responses, [og.FAN_ALLOW, og.FAN_DENY])
        self.assertEqual(target.read_text(), "unchanged")
        g._test_close()
        link.unlink()

        g2 = self.rotating()
        self.limit(700)
        with mock.patch.object(g2.event_output._rotation, "rotate", side_effect=OSError(errno.EIO, "failure")):
            for _ in range(6):
                self.send(g2)
                g2.event_output.flush()
        self.assertGreater(g2.event_output.dropped, 0)
        self.send(g2, og.FAN_OPEN_PERM, self.exe)
        self.assertEqual(self.responses[-1], og.FAN_DENY)

        segment = Path(str(self.out) + ".1")
        os.chmod(segment, 0o644)
        self.assertEqual(self.consume(ok=False).returncode, 2)
        os.chmod(segment, 0o600)

    def test_configuration_and_concurrent_consumer(self):
        cfg = og.GateConfig.parse(json.dumps({
            "events_out": str(self.out), "events_rotation": True, "events_segments": 2}).encode())
        self.assertTrue(cfg.events_rotation)
        self.assertEqual(cfg.events_segments, 2)
        for count in (0, 1, 17):
            with self.assertRaises(ValueError):
                og.GateConfig.parse(json.dumps({"events_segments": count}).encode())
        for suffix in (".1", ".rotation", ".cursor"):
            cfg.events_health = str(self.out) + suffix
            with self.assertRaises(ValueError):
                og._check_monitoring_health_path(cfg)
        cfg.events_health = str(self.base / "health")
        self.assertEqual(og._check_monitoring_health_path(cfg), cfg.events_health)
        args = og.build_arg_parser().parse_args(["run", "--events-rotation", "--events-segments", "3"])
        self.assertTrue(args.events_rotation)
        self.assertEqual(args.events_segments, 3)

        g = self.rotating(segments=2)
        fd = os.open(str(self.out) + ".cursor", os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertEqual(self.consume(ok=False).returncode, 2)
        finally:
            os.close(fd)
        g._test_close()
        g2 = self.rotating(segments=3)
        self.assertEqual(g2.event_output._fd, -1)


if __name__ == "__main__":
    unittest.main()
