#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for detecting direct microphone use in a synthetic process directory."""

from __future__ import annotations

import builtins
import errno
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
MODULE = Path(__file__).resolve().parents[1] / "privacy_indicators.py"
spec = importlib.util.spec_from_file_location("privacy_indicators_proc_microphone_test", MODULE)
pi = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = pi
spec.loader.exec_module(pi)


class ProcMicrophoneContract(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="wcos-proc-camera-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.proc = self.base / "proc"
        self.proc.mkdir()
        self.pw = self.base / "pw.json"
        self.pw.write_text("[]", encoding="utf-8")

    def process(self, pid, targets, name="camera-app"):
        p = self.proc / str(pid)
        (p / "fd").mkdir(parents=True)
        (p / "comm").write_text(name + "\n", encoding="utf-8")
        (p / "cmdline").write_bytes(b"private-command-line\0")
        for i, target in enumerate(targets):
            (p / "fd" / str(i)).symlink_to(target)
        return p

    def cli(self, *args, code=0):
        r = subprocess.run(
            [sys.executable, "-B", str(MODULE), *map(str, args)],
            capture_output=True, text=True, timeout=15, check=False,
        )
        self.assertEqual(r.returncode, code, r.stdout + r.stderr)
        return r

    def snapshot(self, *args, proc=None):
        extra = [] if proc is False else ["--proc-root", self.proc if proc is None else proc]
        r = self.cli("snapshot", "--pw-dump", self.pw, *extra, *args)
        return json.loads(r.stdout)

    def serve(self, *args):
        sock = self.base / "s.sock"
        if sock.exists():
            sock.unlink()
        p = subprocess.Popen(
            [sys.executable, "-B", str(MODULE), "serve", "--socket", str(sock),
             "--pw-dump", str(self.pw), "--timeout", "5", *map(str, args)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            deadline = time.monotonic() + 5
            while not sock.exists() and p.poll() is None and time.monotonic() < deadline:
                time.sleep(0.01)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(5)
                client.connect(str(sock))
                data = b""
                while True:
                    chunk = client.recv(65536)
                    if not chunk:
                        break
                    data += chunk
            out, err = p.communicate(timeout=5)
            self.assertEqual(p.returncode, 0, out + err)
            return json.loads(data)
        finally:
            if p.poll() is None:
                p.kill()
                p.communicate()

    def test_snapshot_and_serve_detect_capture_and_keep_cameras(self):
        self.process(10, ["/dev/snd/pcmC0D0c", "/dev/snd/pcmC0D0c", "/dev/snd/pcmC1D2c"], "recorder")
        self.process(20, ["/dev/video0", "/dev/snd/pcmC10D20c"], "video-call")
        self.process(30, ["/dev/video1"], "camera")
        self.process(40, [
            "/dev/snd/pcmC0D0p", "/dev/snd/controlC0", "/dev/snd/hwC0D0",
            "/dev/snd/midiC0D0", "/dev/snd/timer", "/dev/snd/seq",
            "/dev/snd/pcmCD0c", "/dev/snd/pcmC0Dc", "/dev/snd/pcmC0D0cc",
            "/tmp/dev/snd/pcmC0D0c", "/dev/snd/by-id/pcmC0D0c",
        ], "player")
        for doc in (self.snapshot(), self.serve("--proc-root", self.proc)):
            self.assertEqual(pi.validate_snapshot(doc), [])
            self.assertEqual(doc["schema"], "wcos-privacy-indicators-v1")
            self.assertEqual(doc["status"], "active")
            self.assertIs(doc["telemetry_enabled"], False)
            self.assertEqual(doc["probes"]["proc"], {"status": "ok", "reason": ""})
            self.assertEqual(doc["indicators"]["microphone"], {
                "active": True,
                "count": 2,
                "sessions": [
                    {"channel": "microphone", "app_name": "recorder", "binary": "recorder", "pid": 10, "source": "proc"},
                    {"channel": "microphone", "app_name": "video-call", "binary": "video-call", "pid": 20, "source": "proc"},
                ],
            })
            self.assertEqual([s["pid"] for s in doc["indicators"]["camera"]["sessions"]], [20, 30])
            self.assertNotIn("private-command-line", json.dumps(doc))

    def test_playback_only_is_idle_and_default_remains_unchanged(self):
        self.process(10, ["/dev/snd/pcmC0D0p", "/dev/snd/controlC0"])
        doc = self.snapshot()
        self.assertEqual(doc["status"], "idle")
        self.assertFalse(doc["indicators"]["microphone"]["active"])
        self.process(20, ["/dev/snd/pcmC0D0c"])
        for doc in (self.snapshot(proc=False), self.serve()):
            self.assertEqual(doc["status"], "idle")
            self.assertEqual(set(doc["probes"]), {"pipewire", "portal"})
            self.assertEqual(doc["indicators"]["microphone"], {"active": False, "count": 0, "sessions": []})

    def test_probe_does_not_open_devices_or_read_command_lines(self):
        self.process(10, ["/dev/snd/pcmC0D0c", "/dev/video0"])
        real_open = os.open

        def guarded_open(path, flags, *args, **kwargs):
            name = os.fsdecode(path)
            if name.startswith(("/dev/snd", "/dev/video")) or os.path.basename(name) in (
                "cmdline", "environ", "exe", "fdinfo",
            ):
                raise AssertionError(f"forbidden open: {name}")
            allowed = name in (str(self.proc), "10", "fd", "comm")
            if not allowed:
                raise AssertionError(f"unexpected open: {name}")
            return real_open(path, flags, *args, **kwargs)

        with mock.patch.object(pi.os, "open", side_effect=guarded_open), \
             mock.patch.object(builtins, "open", side_effect=AssertionError("unexpected file read")):
            result = pi.probe_proc_cameras(self.proc)
        self.assertEqual(result.status, "ok")
        self.assertEqual([s.channel for s in result.sessions], ["camera", "microphone"])

    def test_session_limit_marks_probe_degraded(self):
        limit = pi.MAX_ACTIVE_SESSIONS
        for pid in range(1, limit):
            self.process(pid, ["/dev/snd/pcmC0D0c"])
        below = pi.probe_proc_cameras(self.proc)
        self.assertEqual(len(below.sessions), limit - 1)
        self.assertEqual(below.status, "ok")

        existing = pi.ProbeResult(sessions=[
            pi.ActiveSession("screen_capture", "screen", "screen", 500, "portal")
        ])
        combined = pi.build_snapshot(existing, pi.ProbeResult(), proc_result=below)
        self.assertEqual(combined["probes"]["proc"]["status"], "degraded")

        self.process(limit, ["/dev/video0", "/dev/snd/pcmC0D0c"])
        exact = self.snapshot()
        self.assertEqual(exact["probes"]["proc"]["status"], "degraded")
        self.assertEqual(exact["indicators"]["microphone"]["count"], limit - 1)
        self.assertEqual(exact["indicators"]["camera"]["count"], 1)

        self.process(limit + 1, ["/dev/snd/pcmC0D0c"])
        result = pi.probe_proc_cameras(self.proc)
        self.assertEqual(len(result.sessions), limit)
        self.assertEqual(result.status, "degraded")

    def test_unreadable_and_exited_microphone_processes(self):
        self.process(10, ["/dev/snd/pcmC0D0c"])
        self.process(20, ["/dev/snd/pcmC1D0c"])
        real_readlink = os.readlink

        def exit_first(path, *args, **kwargs):
            target = real_readlink(path, *args, **kwargs)
            if target == "/dev/snd/pcmC0D0c":
                shutil.rmtree(self.proc / "10")
                raise FileNotFoundError(errno.ENOENT, "process exited")
            return target

        with mock.patch.object(pi.os, "readlink", side_effect=exit_first):
            result = pi.probe_proc_cameras(self.proc)
        self.assertEqual(result.status, "ok")
        self.assertEqual([s.pid for s in result.sessions], [20])

        self.process(30, ["/dev/snd/pcmC2D0c"])
        shutil.rmtree(self.proc / "30" / "fd")
        doc = self.snapshot()
        self.assertEqual(doc["probes"]["proc"]["status"], "degraded")
        self.assertEqual([s["pid"] for s in doc["indicators"]["microphone"]["sessions"]], [20])


if __name__ == "__main__":
    unittest.main()
