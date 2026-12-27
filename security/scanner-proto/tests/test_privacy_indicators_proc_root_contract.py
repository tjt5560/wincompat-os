#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for detecting direct camera use in a synthetic process directory."""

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
spec = importlib.util.spec_from_file_location("privacy_indicators_proc_test", MODULE)
pi = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = pi
spec.loader.exec_module(pi)


class ProcRootContract(unittest.TestCase):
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

    def test_snapshot_and_serve_report_each_camera_process(self):
        self.process(20, ["/dev/video0", "/dev/video0", "/dev/video1"], "first-camera")
        self.process(30, ["/dev/video2"], "second-camera")
        self.process(40, ["/dev/null", "/tmp/dev/video0", "pipe:[123]", "/dev/video0/other"], "other")
        (self.proc / "self").symlink_to("20")
        (self.proc / "meminfo").write_text("synthetic", encoding="utf-8")
        portal = self.base / "portal"
        portal.mkdir()
        (portal / "one.json").write_text(json.dumps({
            "active": True, "channel": "microphone", "app_name": "Recorder",
            "binary": "recorder", "pid": 50,
        }), encoding="utf-8")

        for doc in (
            self.snapshot("--portal-dir", portal),
            self.serve("--portal-dir", portal, "--proc-root", self.proc),
        ):
            self.assertEqual(pi.validate_snapshot(doc), [])
            self.assertEqual(doc["schema"], "wcos-privacy-indicators-v1")
            self.assertEqual(doc["schema_version"], 1)
            self.assertIs(doc["telemetry_enabled"], False)
            self.assertEqual(doc["status"], "active")
            self.assertEqual(doc["probes"]["proc"], {"status": "ok", "reason": ""})
            camera = doc["indicators"]["camera"]
            self.assertTrue(camera["active"])
            self.assertEqual(camera["count"], 2)
            self.assertEqual(camera["sessions"], [
                {"channel": "camera", "app_name": "first-camera", "binary": "first-camera", "pid": 20, "source": "proc"},
                {"channel": "camera", "app_name": "second-camera", "binary": "second-camera", "pid": 30, "source": "proc"},
            ])
            self.assertEqual(doc["indicators"]["microphone"]["sessions"][0]["source"], "portal")
            self.assertNotIn("private-command-line", json.dumps(doc))

    def test_default_behavior_does_not_scan_processes(self):
        self.process(20, ["/dev/video0"])
        for doc in (self.snapshot(proc=False), self.serve()):
            self.assertEqual(doc["status"], "idle")
            self.assertEqual(set(doc["probes"]), {"pipewire", "portal"})
            self.assertEqual(doc["indicators"]["camera"], {"active": False, "count": 0, "sessions": []})
        with mock.patch.object(pi, "probe_proc_cameras", side_effect=AssertionError("unexpected scan")):
            args = pi._build_parser().parse_args(["snapshot"])
            doc = pi._cli_snapshot(args, pi.ProbeResult(), pi.ProbeResult(), None)
        self.assertEqual(set(doc["probes"]), {"pipewire", "portal"})

    def test_probe_reads_links_without_opening_cameras_or_command_lines(self):
        self.process(20, ["/dev/video0"], "alice@example.test")
        real_open = os.open
        real_builtin = builtins.open
        opened = []

        def guarded_open(path, flags, *args, **kwargs):
            name = os.fsdecode(path)
            opened.append(name)
            if name.startswith("/dev/video") or os.path.basename(name) in ("cmdline", "fdinfo", "environ", "exe"):
                raise AssertionError(f"forbidden open: {name}")
            return real_open(path, flags, *args, **kwargs)

        def forbidden(*args, **kwargs):
            raise AssertionError("unexpected file read")

        before = sorted((str(p.relative_to(self.proc)), os.readlink(p) if p.is_symlink() else None)
                        for p in self.proc.rglob("*"))
        with mock.patch.object(pi.os, "open", side_effect=guarded_open), \
             mock.patch.object(builtins, "open", side_effect=forbidden):
            result = pi.probe_proc_cameras(self.proc)
        self.assertEqual(real_builtin, builtins.open)
        self.assertEqual(result.status, "ok")
        self.assertEqual(len(result.sessions), 1)
        self.assertEqual(result.sessions[0].app_name, "<redacted-email>")
        self.assertIn("comm", opened)
        after = sorted((str(p.relative_to(self.proc)), os.readlink(p) if p.is_symlink() else None)
                       for p in self.proc.rglob("*"))
        self.assertEqual(before, after)

    def test_unavailable_process_directory_is_degraded(self):
        regular = self.base / "file"
        regular.write_text("x", encoding="utf-8")
        link = self.base / "link"
        link.symlink_to(self.proc, target_is_directory=True)
        for root in (self.base / "missing", regular, link):
            with self.subTest(root=root.name):
                doc = self.snapshot(proc=root)
                self.assertEqual(doc["status"], "degraded")
                self.assertEqual(doc["probes"]["proc"]["status"], "degraded")
        doc = self.serve("--proc-root", self.base / "missing")
        self.assertEqual(doc["status"], "degraded")
        self.assertEqual(doc["probes"]["proc"]["status"], "degraded")

        self.proc.chmod(0)
        try:
            if os.geteuid() != 0:
                self.assertEqual(pi.probe_proc_cameras(self.proc).status, "degraded")
        finally:
            self.proc.chmod(0o700)

        idle = self.snapshot()
        self.assertEqual(idle["status"], "idle")
        self.assertEqual(idle["probes"]["proc"]["status"], "ok")

    def test_unreadable_live_process_is_degraded_and_other_sessions_remain(self):
        self.process(10, ["/dev/video0"])
        blocked = self.process(20, ["/dev/video1"])
        (blocked / "fd").chmod(0)
        try:
            if os.geteuid() != 0:
                doc = self.snapshot()
                self.assertEqual(doc["probes"]["proc"]["status"], "degraded")
                self.assertEqual([s["pid"] for s in doc["indicators"]["camera"]["sessions"]], [10])
        finally:
            (blocked / "fd").chmod(0o700)

        with mock.patch.object(pi.os, "readlink", side_effect=PermissionError(errno.EACCES, "denied")):
            result = pi.probe_proc_cameras(self.proc)
        self.assertEqual(result.status, "degraded")

        shutil.rmtree(blocked / "fd")
        result = pi.probe_proc_cameras(self.proc)
        self.assertEqual(result.status, "degraded")
        self.assertEqual([s.pid for s in result.sessions], [10])

        (blocked / "fd").symlink_to(self.proc / "10" / "fd", target_is_directory=True)
        result = pi.probe_proc_cameras(self.proc)
        self.assertEqual(result.status, "degraded")
        self.assertEqual([s.pid for s in result.sessions], [10])

    def test_processes_exiting_during_scan_are_ignored(self):
        for error in (errno.ENOENT, errno.ESRCH):
            with self.subTest(error=error):
                self.process(10, ["/dev/video0"])
                self.process(20, ["/dev/video1"])
                real_readlink = os.readlink

                def readlink(path, *args, **kwargs):
                    target = real_readlink(path, *args, **kwargs)
                    if target == "/dev/video0":
                        shutil.rmtree(self.proc / "10")
                        raise OSError(error, "process exited")
                    return target

                with mock.patch.object(pi.os, "readlink", side_effect=readlink):
                    result = pi.probe_proc_cameras(self.proc)
                self.assertEqual(result.status, "ok", result.reason)
                self.assertEqual([s.pid for s in result.sessions], [20])
                shutil.rmtree(self.proc / "20")

        self.process(30, ["/dev/video0"])
        real_open = os.open

        def open_and_exit(path, flags, *args, **kwargs):
            if path == "30":
                shutil.rmtree(self.proc / "30")
                raise FileNotFoundError(errno.ENOENT, "process exited")
            return real_open(path, flags, *args, **kwargs)

        with mock.patch.object(pi.os, "open", side_effect=open_and_exit):
            result = pi.probe_proc_cameras(self.proc)
        self.assertEqual(result.status, "ok", result.reason)
        self.assertEqual(result.sessions, [])

    def test_output_cannot_modify_process_directory(self):
        p = self.process(10, ["/dev/video0"])
        self.cli("snapshot", "--pw-dump", self.pw, "--proc-root", self.proc,
                 "--out", p / "comm", code=2)
        self.assertEqual((p / "comm").read_text(encoding="utf-8"), "camera-app\n")
        out = self.base / "out.json"
        self.cli("snapshot", "--pw-dump", self.pw, "--proc-root", self.proc, "--out", out)
        self.assertEqual(self.cli("validate", out).stdout.strip(), "OK")


if __name__ == "__main__":
    unittest.main()
