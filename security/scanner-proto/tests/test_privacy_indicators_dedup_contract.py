#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for merging duplicate privacy indicators across sources."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
MODULE = Path(__file__).resolve().parents[1] / "privacy_indicators.py"
spec = importlib.util.spec_from_file_location("privacy_indicators_dedup_test", MODULE)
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

    def session(self, channel="camera", pid=10, source="pipewire", name="Shared App"):
        return pi.ActiveSession(channel=channel, app_name=name, binary=name, pid=pid, source=source)

    def build(self, pw=(), portal=(), proc=(), enabled=True):
        doc = pi.build_snapshot(
            pi.ProbeResult(sessions=list(pw)),
            pi.ProbeResult(sessions=list(portal)),
            timestamp_unix=1,
            proc_result=pi.ProbeResult(sessions=list(proc)) if enabled else None,
        )
        self.assertEqual(pi.validate_snapshot(doc), [])
        return doc

    def test_cross_source_matches_keep_first_session(self):
        for channel in ("camera", "microphone"):
            with self.subTest(channel=channel):
                first = self.session(channel, 10, "pipewire", "First")
                portal = self.session(channel, 10, "portal", "Portal")
                proc = self.session(channel, 10, "proc", "Process")
                doc = self.build([first], [portal], [proc])
                self.assertEqual(doc["indicators"][channel], {
                    "active": True, "count": 1, "sessions": [first.to_dict()],
                })
                doc = self.build([], [portal], [proc])
                self.assertEqual(doc["indicators"][channel]["sessions"], [portal.to_dict()])

    def test_distinct_processes_channels_and_unknown_ids_remain(self):
        pw = [
            self.session("camera", 10),
            self.session("camera", None),
            self.session("screen_capture", 10),
            self.session("camera", 0),
            self.session("camera", -1),
        ]
        portal = [
            self.session("camera", 11, "portal"),
            self.session("camera", None, "portal"),
            self.session("microphone", 10, "portal"),
            self.session("screen_capture", 10, "portal"),
            self.session("camera", 0, "portal"),
            self.session("camera", -1, "portal"),
        ]
        proc = [self.session("microphone", 11, "proc")]
        doc = self.build(pw, portal, proc)
        for channel in pi.CHANNELS:
            expected = [s.to_dict() for s in pw + portal + proc if s.channel == channel]
            self.assertEqual(doc["indicators"][channel]["sessions"], expected)

    def test_distinct_sessions_from_same_source_remain(self):
        first = self.session("camera", 10, "pipewire", "Stream one")
        second = self.session("camera", 10, "pipewire", "Stream two")
        doc = self.build([first, second, first], [], [self.session("camera", 10, "proc")])
        self.assertEqual(doc["indicators"]["camera"]["sessions"], [first.to_dict(), second.to_dict()])

    def test_deduplication_happens_before_session_limit(self):
        limit = pi.MAX_ACTIVE_SESSIONS
        pw = [self.session("camera", pid, "pipewire") for pid in range(1, limit)]
        portal = [self.session("camera", pid, "portal", "Portal") for pid in range(1, limit)]
        proc = [self.session("camera", pid, "proc", "Process") for pid in range(1, limit)]
        doc = self.build(pw, portal, proc)
        self.assertEqual(doc["indicators"]["camera"]["count"], limit - 1)
        self.assertEqual(doc["probes"]["proc"], {"status": "ok", "reason": ""})

        extra = self.session("microphone", 500, "proc")
        doc = self.build(pw, portal, proc + [extra])
        self.assertEqual(doc["indicators"]["camera"]["count"], limit - 1)
        self.assertEqual(doc["indicators"]["microphone"]["sessions"], [extra.to_dict()])
        self.assertEqual(doc["probes"]["proc"]["status"], "degraded")

        overflow = self.session("microphone", 501, "proc")
        doc = self.build(pw, portal, proc + [extra, overflow])
        total = sum(entry["count"] for entry in doc["indicators"].values())
        self.assertEqual(total, limit)
        self.assertEqual(doc["probes"]["proc"]["status"], "degraded")

        duplicates = [pw[0]] * limit
        doc = self.build(duplicates + [extra], [], [])
        self.assertEqual(doc["indicators"]["camera"]["count"], 1)
        self.assertEqual(doc["indicators"]["microphone"]["sessions"], [extra.to_dict()])

    def test_default_snapshot_keeps_previous_behavior(self):
        pw = [self.session("camera", 10, "pipewire")]
        portal = [self.session("camera", 10, "portal")]
        doc = self.build(pw, portal, enabled=False)
        self.assertEqual(doc["indicators"]["camera"]["sessions"],
                         [pw[0].to_dict(), portal[0].to_dict()])
        self.assertEqual(set(doc["probes"]), {"pipewire", "portal"})
        limit = pi.MAX_ACTIVE_SESSIONS
        doc = self.build([pw[0]] * limit, portal, enabled=False)
        self.assertEqual(doc["indicators"]["camera"]["sessions"], [pw[0].to_dict()])

    def test_cli_merges_synthetic_process_sessions(self):
        limit = pi.MAX_ACTIVE_SESSIONS
        nodes = []
        for pid in range(1, limit + 1):
            self.process(pid, ["/dev/video0"])
            nodes.append({
                "type": "PipeWire:Interface:Node",
                "info": {
                    "state": "running",
                    "props": {
                        "media.class": "Stream/Input/Video",
                        "application.name": f"Camera {pid}",
                        "application.process.id": pid,
                    },
                },
            })
        self.pw.write_text(json.dumps(nodes[:2]), encoding="utf-8")
        portal = self.base / "portal"
        portal.mkdir()
        (portal / "one.json").write_text(json.dumps({
            "active": True, "channel": "camera", "app_name": "Portal camera",
            "binary": "camera", "pid": 3,
        }), encoding="utf-8")
        # Remove later processes for the below-limit case.
        for pid in range(4, limit + 1):
            shutil.rmtree(self.proc / str(pid))
        doc = self.snapshot("--portal-dir", portal)
        self.assertEqual(pi.validate_snapshot(doc), [])
        self.assertEqual(doc["schema"], "wcos-privacy-indicators-v1")
        self.assertEqual(
            [(s["pid"], s["source"]) for s in doc["indicators"]["camera"]["sessions"]],
            [(1, "pipewire"), (2, "pipewire"), (3, "portal")],
        )
        self.assertEqual(doc["probes"]["proc"], {"status": "ok", "reason": ""})
        default = self.snapshot("--portal-dir", portal, proc=False)
        self.assertEqual(default["indicators"]["camera"]["count"], 3)

        # All but the last process are already reported by PipeWire.
        for pid in range(4, limit + 1):
            self.process(pid, ["/dev/video0"])
        self.process(limit + 1, ["/dev/snd/pcmC0D0c"])
        self.pw.write_text(json.dumps(nodes[:limit - 1]), encoding="utf-8")
        shutil.rmtree(self.proc / str(limit))
        doc = self.snapshot()
        self.assertEqual(doc["indicators"]["camera"]["count"], limit - 1)
        self.assertEqual([s["pid"] for s in doc["indicators"]["microphone"]["sessions"]], [limit + 1])

        self.pw.write_text(json.dumps(nodes[:limit - 2]), encoding="utf-8")
        shutil.rmtree(self.proc / str(limit - 1))
        doc = self.snapshot()
        self.assertEqual(doc["indicators"]["camera"]["count"], limit - 2)
        self.assertEqual([s["pid"] for s in doc["indicators"]["microphone"]["sessions"]], [limit + 1])
        self.assertEqual(doc["probes"]["proc"], {"status": "ok", "reason": ""})


if __name__ == "__main__":
    unittest.main()
