#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only integration: open-gate writes to behavioural alerts and Security Center receipts.

Files are written in a temporary directory. The behavioural rules ignore temporary
directories, so the gate is given synthetic document paths for those open files.
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SP = ROOT / "security/scanner-proto"
_spec = importlib.util.spec_from_file_location(
    "wcos_integration_open_gate", SP / "wcos_open_gate.py")
og = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = og
_spec.loader.exec_module(og)

PID = 4201
OTHER_PID = 4202
USER = "/home/synthetic-writer"
EXE = USER + "/private-apps/private-editor"
CONTENT = b"synthetic private document contents\n"


def read_rows(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


class OpenGateBehaviourAlertsIntegrationContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-gate-alerts-")
        self.addCleanup(td.cleanup)
        self.base = Path(td.name).resolve()
        self.proc = self.base / "proc"
        self.proc.mkdir()
        for pid in (PID, OTHER_PID):
            p = self.proc / str(pid)
            p.mkdir()
            fields = ["S", "77"] + ["0"] * 17 + ["100"] + ["0"] * 5
            (p / "stat").write_text(f"{pid} (sample) " + " ".join(fields) + "\n")
            (p / "status").write_text(f"Name:\tsample\nPid:\t{pid}\nUid:\t1000\t1000\t1000\t1000\n")
            (p / "cgroup").write_text("0::/wcos.slice/app-example.scope\n")
            (p / "exe").symlink_to(EXE)
        self.env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        self.env.update(HOME=str(self.base), TMPDIR=str(self.base),
                        PYTHONDONTWRITEBYTECODE="1")
        self.counter = 0
        self.clock = float(int(time.time()) - 120)

    def run_cli(self, script, *args):
        return subprocess.run(
            [sys.executable, "-B", "-W", "error::ResourceWarning",
             str(SP / script), *map(str, args)],
            cwd=self.base, env=self.env, capture_output=True, text=True,
            timeout=30, check=False,
        )

    def produce(self, actions, enabled=True, queue=256):
        """Run synthetic writes through the open gate and return its event file."""
        self.counter += 1
        case = self.base / f"case-{self.counter}"
        case.mkdir(mode=0o700)
        out = case / "events.jsonl"
        r, w = os.pipe()
        os.set_blocking(r, False)
        cfg = og.GateConfig(
            enabled=True, mark_paths=(), broker_socket=str(case / "missing-broker"),
            system_root="", events_out=str(out) if enabled else "",
            events_queue_size=queue,
        )
        responses = []
        gate = og.OpenGate(
            cfg, r, proc_root=str(self.proc),
            write_response_fn=lambda _fd, payload: responses.append(struct.unpack("=iI", payload)[1]),
            events_worker=False,
        )
        real_readlink = os.readlink
        errors = io.StringIO()
        dropped = 0
        try:
            with contextlib.redirect_stderr(errors):
                for action in actions:
                    kind = action[0]
                    if kind == "flush":
                        if gate.event_output is not None:
                            gate.event_output.flush()
                        continue
                    if kind == "overflow":
                        gate._handle_event(og.FanEvent(og.FAN_Q_OVERFLOW, -1, 0))
                        continue
                    _, relative, *rest = action
                    options = rest[0] if rest else {}
                    self.clock += options.get("delay", 0.1)
                    local = case / "files" / relative
                    local.parent.mkdir(parents=True, exist_ok=True)
                    local.write_bytes(options.get("content", CONTENT))
                    fd = os.open(local, os.O_RDONLY)
                    reported = options.get("reported", f"{USER}/{relative}")

                    def readlink(path, *args, **kwargs):
                        if os.fspath(path) == f"/proc/self/fd/{fd}":
                            return reported
                        return real_readlink(path, *args, **kwargs)

                    with mock.patch.object(og.os, "readlink", side_effect=readlink), \
                            mock.patch.object(og.time, "time", return_value=self.clock):
                        gate._handle_event(og.FanEvent(
                            og.FAN_CLOSE_WRITE, fd, options.get("pid", PID)))
                    if gate.event_output is not None and queue != 2:
                        gate.event_output.flush()
        finally:
            if gate.event_output is not None:
                dropped = gate.event_output.dropped
            with contextlib.redirect_stderr(errors):
                gate.close()
            os.close(r)
            os.close(w)
        self.assertEqual(responses, [])
        self.last_dropped = dropped
        self.last_errors = errors.getvalue()
        if enabled:
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
        return out

    def consume(self, events, receipts=False, store=None):
        self.counter += 1
        folder = events.parent / f"consumer-{self.counter}"
        folder.mkdir(mode=0o700)
        alerts = folder / "alerts.jsonl"
        normalized = folder / "normalized.jsonl"
        if store is None:
            store = folder / "receipts" / "receipts.jsonl"
        before = events.read_bytes()
        args = [events, "--strict", "--events-out", normalized, "--alerts-out", alerts]
        if receipts:
            args += ["--receipts-store", store]
        result = self.run_cli("event_consumer.py", *args)
        self.assertIn(result.returncode, (0, 1), result.stdout + result.stderr)
        self.assertEqual(result.stderr, "")
        summary = json.loads(result.stdout)
        self.assertEqual(summary["malformed_lines"], 0)
        self.assertEqual(summary["records"], len(read_rows(events)))
        self.assertEqual(result.returncode, 1 if summary["alerts_emitted"] else 0)
        self.assertEqual(summary["alerts_emitted"], len(read_rows(alerts)))
        self.assertEqual(events.read_bytes(), before)
        if not receipts:
            self.assertNotIn("receipts_written", summary)
            self.assertFalse(store.parent.exists())
        else:
            self.assertEqual(summary["receipt_write_failures"], 0)
            self.assertEqual(summary["receipts_written"], len(read_rows(alerts)))
        return {
            "summary": summary,
            "alerts": read_rows(alerts),
            "normalized": read_rows(normalized),
            "alerts_path": alerts,
            "store": store,
        }

    def center(self, store):
        args = ["--receipts-store", store]
        for flag in ("broker-status", "defs-dir", "keys-dir", "quarantine-dir",
                     "alerts-log", "exclusions-file"):
            args += ["--" + flag, self.base / ("unused-" + flag)]
        result = self.run_cli("security_center_status.py", *args)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return json.loads(result.stdout)["app_receipts"]

    def assert_private(self, data):
        text = data if isinstance(data, str) else json.dumps(data)
        for secret in (USER, str(self.base), "synthetic-writer", "private-",
                       "Documents", ".config/autostart", CONTENT.decode().strip()):
            self.assertNotIn(secret, text)

    def check_receipts(self, result, rules):
        store = result["store"]
        receipts = read_rows(store)
        self.assertEqual([a["rule_id"] for a in result["alerts"]], rules)
        self.assertEqual(len(receipts), len(rules))
        for receipt, alert in zip(receipts, result["alerts"]):
            self.assertEqual(receipt["app_id"], "app-example.scope")
            self.assertEqual(receipt["event_type"], "file_touch_summary")
            self.assertIn(alert["rule_id"], receipt["summary"])
            self.assertFalse(receipt["telemetry_enabled"])
        if receipts:
            self.assert_private(store.read_text(encoding="utf-8"))
            center = self.center(store)
            self.assertEqual(center["status"], "ok")
            self.assertEqual(center["total_count"], len(receipts))
            self.assertEqual(
                sorted(r["summary"] for r in center["receipts"]),
                sorted(r["summary"] for r in receipts),
            )
            self.assert_private(center)
            query = self.run_cli("app_receipts.py", "--path", store, "query")
            self.assertEqual(query.returncode, 0, query.stdout + query.stderr)
            self.assert_private(query.stdout)
            for rule in rules:
                self.assertIn(rule, query.stdout)
        else:
            self.assertFalse(store.exists())

        reader = self.run_cli("behavioural_cli.py", "alerts", "--json", result["alerts_path"])
        self.assertEqual(reader.returncode, 0, reader.stdout + reader.stderr)
        for rule in rules:
            self.assertIn(rule, reader.stdout)

    def burst(self, count=12):
        extensions = (".docx", ".pdf", ".txt", ".xlsx")
        return [
            ("write", f"Documents/private-document-{i}{extensions[i % len(extensions)]}")
            for i in range(count)
        ]

    def test_document_burst_creates_alert_and_optional_redacted_receipt(self):
        below = self.produce(self.burst(11))
        self.check_receipts(self.consume(below, receipts=True), [])

        events = self.produce(self.burst(15))
        produced = read_rows(events)
        self.assertEqual(len(produced), 15)
        for row in produced:
            self.assertEqual((row["source"], row["kind"]), ("fanotify", "write"))
            self.assertEqual((row["pid"], row["ppid"], row["uid"]), (PID, 77, 1000))
            self.assertNotIn("bytes_written", row)

        default = self.consume(events)
        enabled = self.consume(events, receipts=True)
        self.check_receipts(enabled, ["WCOS-BEH-001"])
        self.assertEqual(default["alerts"], enabled["alerts"])
        alert = enabled["alerts"][0]
        self.assertEqual(alert["severity"], "high")
        self.assertEqual(alert["pid"], PID)
        self.assertEqual(alert["evidence"]["distinct_documents"], 12)
        self.assertEqual(enabled["summary"]["ring_drops"], 0)

    def test_startup_writes_create_alerts_and_redacted_receipts(self):
        for relative in (
            ".config/autostart/private-launch.desktop",
            ".config/systemd/user/private-service.service",
            ".wine/drive_c/users/sample/Start Menu/Programs/Startup/private-start.exe",
        ):
            with self.subTest(relative=relative):
                events = self.produce([("write", relative)])
                default = self.consume(events)
                enabled = self.consume(events, receipts=True)
                self.check_receipts(enabled, ["WCOS-BEH-002"])
                self.assertEqual(default["alerts"], enabled["alerts"])
                self.assertEqual(enabled["alerts"][0]["pid"], PID)
                self.assertEqual(enabled["alerts"][0]["evidence"]["path"], f"{USER}/{relative}")

    def test_ordinary_writes_create_no_alerts_or_receipts(self):
        actions = [
            ("write", "Documents/private-note.txt"),
            ("write", "Documents/private-budget.xlsx"),
            ("write", "Pictures/private-photo.png"),
        ]
        actions += [("write", "Documents/private-note.txt")] * 15
        actions += [("write", f"project/build/private-output-{i}.txt") for i in range(15)]
        actions += [("write", f"project/private-source-{i}.py") for i in range(15)]
        actions += [
            ("write", ".config/private-settings.ini"),
            ("write", ".config/systemd/user/private-readme.txt"),
        ]
        events = self.produce(actions)
        self.assertEqual(len(read_rows(events)), len(actions))
        self.assertEqual(self.consume(events)["alerts"], [])
        self.check_receipts(self.consume(events, receipts=True), [])

        # Writes spread beyond the detection window, or split across processes,
        # are not a single rapid burst.
        spaced = [
            ("write", f"Documents/private-spaced-{i}.txt", {"delay": 11})
            for i in range(15)
        ]
        self.check_receipts(self.consume(self.produce(spaced), receipts=True), [])
        split = [
            ("write", f"Documents/private-split-{i}.txt",
             {"pid": PID if i % 2 == 0 else OTHER_PID})
            for i in range(14)
        ]
        self.check_receipts(self.consume(self.produce(split), receipts=True), [])

    def test_dropped_counts_reach_consumer_without_changing_alerts(self):
        actions = [
            ("write", "Documents/private-first.txt"),
            ("write", "Documents/private-second.txt"),
            ("write", "Documents/private-dropped-a.txt"),
            ("write", "Documents/private-dropped-b.txt"),
            ("write", "Documents/private-dropped-c.txt"),
            ("flush",),
            ("write", ".config/autostart/private-launch.desktop"),
            ("flush",),
            ("overflow",),
            ("write", "Documents/private-last.txt", {"pid": 9999}),
            ("write", "Documents/private-last.txt"),
        ]
        events = self.produce(actions, queue=2)
        produced = read_rows(events)
        self.assertEqual(self.last_dropped, 5)
        self.assertEqual([r["ring_drops"] for r in produced], [3, 0, 0, 2])
        self.assertIn("dropped=5 unreported=0", self.last_errors)

        default = self.consume(events)
        enabled = self.consume(events, receipts=True)
        for result in (default, enabled):
            self.assertEqual(result["summary"]["ring_drops"], 5)
        self.check_receipts(enabled, ["WCOS-BEH-002"])

        # A later consumer run adds its receipts to the same store.
        burst = self.produce(self.burst())
        later = self.consume(burst, receipts=True, store=enabled["store"])
        self.assertEqual(later["summary"]["ring_drops"], 0)
        self.assertEqual(len(read_rows(enabled["store"])), 2)
        self.assert_private(self.center(enabled["store"]))

    def test_disabled_gate_output_and_missing_byte_counts(self):
        disabled = self.produce(self.burst(), enabled=False)
        self.assertFalse(disabled.exists())

        large = b"x" * (1024 * 1024)
        actions = [
            ("write", "Documents/private-large.txt", {"content": large}),
            ("write", "Documents/private-small.txt", {"content": b"x"}),
        ]
        events = self.produce(actions)
        produced = read_rows(events)
        self.assertEqual(len(produced), 2)
        for row in produced:
            self.assertNotIn("bytes_written", row)
        result = self.consume(events, receipts=True)
        self.assertEqual([r["bytes_written"] for r in result["normalized"]], [0, 0])
        self.check_receipts(result, [])

        # Supplying byte counts only in a comparison copy must give the same
        # alerts: the current write rules count distinct documents and locations.
        comparison = events.parent / "with-byte-counts.jsonl"
        comparison.write_text(
            "".join(json.dumps(dict(row, bytes_written=size)) + "\n"
                    for row, size in zip(produced, (len(large), 1))),
            encoding="utf-8",
        )
        comparison.chmod(0o600)
        compared = self.consume(comparison, receipts=True)
        self.assertEqual([r["bytes_written"] for r in compared["normalized"]],
                         [len(large), 1])
        self.assertEqual(compared["alerts"], result["alerts"])

        burst = self.produce(self.burst())
        burst_copy = burst.parent / "with-byte-counts.jsonl"
        burst_copy.write_text(
            "".join(json.dumps(dict(row, bytes_written=len(CONTENT))) + "\n"
                    for row in read_rows(burst)),
            encoding="utf-8",
        )
        burst_copy.chmod(0o600)
        self.assertEqual(
            self.consume(burst)["alerts"],
            self.consume(burst_copy)["alerts"],
        )


if __name__ == "__main__":
    unittest.main()
