#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for optional Wine attribution from a private trusted mapping."""
from __future__ import annotations

import copy
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
SP = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location("wcos_wine_mapping_test_" + name, SP / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


og = load("wcos_open_gate")
ec = load("event_consumer")
BOOT = "01234567-89ab-cdef-0123-456789abcdef"
OTHER_BOOT = "11234567-89ab-cdef-0123-456789abcdef"
STARTUP = "/srv/example/.config/autostart/example.desktop"


class WineMappingContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-wine-map-", dir="/tmp")
        self.addCleanup(td.cleanup)
        self.base = Path(td.name).resolve()
        self.private = self.base / "private"
        self.private.mkdir(mode=0o700)
        self.mapping = self.private / "wine.json"
        self.doc = {
            "schema": "wcos.wine.mapping.v1",
            "boot_id": BOOT,
            "processes": [
                self.entry(4201, 100, "C:\\Tools\\Editor.exe"),
                self.entry(4202, 200, "C:\\Tools\\Archive.exe"),
            ],
        }
        self.save()

    @staticmethod
    def entry(pid, start, pe):
        return {
            "pid": pid, "process_start_time": start, "uid": 1000,
            "wineserver_pid": 4100, "prefix": "/srv/wine/example", "pe_path": pe,
        }

    def save(self, doc=None):
        fd = os.open(self.mapping, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(self.doc if doc is None else doc, f)

    def event(self, **changes):
        rec = {
            "schema": "wcos.security.event.v1", "ts": 1000.0,
            "source": "fanotify", "kind": "write", "pid": 4201,
            "uid": 1000, "app_id": "app-wine.scope", "exe": "/usr/bin/wine64",
            "path": STARTUP, "process_start_time": 100, "boot_id": BOOT,
        }
        rec.update(changes)
        return rec

    def consumer(self):
        return ec.EventConsumer(wine_mapping=self.mapping)

    def cli(self, events, *args):
        data = "".join(json.dumps(e) + "\n" for e in events)
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env.update(HOME="/nonexistent", PYTHONDONTWRITEBYTECODE="1")
        return subprocess.run(
            [sys.executable, "-B", "-W", "error::ResourceWarning",
             str(SP / "event_consumer.py"), "-", "--strict", *map(str, args)],
            input=data, cwd=self.base, env=env, capture_output=True, text=True, timeout=30)

    def assert_unattributed(self, consumer, event):
        pe, alerts = consumer.consume_record(event)
        self.assertEqual(pe.app_id, "app-wine.scope")
        self.assertEqual(pe.exe, "/usr/bin/wine64")
        for alert in alerts:
            self.assertFalse(alert["app_id"].startswith("wine:"))
            self.assertNotIn("wine_pe_path", alert["evidence"])

    def test_disabled_by_default(self):
        consumer = ec.EventConsumer()
        self.assertIsNone(consumer.wine_mapping)
        self.assert_unattributed(consumer, self.event())
        result = self.cli([self.event()])
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertNotIn("wine_mapping_attributed", json.loads(result.stdout))
        self.assertFalse(og.GateConfig.parse(b"{}").events_process_identity)

    def test_matches_each_process_and_alerts(self):
        consumer = self.consumer()
        for event, app, pe in (
            (self.event(), "wine:editor.exe", "C:\\Tools\\Editor.exe"),
            (self.event(pid=4202, process_start_time=200), "wine:archive.exe", "C:\\Tools\\Archive.exe"),
        ):
            pevent, alerts = consumer.consume_record(event)
            self.assertEqual((pevent.app_id, pevent.exe), (app, pe))
            self.assertEqual(len(alerts), 1)
            self.assertEqual(alerts[0]["app_id"], app)
            self.assertEqual(alerts[0]["evidence"]["wine_pe_path"], pe)

    def test_reused_unknown_and_mismatched_processes(self):
        consumer = self.consumer()
        consumer.consume_record(self.event())
        self.assert_unattributed(consumer, self.event(process_start_time=101))
        _, alerts = consumer.consume_record(self.event(process_start_time=102))
        self.assertEqual(alerts[0]["app_id"], "app-wine.scope")
        self.assert_unattributed(consumer, self.event(pid=9999))
        self.assert_unattributed(consumer, self.event(uid=1001))
        self.assert_unattributed(consumer, self.event(boot_id=OTHER_BOOT))
        for key in ("process_start_time", "boot_id", "uid"):
            event = self.event()
            del event[key]
            self.assert_unattributed(consumer, event)

    def test_mapping_is_authoritative_for_write_events(self):
        consumer = self.consumer()
        embedded = {
            "pid": 4201, "wineserver_pid": 4100,
            "prefix": "/srv/wine/other", "pe_path": "C:\\Tools\\Other.exe",
        }
        consumer.consume_record(self.event(source="bpf_lsm", kind="exec", wine=embedded))
        self.assert_unattributed(consumer, self.event(process_start_time=999, wine=embedded))
        pe, _ = consumer.consume_record(self.event(wine=embedded))
        self.assertEqual(pe.app_id, "wine:editor.exe")
        pe, _ = consumer.consume_record(self.event(pid=9999, app_id="wine:other.exe"))
        self.assertEqual(pe.app_id, "unknown")

    def test_pid_generations_and_time_intervals(self):
        doc = copy.deepcopy(self.doc)
        doc["processes"][0]["valid_until"] = 1001
        second = self.entry(4201, 100, "C:\\Tools\\Second.exe")
        second["valid_from"] = 1001
        doc["processes"].extend([second, self.entry(4201, 101, "C:\\Tools\\New.exe")])
        self.save(doc)
        consumer = self.consumer()
        self.assertEqual(consumer.consume_record(self.event())[0].app_id, "wine:editor.exe")
        self.assertEqual(consumer.consume_record(self.event(ts=1001))[0].app_id, "wine:second.exe")
        self.assertEqual(consumer.consume_record(self.event(process_start_time=101))[0].app_id, "wine:new.exe")
        doc["processes"].append(self.entry(4201, 100, "C:\\Tools\\Overlap.exe"))
        self.save(doc)
        with self.assertRaisesRegex(ValueError, "overlapping"):
            self.consumer()

    def test_unsafe_mapping_files_are_rejected(self):
        self.mapping.chmod(0o644)
        with self.assertRaises(ValueError):
            self.consumer()
        self.mapping.chmod(0o600)
        self.private.chmod(0o755)
        with self.assertRaises(ValueError):
            self.consumer()
        self.private.chmod(0o700)

        link = self.private / "link.json"
        link.symlink_to(self.mapping)
        with self.assertRaises(OSError):
            ec.EventConsumer(wine_mapping=link)
        dirlink = self.base / "dirlink"
        dirlink.symlink_to(self.private, target_is_directory=True)
        with self.assertRaises(OSError):
            ec.EventConsumer(wine_mapping=dirlink / "wine.json")

        hard = self.private / "hard.json"
        os.link(self.mapping, hard)
        with self.assertRaises(ValueError):
            self.consumer()
        hard.unlink()

        fifo = self.private / "fifo"
        os.mkfifo(fifo, 0o600)
        with self.assertRaises(ValueError):
            ec.EventConsumer(wine_mapping=fifo)

        if os.geteuid() == 0:
            os.chown(self.mapping, 65534, 65534)
            try:
                with self.assertRaises(ValueError):
                    self.consumer()
            finally:
                os.chown(self.mapping, 0, 0)

    def test_invalid_mapping_fails_before_output(self):
        invalid = [
            b"{",
            b'{"schema":"a","schema":"b"}',
            b" " * (ec.WINE_MAPPING_MAX_BYTES + 1),
        ]
        for change in (
            {"process_start_time": True}, {"pid": 0}, {"prefix": "relative"},
            {"pe_path": "relative.exe"}, {"unknown": 1},
        ):
            doc = copy.deepcopy(self.doc)
            doc["processes"][0].update(change)
            invalid.append(json.dumps(doc).encode())
        for data in invalid:
            with self.subTest(size=len(data)):
                self.mapping.write_bytes(data)
                output = self.base / "output.jsonl"
                result = self.cli([self.event()], "--wine-map", self.mapping, "--events-out", output)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertFalse(output.exists())
        self.mapping.unlink()
        result = self.cli([self.event()], "--wine-map", self.mapping)
        self.assertEqual(result.returncode, 2)

    def test_cli_outputs_receipts_and_preserves_mapping(self):
        events = self.base / "events.jsonl"
        alerts = self.base / "alerts.jsonl"
        receipts_dir = self.base / "receipts"
        receipts_dir.mkdir(mode=0o700)
        receipts = receipts_dir / "receipts.jsonl"
        result = self.cli(
            [self.event(ring_drops=2), self.event(pid=9999)],
            "--wine-map", self.mapping, "--events-out", events,
            "--alerts-out", alerts, "--receipts-store", receipts)
        self.assertEqual(result.returncode, 1, result.stderr)
        summary = json.loads(result.stdout)
        self.assertEqual(summary["wine_mapping_attributed"], 1)
        self.assertEqual(summary["wine_mapping_unattributed"], 1)
        self.assertEqual(summary["ring_drops"], 2)
        rows = [json.loads(line) for line in events.read_text().splitlines()]
        self.assertEqual([r["app_id"] for r in rows], ["wine:editor.exe", "app-wine.scope"])
        receipt_text = receipts.read_text()
        self.assertIn("wine.editor.exe", receipt_text)
        self.assertNotIn("/srv/wine/example", receipt_text)
        self.assertNotIn(STARTUP, receipt_text)

        original = self.mapping.read_bytes()
        for option in ("--events-out", "--alerts-out", "--receipts-store"):
            result = self.cli([self.event()], "--wine-map", self.mapping, option, self.mapping)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertEqual(self.mapping.read_bytes(), original)
        with self.assertRaises(ValueError):
            self.consumer().consume_jsonl_stream(io.BytesIO(b""), events_out_path=str(self.mapping))

    def test_gate_optionally_records_process_identity(self):
        proc = self.base / "proc"
        pdir = proc / "4201"
        pdir.mkdir(parents=True)
        boot = proc / "sys" / "kernel" / "random"
        boot.mkdir(parents=True)
        (boot / "boot_id").write_text(BOOT + "\n")
        (pdir / "status").write_text("Pid:\t4201\nUid:\t1000\t1000\t1000\t1000\n")
        (pdir / "cgroup").write_text("0::/wcos.slice/app-wine.scope\n")
        (pdir / "exe").symlink_to("/usr/bin/wine64")
        data = self.base / "document.txt"
        data.write_text("synthetic")

        def produce(name, enabled, start):
            fields = ["S", "77"] + ["0"] * 17 + [str(start)] + ["0"] * 5
            (pdir / "stat").write_text("4201 (sample ) process) " + " ".join(fields) + "\n")
            out = self.base / name
            cfg = og.GateConfig.parse(json.dumps({
                "events_out": str(out), "events_process_identity": enabled,
            }).encode())
            output = og.GateEventOutput(cfg, proc_root=str(proc), start_worker=False)
            fd = os.open(data, os.O_RDONLY)
            try:
                output.submit(og.FanEvent(og.FAN_CLOSE_WRITE, fd, 4201, og.FAN_NOPIDFD))
            finally:
                os.close(fd)
                output.close()
            return json.loads(out.read_text())

        default = produce("default.jsonl", False, 100)
        self.assertNotIn("process_start_time", default)
        self.assertNotIn("boot_id", default)
        first = produce("first.jsonl", True, 100)
        reused = produce("reused.jsonl", True, 101)
        self.assertEqual((first["process_start_time"], first["boot_id"]), (100, BOOT))
        consumer = self.consumer()
        self.assertEqual(consumer.consume_record(first)[0].app_id, "wine:editor.exe")
        self.assert_unattributed(consumer, reused)
        args = og.build_arg_parser().parse_args(["run", "--events-process-identity"])
        self.assertTrue(args.events_process_identity)
        with self.assertRaises(ValueError):
            og.GateConfig.parse(b'{"events_process_identity": 1}')

    def test_invalid_event_identity_is_malformed(self):
        for change in ({"process_start_time": -1}, {"process_start_time": True},
                       {"process_start_time": "100"}, {"boot_id": "bad"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.consumer().consume_record(self.event(**change))


if __name__ == "__main__":
    unittest.main()
