#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only integration: Wine-attributed open-gate writes to alerts and receipts."""
from __future__ import annotations

import contextlib
import copy
import importlib.util
import io
import json
import os
from pathlib import Path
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
    "wcos_wine_integration_open_gate", SP / "wcos_open_gate.py")
og = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = og
_spec.loader.exec_module(og)

A = 4201
B = 4202
UNKNOWN = 4203
BOOT = "01234567-89ab-cdef-0123-456789abcdef"
OTHER_BOOT = "11234567-89ab-cdef-0123-456789abcdef"
USER = "/home/synthetic-writer"
LINUX_APP = "app-wine.scope"
EDITOR = "wine:editor.exe"
ARCHIVE = "wine:archive.exe"


def rows(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


class Captured(Exception):
    pass


class WineAttributionAlertsIntegrationContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-wine-alerts-", dir="/tmp")
        self.addCleanup(td.cleanup)
        self.base = Path(td.name).resolve()
        self.proc = self.base / "proc"
        self.proc.mkdir()
        self.set_boot(BOOT)
        for pid in (A, B, UNKNOWN):
            self.set_process(pid)
        self.env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        self.env.update(HOME=str(self.base), TMPDIR=str(self.base),
                        PYTHONDONTWRITEBYTECODE="1")
        self.counter = 0
        self.start = float(int(time.time()) - 120)
        self.clock = self.start
        self.mapping_dir = self.base / "mapping"
        self.mapping_dir.mkdir(mode=0o700)
        self.mapping = self.mapping_dir / "wine-map.json"
        self.doc = {
            "schema": "wcos.wine.mapping.v1",
            "boot_id": BOOT,
            "processes": [
                self.entry(A, 100, "Editor.exe", "alpha"),
                self.entry(B, 100, "Archive.exe", "beta"),
            ],
        }
        self.save_mapping()

    def entry(self, pid, start, name, prefix):
        return {
            "pid": pid,
            "process_start_time": start,
            "uid": 1000,
            "wineserver_pid": 4100 if pid == A else 4101,
            "prefix": f"/srv/hidden-prefix-{prefix}",
            "pe_path": "D:\\HiddenPrograms\\" + name,
        }

    def save_mapping(self):
        fd = os.open(self.mapping, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(self.doc, f)

    def set_boot(self, boot):
        path = self.proc / "sys/kernel/random/boot_id"
        path.parent.mkdir(parents=True, exist_ok=True)
        if boot is None:
            path.unlink(missing_ok=True)
        else:
            path.write_text(boot + "\n", encoding="ascii")

    def set_process(self, pid, start=100, uid=1000):
        p = self.proc / str(pid)
        p.mkdir(exist_ok=True)
        fields = ["S", "77"] + ["0"] * 17 + [str(start)] + ["0"] * 5
        (p / "stat").write_text(f"{pid} (sample) " + " ".join(fields) + "\n")
        (p / "status").write_text(
            f"Name:\tsample\nPid:\t{pid}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
        (p / "cgroup").write_text(f"0::/wcos.slice/{LINUX_APP}\n")
        if not (p / "exe").is_symlink():
            (p / "exe").symlink_to("/usr/bin/wine64")

    def new_dir(self):
        self.counter += 1
        path = self.base / f"case-{self.counter}"
        path.mkdir(mode=0o700)
        return path

    def cli(self, script, *args):
        return subprocess.run(
            [sys.executable, "-B", "-W", "error::ResourceWarning",
             str(SP / script), *map(str, args)],
            cwd=self.base, env=self.env, capture_output=True, text=True,
            timeout=30, check=False,
        )

    def gate_config(self, case, out, identity):
        """Use the gate's command-line entry point and capture its resulting config."""
        config = case / "gate.json"
        config.write_text(json.dumps({
            "enabled": True, "mark_paths": [], "system_root": "",
            "broker_socket": str(case / "missing-broker"),
        }), encoding="utf-8")
        config.chmod(0o600)
        argv = ["run", "--config", str(config), "--events-out", str(out)]
        if identity:
            argv.append("--events-process-identity")
        captured = []

        def capture(cfg, *_args, **_kwargs):
            captured.append(cfg)
            raise Captured()

        r, w = os.pipe()
        old_umask = os.umask(0o077)
        try:
            with mock.patch.object(og, "inherited_fds", return_value={}), \
                    mock.patch.object(og, "fanotify_init", return_value=r), \
                    mock.patch.object(og, "OpenGate", side_effect=capture):
                with self.assertRaises(Captured):
                    og.main(argv)
        finally:
            os.umask(old_umask)
            os.close(r)
            os.close(w)
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0].events_process_identity, identity)
        return captured[0]

    def produce(self, actions, identity=True):
        case = self.new_dir()
        out = case / "events.jsonl"
        cfg = self.gate_config(case, out, identity)
        r, w = os.pipe()
        os.set_blocking(r, False)
        responses = []
        gate = og.OpenGate(
            cfg, r, proc_root=str(self.proc),
            write_response_fn=lambda _fd, payload: responses.append(payload),
            events_worker=False,
        )
        real_readlink = os.readlink
        try:
            for action in actions:
                if action[0] == "process":
                    _, pid, changes = action
                    self.set_process(pid, **changes)
                    continue
                _, pid, relative = action[:3]
                self.clock = action[3] if len(action) > 3 else self.clock + 0.1
                local = case / "synthetic-file"
                local.write_bytes(b"synthetic hidden document content\n")
                fd = os.open(local, os.O_RDONLY)

                def readlink(path, *args, **kwargs):
                    if os.fspath(path) == f"/proc/self/fd/{fd}":
                        return f"{USER}/{relative}"
                    return real_readlink(path, *args, **kwargs)

                with mock.patch.object(og.os, "readlink", side_effect=readlink), \
                        mock.patch.object(og.time, "time", return_value=self.clock):
                    gate._handle_event(og.FanEvent(og.FAN_CLOSE_WRITE, fd, pid))
                gate.event_output.flush()
            self.assertEqual(gate.event_output.dropped, 0)
        finally:
            with contextlib.redirect_stderr(io.StringIO()):
                gate.close()
            os.close(r)
            os.close(w)
        self.assertEqual(responses, [])
        return out

    def consume(self, events, mapped=True, receipts=True, mapping=None):
        folder = self.new_dir()
        alerts = folder / "alerts.jsonl"
        normalized = folder / "normalized.jsonl"
        store = folder / "receipts" / "receipts.jsonl"
        args = [events, "--strict", "--events-out", normalized, "--alerts-out", alerts]
        if mapped:
            args += ["--wine-map", mapping or self.mapping]
        if receipts:
            args += ["--receipts-store", store]
        before = events.read_bytes()
        mapping_before = self.mapping.read_bytes()
        result = self.cli("event_consumer.py", *args)
        self.assertIn(result.returncode, (0, 1), result.stdout + result.stderr)
        self.assertEqual(result.stderr, "")
        summary = json.loads(result.stdout)
        self.assertEqual(summary["malformed_lines"], 0)
        self.assertEqual(summary["records"], len(rows(events)))
        alert_rows = rows(alerts)
        self.assertEqual(result.returncode, 1 if alert_rows else 0)
        self.assertEqual(summary["alerts_emitted"], len(alert_rows))
        self.assertEqual(events.read_bytes(), before)
        self.assertEqual(self.mapping.read_bytes(), mapping_before)
        if mapped:
            attributed = sum(
                1 for e in rows(normalized) if e["app_id"].startswith("wine:"))
            self.assertEqual(summary["wine_mapping_attributed"], attributed)
            self.assertEqual(summary["wine_mapping_unattributed"],
                             len(rows(events)) - attributed)
        else:
            self.assertNotIn("wine_mapping_attributed", summary)
            self.assertNotIn("wine_mapping_unattributed", summary)
        if receipts:
            self.assertEqual(summary["receipt_write_failures"], 0)
            self.assertEqual(summary["receipts_written"], len(alert_rows))
        else:
            self.assertNotIn("receipts_written", summary)
            self.assertFalse(store.parent.exists())
        return {
            "alerts": alert_rows,
            "events": rows(normalized),
            "receipts": rows(store),
            "store": store,
            "summary": summary,
            "stdout": result.stdout,
        }

    def assert_redacted(self, data):
        text = data if isinstance(data, str) else json.dumps(data)
        for secret in (
            str(self.base), USER, "synthetic-writer", "hidden-prefix",
            "HiddenPrograms", "HiddenDocuments", "hidden-document",
            ".config/autostart", "hidden-launch", "wine_prefix", "wine_pe_path",
            "synthetic hidden document content",
        ):
            self.assertNotIn(secret, text)

    def verify(self, result, expected):
        """Expected entries are (rule, pid, application ID)."""
        actual = [(a["rule_id"], a["pid"], a["app_id"]) for a in result["alerts"]]
        self.assertEqual(actual, expected)
        self.assertEqual(len(result["receipts"]), len(expected))
        for alert, receipt in zip(result["alerts"], result["receipts"]):
            # Receipt identifiers use a dot where alert identifiers use a colon.
            receipt_ids = {
                EDITOR: "wine.editor.exe",
                ARCHIVE: "wine.archive.exe",
                LINUX_APP: LINUX_APP,
            }
            self.assertEqual(receipt["app_id"], receipt_ids[alert["app_id"]])
            self.assertEqual(receipt["event_type"], "file_touch_summary")
            self.assertIn(alert["rule_id"], receipt["summary"])
            self.assertFalse(receipt["telemetry_enabled"])
            if alert["app_id"] == LINUX_APP:
                self.assertNotIn("wine_prefix", alert["evidence"])
                self.assertNotIn("wine_pe_path", alert["evidence"])
                self.assertEqual(alert.get("exe", "/usr/bin/wine64"), "/usr/bin/wine64")
        if result["receipts"]:
            self.assert_redacted(result["store"].read_text(encoding="utf-8"))
            args = ["--receipts-store", result["store"]]
            for flag in ("broker-status", "defs-dir", "keys-dir", "quarantine-dir",
                         "alerts-log", "exclusions-file"):
                args += ["--" + flag, self.base / ("unused-" + flag)]
            status = self.cli("security_center_status.py", *args)
            self.assertEqual(status.returncode, 0, status.stdout + status.stderr)
            center = json.loads(status.stdout)["app_receipts"]
            self.assertEqual(center["status"], "ok")
            self.assertEqual(center["total_count"], len(expected))
            self.assertEqual(
                sorted((r["app_id"], r["summary"]) for r in center["receipts"]),
                sorted((r["app_id"], r["summary"]) for r in result["receipts"]),
            )
            self.assert_redacted(center)
            query = self.cli("app_receipts.py", "--path", result["store"], "query")
            self.assertEqual(query.returncode, 0, query.stdout + query.stderr)
            self.assert_redacted(query.stdout)
        else:
            self.assertFalse(result["store"].exists())
        self.assert_redacted(result["stdout"])

    def startup(self, pid, *ts):
        return ("write", pid, ".config/autostart/hidden-launch.desktop", *ts)

    def burst(self, pid, count=12, offset=0):
        return [
            ("write", pid, f"HiddenDocuments/hidden-document-{pid}-{i}.txt")
            for i in range(offset, offset + count)
        ]

    def test_two_windows_apps_have_separate_alerts_and_receipts(self):
        actions = []
        for a, b in zip(self.burst(A), self.burst(B)):
            actions += [a, b]
        actions += [self.startup(A), self.startup(B), self.startup(UNKNOWN)]
        events = self.produce(actions)
        produced = rows(events)
        self.assertEqual(len(produced), 27)
        for event in produced:
            self.assertEqual(event["process_start_time"], 100)
            self.assertEqual(event["boot_id"], BOOT)

        expected = [
            ("WCOS-BEH-001", A, EDITOR),
            ("WCOS-BEH-001", B, ARCHIVE),
            ("WCOS-BEH-002", A, EDITOR),
            ("WCOS-BEH-002", B, ARCHIVE),
            ("WCOS-BEH-002", UNKNOWN, LINUX_APP),
        ]
        enabled = self.consume(events)
        self.verify(enabled, expected)
        by_pid = {e["pid"]: e for e in self.doc["processes"]}
        for alert in enabled["alerts"][:4]:
            entry = by_pid[alert["pid"]]
            self.assertEqual(alert["evidence"]["wine_prefix"], entry["prefix"])
            self.assertEqual(alert["evidence"]["wine_pe_path"], entry["pe_path"])
        for event in enabled["events"]:
            wanted = {A: EDITOR, B: ARCHIVE, UNKNOWN: LINUX_APP}[event["pid"]]
            self.assertEqual(event["app_id"], wanted)

        default = self.consume(events, receipts=False)
        self.assertEqual(default["alerts"], enabled["alerts"])
        self.assertEqual(default["events"], enabled["events"])

    def test_partial_bursts_from_two_apps_are_not_combined(self):
        actions = []
        for a, b in zip(self.burst(A, 11), self.burst(B, 11)):
            actions += [a, b]
        self.verify(self.consume(self.produce(actions)), [])

    def test_reused_pid_does_not_inherit_attribution_or_document_counts(self):
        actions = self.burst(A, 11)
        actions += [("process", A, {"start": 200})]
        actions += [self.startup(A)]
        actions += self.burst(A, 12, offset=11)
        actions += [self.startup(B)]
        events = self.produce(actions)
        self.assertEqual(rows(events)[0]["process_start_time"], 100)
        self.assertEqual(rows(events)[11]["process_start_time"], 200)

        stale = self.consume(events)
        self.verify(stale, [
            ("WCOS-BEH-002", A, LINUX_APP),
            ("WCOS-BEH-001", A, LINUX_APP),
            ("WCOS-BEH-002", B, ARCHIVE),
        ])
        self.assertEqual(stale["alerts"][1]["evidence"]["distinct_documents"], 12)

        # The launcher can retain both generations of the same PID.
        self.doc["processes"].append(self.entry(A, 200, "Archive.exe", "beta"))
        self.save_mapping()
        self.verify(self.consume(events), [
            ("WCOS-BEH-002", A, ARCHIVE),
            ("WCOS-BEH-001", A, ARCHIVE),
            ("WCOS-BEH-002", B, ARCHIVE),
        ])

    def test_different_boot_or_user_leaves_writes_unattributed(self):
        for boot in (OTHER_BOOT, None):
            with self.subTest(boot=boot):
                self.set_boot(boot)
                events = self.produce([self.startup(A), *self.burst(B)])
                result = self.consume(events)
                self.verify(result, [
                    ("WCOS-BEH-002", A, LINUX_APP),
                    ("WCOS-BEH-001", B, LINUX_APP),
                ])
                self.assertEqual({e["app_id"] for e in result["events"]}, {LINUX_APP})

        self.set_boot(BOOT)
        events = self.produce([
            self.startup(A),
            ("process", A, {"uid": 1001}),
            self.startup(A),
            *self.burst(A),
            self.startup(B),
        ])
        self.assertEqual(rows(events)[1]["uid"], 1001)
        result = self.consume(events)
        self.verify(result, [
            ("WCOS-BEH-002", A, EDITOR),
            ("WCOS-BEH-002", A, LINUX_APP),
            ("WCOS-BEH-001", A, LINUX_APP),
            ("WCOS-BEH-002", B, ARCHIVE),
        ])
        self.assertEqual(
            [e["app_id"] for e in result["events"]],
            [EDITOR] + [LINUX_APP] * 13 + [ARCHIVE],
        )

    def test_mapping_applies_only_within_its_validity_interval(self):
        begin = self.start + 10
        end = self.start + 20
        self.doc["processes"][0].update(valid_from=begin, valid_until=end)
        self.save_mapping()
        events = self.produce([
            self.startup(A, begin - 1),
            self.startup(A, begin),
            self.startup(A, end - 1),
            self.startup(A, end),
            self.startup(A, end + 1),
            self.startup(B, end + 2),
        ])
        result = self.consume(events)
        self.assertEqual(
            [e["app_id"] for e in result["events"]],
            [LINUX_APP, EDITOR, EDITOR, LINUX_APP, LINUX_APP, ARCHIVE],
        )
        # Repeated startup alerts from the same process are suppressed only
        # while that process keeps the same attribution.
        self.assertEqual(
            [(a["pid"], a["app_id"]) for a in result["alerts"]],
            [(A, LINUX_APP), (A, EDITOR), (A, LINUX_APP), (B, ARCHIVE)],
        )
        self.verify(result, [
            ("WCOS-BEH-002", A, LINUX_APP),
            ("WCOS-BEH-002", A, EDITOR),
            ("WCOS-BEH-002", A, LINUX_APP),
            ("WCOS-BEH-002", B, ARCHIVE),
        ])

        # A process that replaces its program gets the new application's identity.
        replacement = copy.deepcopy(self.doc["processes"][0])
        replacement.update(
            pe_path="D:\\HiddenPrograms\\Archive.exe",
            prefix="/srv/hidden-prefix-beta",
            valid_from=end,
        )
        replacement.pop("valid_until")
        self.doc["processes"].append(replacement)
        self.save_mapping()
        replaced = self.consume(events)
        self.assertEqual(
            [e["app_id"] for e in replaced["events"]],
            [LINUX_APP, EDITOR, EDITOR, ARCHIVE, ARCHIVE, ARCHIVE],
        )
        self.verify(replaced, [
            ("WCOS-BEH-002", A, LINUX_APP),
            ("WCOS-BEH-002", A, EDITOR),
            ("WCOS-BEH-002", A, ARCHIVE),
            ("WCOS-BEH-002", B, ARCHIVE),
        ])

    def test_attribution_is_disabled_by_default(self):
        self.assertFalse(og.GateConfig().events_process_identity)
        plain = self.produce([self.startup(A), *self.burst(B)], identity=False)
        for event in rows(plain):
            self.assertNotIn("process_start_time", event)
            self.assertNotIn("boot_id", event)
        expected = [
            ("WCOS-BEH-002", A, LINUX_APP),
            ("WCOS-BEH-001", B, LINUX_APP),
        ]
        self.verify(self.consume(plain), expected)
        self.verify(self.consume(plain, mapped=False), expected)

        identified = self.produce([self.startup(A), *self.burst(B)])
        disabled = self.consume(identified, mapped=False)
        self.verify(disabled, expected)
        self.assertEqual({e["app_id"] for e in disabled["events"]}, {LINUX_APP})
        self.verify(self.consume(identified), [
            ("WCOS-BEH-002", A, EDITOR),
            ("WCOS-BEH-001", B, ARCHIVE),
        ])

        # Disabling attribution means the consumer does not read a mapping at all.
        self.mapping.write_text("not json", encoding="utf-8")
        self.verify(self.consume(identified, mapped=False), expected)

        folder = self.new_dir()
        store = folder / "receipts" / "receipts.jsonl"
        failed = self.cli(
            "event_consumer.py", identified, "--strict",
            "--wine-map", self.mapping, "--receipts-store", store,
            "--alerts-out", folder / "alerts.jsonl",
        )
        self.assertEqual(failed.returncode, 2, failed.stdout + failed.stderr)
        self.assertFalse(store.exists())
        self.assertFalse((folder / "alerts.jsonl").exists())


if __name__ == "__main__":
    unittest.main()
