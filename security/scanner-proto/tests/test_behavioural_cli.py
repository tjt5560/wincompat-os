#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Unit, boundary, and fuzz tests for behavioural_cli.py (JSONL replay CLI + alert log reader)."""
import io
import json
import os
import random
import stat
import subprocess
import sys
import tempfile
import unittest

PROTO_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROTO_DIR)
import behavioural_cli as bcli
import behavioural_rules as br

CLI_PATH = os.path.join(PROTO_DIR, "behavioural_cli.py")


class TestBehaviouralCliReplayAndAlerts(unittest.TestCase):
    def test_end_to_end_replay_writes_0600_alerts_and_reader_filters_newest_first(self):
        with tempfile.TemporaryDirectory() as td:
            ev_path = os.path.join(td, "events.jsonl")
            al_path = os.path.join(td, "alerts.jsonl")
            lines = []
            # 1) Benign compile traffic (0 alerts)
            for i in range(20):
                lines.append(json.dumps({
                    "ts": 100.0 + i * 0.05, "kind": "write", "pid": 100, "uid": 1000,
                    "exe": "/usr/bin/gcc", "path": f"<box>/proj/build/a_{i}.o",
                }))
            # 2) Rapid document rewrite burst (WCOS-BEH-001, high)
            for i in range(8):
                lines.append(json.dumps({
                    "ts": 200.0 + i * 0.1, "kind": "write", "pid": 200, "uid": 1000,
                    "app_id": "wine:locker.exe", "exe": "/usr/bin/wine64",
                    "path": f"/home/wcos-user/Documents/f_{i}.docx",
                }))
            # 3) Startup persistence write (WCOS-BEH-002, high)
            lines.append(json.dumps({
                "ts": 250.0, "kind": "write", "pid": 300, "uid": 1000,
                "app_id": "unknown", "exe": "/usr/bin/python3",
                "path": "/home/wcos-user/.config/autostart/evil.desktop",
            }))
            # 4) Temp exec (WCOS-BEH-003, medium)
            lines.append(json.dumps({
                "ts": 260.0, "kind": "exec", "pid": 301, "ppid": 300, "uid": 1000,
                "exe": "/tmp/dropper", "path": "/tmp/dropper",
            }))
            with open(ev_path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")

            proc = subprocess.run(
                [sys.executable, CLI_PATH, "replay", ev_path,
                 "--out", al_path, "--doc-threshold", "6", "--json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 1, proc.stderr)
            summary = json.loads(proc.stdout)
            self.assertEqual(summary["valid_events"], len(lines))
            self.assertEqual(summary["malformed_lines"], 0)
            self.assertEqual(summary["alerts_emitted"], 3)
            self.assertEqual(summary["by_rule"], {
                "WCOS-BEH-001": 1, "WCOS-BEH-002": 1, "WCOS-BEH-003": 1,
            })
            # Alert log file must be owner-only 0o600.
            mode = stat.S_IMODE(os.stat(al_path).st_mode)
            self.assertEqual(mode, 0o600)

            # Read alerts back with Security Center UI v1 JSON reader (newest first, limit=2).
            r_all = subprocess.run(
                [sys.executable, CLI_PATH, "alerts", al_path, "--limit", "2", "--json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r_all.returncode, 0, r_all.stderr)
            rep = json.loads(r_all.stdout)
            self.assertEqual(rep["schema_version"], 1)
            self.assertEqual(rep["total_valid"], 3)
            self.assertEqual(rep["returned"], 2)
            self.assertEqual(rep["malformed_lines"], 0)
            # Newest first: WCOS-BEH-003 (ts=260), then WCOS-BEH-002 (ts=250).
            self.assertEqual([a["rule_id"] for a in rep["alerts"]], ["WCOS-BEH-003", "WCOS-BEH-002"])

            # Filter by severity=high and pid=200.
            r_filt = subprocess.run(
                [sys.executable, CLI_PATH, "alerts", al_path,
                 "--severity", "high", "--pid", "200", "--json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r_filt.returncode, 0, r_filt.stderr)
            rep_f = json.loads(r_filt.stdout)
            self.assertEqual(rep_f["total_matched"], 1)
            self.assertEqual(rep_f["alerts"][0]["rule_id"], "WCOS-BEH-001")

    def test_clean_replay_exits_zero_and_strict_rejects_malformed_with_exit_2(self):
        with tempfile.TemporaryDirectory() as td:
            clean_path = os.path.join(td, "clean.jsonl")
            with open(clean_path, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"ts": 1.0, "kind": "write", "pid": 10, "path": "/home/u/a.txt"}) + "\n")
            p0 = subprocess.run(
                [sys.executable, CLI_PATH, "replay", clean_path, "--strict", "--json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(p0.returncode, 0)

            bad_path = os.path.join(td, "bad.jsonl")
            with open(bad_path, "w", encoding="utf-8") as fh:
                fh.write("{not valid json\n")
                fh.write(json.dumps({"ts": 2.0, "kind": "write", "pid": 10, "path": "/home/u/a.txt"}) + "\n")
            p2 = subprocess.run(
                [sys.executable, CLI_PATH, "replay", bad_path, "--strict", "--json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(p2.returncode, 2)
            s = json.loads(p2.stdout)
            self.assertEqual(s["malformed_lines"], 1)
            self.assertEqual(s["valid_events"], 1)

    def test_output_refuses_symlink_target(self):
        with tempfile.TemporaryDirectory() as td:
            victim = os.path.join(td, "victim.txt")
            with open(victim, "w", encoding="utf-8") as fh:
                fh.write("untouched")
            link = os.path.join(td, "alerts.jsonl")
            os.symlink(victim, link)
            ev_path = os.path.join(td, "ev.jsonl")
            with open(ev_path, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"ts": 1.0, "kind": "write", "pid": 5, "path": "/etc/cron.d/x"}) + "\n")
            proc = subprocess.run(
                [sys.executable, CLI_PATH, "replay", ev_path, "--out", link],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 2)
            with open(victim, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "untouched")


class TestBehaviouralCliBoundaryAndFuzz(unittest.TestCase):
    def test_oversized_line_drained_without_oom_and_next_line_still_parses(self):
        huge = b'{"ts":1.0,"kind":"write","pid":1,"path":"/' + (b"a" * 65536) + b'"}\n'
        good = json.dumps({
            "ts": 10.0, "kind": "write", "pid": 42, "path": "/home/wcos-user/.bashrc",
        }).encode("utf-8") + b"\n"
        stream = io.BytesIO(huge + good)
        summary, alerts = bcli.replay_stream(stream, max_line_bytes=1024)
        self.assertEqual(summary["malformed_lines"], 1)
        self.assertEqual(summary["valid_events"], 1)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_id"], "WCOS-BEH-002")

    def test_strict_schema_rejects_bad_types_unknown_keys_and_non_finite_json(self):
        bad_lines = [
            b'[]',
            b'"just a string"',
            b'{"ts": NaN, "kind": "write", "pid": 1}',
            b'{"ts": Infinity, "kind": "write", "pid": 1}',
            b'{"ts": true, "kind": "write", "pid": 1}',
            b'{"ts": 1.0, "kind": "write", "pid": true}',
            b'{"ts": 1.0, "kind": "write", "pid": -5}',
            b'{"ts": 1.0, "kind": "write", "pid": "10"}',
            b'{"ts": 1.0, "kind": "unknown_kind", "pid": 1}',
            b'{"ts": 1.0, "kind": "write", "pid": 1, "extra_field": 123}',
            b'{"ts": 1.0, "kind": "write", "pid": 1, "uid": -1}',
            b'{"ts": 1.0, "kind": "write", "pid": 1, "path": 999}',
            b'{"ts": 1.0, "kind": "write", "pid": 1, "path": "/tmp/\x00bad"}',
            b'\xff\xfe\xfd',
            b'{"ts": 1.0, "kind": "write"',
        ]
        for raw in bad_lines:
            with self.assertRaises(ValueError, msg=f"should reject {raw!r}"):
                bcli.parse_event_line(raw)

    def test_alert_reader_skips_corrupt_and_oversized_lines_cleanly(self):
        valid_alert = {
            "verdict": "suspicious", "rule_id": "WCOS-BEH-002",
            "rule_name": "startup_persistence_write", "severity": "high",
            "pid": 77, "uid": 1000, "app_id": "unknown", "exe": "/bin/sh",
            "ts": 55.0, "reason": "wrote startup file", "evidence": {"path": "/etc/cron.d/x"},
        }
        buf = (
            b"not json\n"
            + b'{"verdict":"clean","rule_id":"X"}\n'
            + (b"{" + b"x" * 20000 + b"}\n")
            + json.dumps(valid_alert).encode("utf-8") + b"\n"
        )
        rep = bcli.read_alert_log(io.BytesIO(buf), max_line_bytes=2048)
        self.assertEqual(rep["total_valid"], 1)
        self.assertEqual(rep["malformed_lines"], 3)
        self.assertEqual(rep["alerts"][0]["pid"], 77)

    def test_deterministic_fuzz_malformed_jsonl_never_crashes(self):
        rng = random.Random(20261217)
        alphabet = b'{}[]":,0123456789.-+eEtruefalsenullNaNInfinity \t\x00\xff\\/'
        lines = []
        for _ in range(300):
            kind = rng.randrange(5)
            if kind == 0:
                n = rng.randint(1, 200)
                raw = bytes(rng.choice(alphabet) for _ in range(n))
            elif kind == 1:
                depth = rng.randint(5, 120)
                raw = (b'{"a":' * depth) + b"1" + (b"}" * depth)
            elif kind == 2:
                raw = json.dumps({
                    "ts": rng.choice([None, "1.0", True, -0.0, 1e308, 123]),
                    "kind": rng.choice(["write", "rename", "bad", 42, None]),
                    "pid": rng.choice([0, -1, True, "5", 5, 999999999]),
                    "path": rng.choice(["/etc/cron.d/a", 123, None, ""]),
                }).encode("utf-8")
            elif kind == 3:
                raw = b"A" * rng.randint(1025, 4096)
            else:
                raw = b""
            lines.append(raw)
        blob = b"\n".join(lines) + b"\n"
        summary, _ = bcli.replay_stream(io.BytesIO(blob), max_line_bytes=1024)
        self.assertGreaterEqual(summary["malformed_lines"], 1)
        self.assertLessEqual(summary["lines_seen"], 300)
        # Same corpus fed to alert log reader must also never crash.
        rep = bcli.read_alert_log(io.BytesIO(blob), max_line_bytes=1024)
        self.assertGreaterEqual(rep["malformed_lines"], 1)


if __name__ == "__main__":
    unittest.main()
