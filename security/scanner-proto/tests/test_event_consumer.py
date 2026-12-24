#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Mock consumer & integration tests for M2 BPF-LSM / fanotify event-producer contract.

Exercises event_consumer.py -> BehaviouralEvaluator -> behavioural_cli.py (replay & alerts).
"""
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

PROTO_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROTO_DIR)
import behavioural_cli as bcli
import behavioural_rules as br
import event_consumer as ec

CLI_PATH = os.path.join(PROTO_DIR, "behavioural_cli.py")


def _ev(ts, source, kind, pid, **kw):
    d = {
        "schema": ec.SCHEMA_V1,
        "ts": ts,
        "source": source,
        "kind": kind,
        "pid": pid,
    }
    d.update(kw)
    return d


class TestEventConsumerIntegration(unittest.TestCase):
    def test_unified_native_and_wine_stream_into_evaluator_and_cli(self):
        prefix = "/home/wcos-user/.wine"
        wine_info = {
            "pid": 4201,
            "wineserver_pid": 4100,
            "prefix": prefix,
            "pe_path": r"C:\Users\wcos-user\Downloads\locker.exe",
        }
        records = [
            # Native build process (should produce 0 alerts)
            _ev(10.0, "bpf_lsm", "exec", 2001, ppid=1, uid=1000, app_id="app-gcc.scope",
                exe="/usr/bin/gcc", path="/usr/bin/gcc"),
            _ev(10.1, "fanotify", "write", 2001, uid=1000, app_id="app-gcc.scope",
                exe="/usr/bin/gcc", path="<box>/proj/build/main.o", bytes_written=2048),
            # Wine parent exec (fanotify open_exec_perm + Wine attribution)
            _ev(20.0, "fanotify", "open_exec_perm", 4201, ppid=4100, uid=1000,
                exe="/usr/bin/wine64", path="/home/wcos-user/Downloads/locker.exe",
                wine=wine_info),
            # Wine forks helper child 4202 (inherits prefix + wineserver_pid + pe_path)
            _ev(20.1, "bpf_lsm", "fork", 4202, ppid=4201, uid=1000),
            # Child writes to Wine Start Menu\Programs\Startup (WCOS-BEH-002)
            _ev(20.2, "fanotify", "write", 4202, uid=1000,
                path=r"/home/wcos-user/.wine/drive_c\users\wcos-user\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\run.lnk"),
        ]
        # Parent rapidly rewrites 6 distinct documents (WCOS-BEH-001)
        for i in range(6):
            records.append(_ev(
                21.0 + i * 0.1, "fanotify", "write", 4201, uid=1000,
                path=f"/home/wcos-user/Documents/doc_{i}.docx", bytes_written=4096,
            ))
        # Clean exit frees both Wine map entries and evaluator PID state
        records.append(_ev(25.0, "bpf_lsm", "exit", 4202, uid=1000))
        records.append(_ev(25.1, "bpf_lsm", "exit", 4201, uid=1000))

        raw_jsonl = ("\n".join(json.dumps(r) for r in records) + "\n").encode("utf-8")

        with tempfile.TemporaryDirectory() as td:
            ev_out = os.path.join(td, "normalized_events.jsonl")
            al_out = os.path.join(td, "consumer_alerts.jsonl")
            consumer = ec.EventConsumer(
                evaluator=br.BehaviouralEvaluator(br.RuleConfig(doc_window_s=10.0, doc_threshold=6))
            )
            stats = consumer.consume_jsonl_stream(
                io.BytesIO(raw_jsonl),
                events_out_path=ev_out,
                alerts_out_path=al_out,
            )
            self.assertEqual(stats["malformed_lines"], 0)
            # WCOS-BEH-003 (Downloads exec) + WCOS-BEH-002 (child Startup write) + WCOS-BEH-001 (6 docs)
            self.assertEqual(stats["alerts_emitted"], 3)
            self.assertEqual(stats["wine_inherited"], 1)
            self.assertEqual(stats["wine_tracked"], 0)
            self.assertEqual(consumer.evaluator.tracked_pid_count, 1)  # only native pid 2001 left

            # Verify consumer alerts parse cleanly through Security Center UI v1 CLI reader!
            r_al = subprocess.run(
                [sys.executable, CLI_PATH, "alerts", al_out, "--json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r_al.returncode, 0, r_al.stderr)
            rep = json.loads(r_al.stdout)
            self.assertEqual(rep["total_valid"], 3)
            self.assertEqual(rep["malformed_lines"], 0)
            by_rule = {a["rule_id"]: a for a in rep["alerts"]}
            self.assertEqual(set(by_rule.keys()), {"WCOS-BEH-001", "WCOS-BEH-002", "WCOS-BEH-003"})
            # Child startup alert inherited Wine prefix & app_id
            a_pers = by_rule["WCOS-BEH-002"]
            self.assertEqual(a_pers["app_id"], "wine:locker.exe")
            self.assertEqual(a_pers["evidence"]["wine_prefix"], prefix)
            self.assertEqual(a_pers["evidence"]["wineserver_pid"], 4100)

            # Verify normalized events JSONL replays identically through behavioural_cli.py replay!
            r_rep = subprocess.run(
                [sys.executable, CLI_PATH, "replay", ev_out,
                 "--doc-threshold", "6", "--strict", "--json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r_rep.returncode, 1, r_rep.stderr)
            rep_sum = json.loads(r_rep.stdout)
            self.assertEqual(rep_sum["malformed_lines"], 0)
            self.assertEqual(rep_sum["alerts_emitted"], 3)

    def test_10000_exec_scripted_workload_visibility_and_bounded_memory(self):
        # M2 acceptance #3 style: 10,000 exec events (5,000 native + 5,000 Wine across 2 prefixes).
        consumer = ec.EventConsumer(
            evaluator=br.BehaviouralEvaluator(br.RuleConfig(max_tracked_pids=256)),
            max_wine_entries=256,
        )
        wine_seen = 0
        for i in range(1, 10001):
            is_wine = (i % 2 == 0)
            if is_wine:
                prefix = "/home/wcos-user/.wine-a" if (i % 4 == 0) else "/home/wcos-user/.wine-b"
                ws = 5000 if (i % 4 == 0) else 6000
                rec = _ev(
                    1000.0 + i * 0.001, "bpf_lsm", "exec", i, ppid=ws, uid=1000,
                    exe="/usr/bin/wine64", path="/usr/bin/wine64",
                    wine={"pid": i, "wineserver_pid": ws, "prefix": prefix, "pe_path": r"C:\Apps\tool.exe"},
                )
            else:
                rec = _ev(
                    1000.0 + i * 0.001, "bpf_lsm", "exec", i, ppid=1, uid=1000,
                    app_id="app-cli.scope", exe="/usr/bin/true", path="/usr/bin/true",
                )
            pe, alerts = consumer.consume_record(rec)
            self.assertIsNotNone(pe)
            self.assertEqual(alerts, [])
            if is_wine:
                self.assertEqual(pe.app_id, "wine:tool.exe")
                wine_seen += 1

        self.assertEqual(consumer.stats["kind:exec"], 10000)
        self.assertEqual(wine_seen, 5000)
        self.assertEqual(consumer.stats["wine_attributed"], 5000)
        self.assertLessEqual(len(consumer.wine_map), 256)
        self.assertLessEqual(consumer.evaluator.tracked_pid_count, 256)
        self.assertGreater(consumer.wine_map.evictions, 0)

    def test_ring_drops_and_invalid_producer_records_handled_safely(self):
        consumer = ec.EventConsumer()
        consumer.consume_record(_ev(1.0, "bpf_lsm", "connect", 10, ring_drops=7))
        self.assertEqual(consumer.total_ring_drops, 7)

        bad_records = [
            {"schema": "wrong.v0", "ts": 1.0, "source": "bpf_lsm", "kind": "exec", "pid": 1},
            _ev(1.0, "unknown_src", "exec", 1),
            _ev(1.0, "bpf_lsm", "bogus_kind", 1),
            _ev(1.0, "bpf_lsm", "exec", 10, wine={"pid": 99, "wineserver_pid": 5, "prefix": "/p", "pe_path": "a.exe"}),
            _ev(1.0, "bpf_lsm", "exec", 10, wine={"pid": 10, "wineserver_pid": 0, "prefix": "/p", "pe_path": "a.exe"}),
            _ev(1.0, "bpf_lsm", "exec", 10, unknown_key=123),
        ]
        for bad in bad_records:
            with self.assertRaises(ValueError, msg=f"should reject {bad!r}"):
                consumer.consume_record(bad)


if __name__ == "__main__":
    unittest.main()
