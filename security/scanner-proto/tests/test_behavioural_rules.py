#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Unit tests for M2 Behavioural Rules v1 (security/scanner-proto/behavioural_rules.py).

Covers:
  - Positive detections for ransomware-like multi-document bursts (WCOS-BEH-001),
    Linux + Wine/Windows startup/autorun persistence writes (WCOS-BEH-002), and
    user-writable temp/download execution (WCOS-BEH-003).
  - False-positive checks for normal compile/build, single-file auto-save,
    spread-out document editing, and standard binary execution workloads.
  - Bounded per-PID and global memory under heavy PID/event floods + exit cleanup.
  - Input validation for malformed events and configs.
"""
import math
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import behavioural_rules as br


class TestBehaviouralRulesPositive(unittest.TestCase):
    def test_rapid_document_rewrite_burst_alerts_suspicious(self):
        ev = br.BehaviouralEvaluator(br.RuleConfig(doc_window_s=10.0, doc_threshold=8))
        alerts = []
        for i in range(10):
            alerts.extend(ev.process(br.ProcessEvent(
                ts=100.0 + i * 0.2,
                kind="write",
                pid=4201,
                uid=1000,
                app_id="wine:mystery.exe",
                exe="/usr/bin/wine64",
                path=f"/home/wcos-user/Documents/report_{i}.docx",
                bytes_written=4096,
            )))
        self.assertEqual(len(alerts), 1)
        a = alerts[0]
        self.assertEqual(a.verdict, "suspicious")
        self.assertEqual(a.rule_id, "WCOS-BEH-001")
        self.assertEqual(a.rule_name, "rapid_document_rewrite")
        self.assertEqual(a.severity, "high")
        self.assertEqual(a.pid, 4201)
        self.assertIn("8 distinct user documents", a.reason)
        d = a.to_dict()
        self.assertEqual(d["verdict"], "suspicious")
        self.assertEqual(d["evidence"]["distinct_documents"], 8)
        self.assertLessEqual(len(d["evidence"]["sample_paths"]), br.MAX_EVIDENCE_PATHS)

    def test_ransomware_double_extension_rename_burst_detected(self):
        ev = br.BehaviouralEvaluator(br.RuleConfig(doc_window_s=10.0, doc_threshold=6))
        alerts = ev.process_stream(
            br.ProcessEvent(
                ts=200.0 + i * 0.1,
                kind="rename",
                pid=5100,
                uid=1000,
                app_id="wine:locker.exe",
                exe="/tmp/locker.exe",
                path=f"/home/wcos-user/.wine/drive_c/users/wcos-user/Documents/file_{i}.pdf",
                dst_path=f"/home/wcos-user/.wine/drive_c/users/wcos-user/Documents/file_{i}.pdf.locked",
            )
            for i in range(6)
        )
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].rule_id, "WCOS-BEH-001")

    def test_linux_startup_persistence_locations(self):
        paths = [
            "/home/wcos-user/.config/autostart/updater.desktop",
            "/home/wcos-user/.config/systemd/user/helper.service",
            "/etc/cron.d/nightly-sync",
            "/home/wcos-user/.bashrc",
        ]
        for idx, p in enumerate(paths):
            ev = br.BehaviouralEvaluator()
            alerts = ev.process(br.ProcessEvent(
                ts=300.0 + idx,
                kind="write",
                pid=6000 + idx,
                uid=1000,
                app_id="unknown",
                exe="/usr/bin/python3",
                path=p,
            ))
            self.assertEqual(len(alerts), 1, f"expected alert for {p}")
            self.assertEqual(alerts[0].verdict, "suspicious")
            self.assertEqual(alerts[0].rule_id, "WCOS-BEH-002")
            self.assertIn("startup/autorun persistence", alerts[0].reason)

    def test_wine_windows_startup_folder_persistence_and_rename(self):
        ev = br.BehaviouralEvaluator()
        # Rename from temp into Wine Start Menu\Programs\Startup using Windows backslashes.
        alerts = ev.process(br.ProcessEvent(
            ts=400.0,
            kind="rename",
            pid=7001,
            uid=1000,
            app_id="wine:installer.exe",
            exe="/usr/bin/wine",
            path="/home/wcos-user/.wine/drive_c/users/wcos-user/AppData/Local/Temp/a.lnk",
            dst_path=r"/home/wcos-user/.wine/drive_c\users\wcos-user\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\boot.lnk",
        ))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].rule_id, "WCOS-BEH-002")
        self.assertEqual(alerts[0].evidence["action"], "rename")

    def test_suspicious_temp_and_downloads_exec(self):
        for idx, p in enumerate([
            "/tmp/dropper",
            "/home/wcos-user/Downloads/invoice.exe",
            "/home/wcos-user/.wine/drive_c/users/wcos-user/AppData/Local/Temp/stage.bat",
        ]):
            ev = br.BehaviouralEvaluator()
            alerts = ev.process(br.ProcessEvent(
                ts=500.0 + idx,
                kind="exec",
                pid=8000 + idx,
                ppid=7999,
                uid=1000,
                exe=p,
                path=p,
            ))
            self.assertEqual(len(alerts), 1, f"expected temp exec alert for {p}")
            self.assertEqual(alerts[0].rule_id, "WCOS-BEH-003")
            self.assertEqual(alerts[0].verdict, "suspicious")


class TestBehaviouralRulesFalsePositives(unittest.TestCase):
    def test_compile_and_build_workload_zero_alerts(self):
        ev = br.BehaviouralEvaluator(br.RuleConfig(doc_window_s=10.0, doc_threshold=8))
        events = []
        t = 1000.0
        for i in range(60):
            events.append(br.ProcessEvent(
                ts=t + i * 0.02, kind="write", pid=9001, uid=1000,
                exe="/usr/bin/gcc", path=f"<box>/proj/build/obj_{i}.o",
            ))
            events.append(br.ProcessEvent(
                ts=t + i * 0.02 + 0.01, kind="write", pid=9001, uid=1000,
                exe="/usr/bin/gcc", path=f"<box>/proj/build/obj_{i}.d",
            ))
            events.append(br.ProcessEvent(
                ts=t + i * 0.02 + 0.015, kind="write", pid=9002, uid=1000,
                exe="/usr/bin/rustc", path=f"<box>/proj/target/debug/mod_{i}.txt",
            ))
            events.append(br.ProcessEvent(
                ts=t + i * 0.02 + 0.018, kind="write", pid=9003, uid=1000,
                exe="/usr/bin/python3", path=f"<box>/proj/src/mod_{i}.py",
            ))
        alerts = ev.process_stream(events)
        self.assertEqual(alerts, [])

    def test_single_document_repeated_autosave_zero_alerts(self):
        ev = br.BehaviouralEvaluator(br.RuleConfig(doc_window_s=10.0, doc_threshold=6))
        alerts = ev.process_stream(
            br.ProcessEvent(
                ts=1100.0 + i * 0.1,
                kind="write",
                pid=9100,
                uid=1000,
                exe="/usr/bin/libreoffice",
                path="/home/wcos-user/Documents/thesis.docx",
            )
            for i in range(30)
        )
        self.assertEqual(alerts, [])

    def test_slow_spread_out_document_edits_zero_alerts(self):
        # 15 distinct documents edited 2.5s apart -> at most 4 in any 10s window.
        ev = br.BehaviouralEvaluator(br.RuleConfig(doc_window_s=10.0, doc_threshold=8))
        alerts = ev.process_stream(
            br.ProcessEvent(
                ts=1200.0 + i * 2.5,
                kind="write",
                pid=9200,
                uid=1000,
                exe="/usr/bin/editor",
                path=f"/home/wcos-user/Documents/note_{i}.md",
            )
            for i in range(15)
        )
        self.assertEqual(alerts, [])

    def test_normal_system_exec_and_non_unit_systemd_file_zero_alerts(self):
        ev = br.BehaviouralEvaluator()
        alerts = ev.process_stream([
            br.ProcessEvent(ts=1300.0, kind="exec", pid=9300, exe="/usr/bin/gcc", path="/usr/bin/gcc"),
            br.ProcessEvent(ts=1301.0, kind="exec", pid=9301, exe="/usr/bin/wine64", path="/usr/bin/wine64"),
            br.ProcessEvent(ts=1302.0, kind="write", pid=9302, exe="/usr/bin/vim",
                            path="/home/wcos-user/.config/systemd/user/README.md"),
        ])
        self.assertEqual(alerts, [])

    def test_trusted_app_id_exempted(self):
        ev = br.BehaviouralEvaluator(br.RuleConfig(
            trusted_app_ids=frozenset({"wcos-pkg-installer"}),
        ))
        alerts = ev.process(br.ProcessEvent(
            ts=1400.0, kind="write", pid=9400, app_id="wcos-pkg-installer",
            exe="/usr/libexec/wcos-pkg", path="/etc/systemd/system/demo.service",
        ))
        self.assertEqual(alerts, [])
        self.assertEqual(ev.stats["trusted_skipped"], 1)


class TestBehaviouralRulesBoundsAndSafety(unittest.TestCase):
    def test_alert_cooldown_deduplicates_then_resumes(self):
        ev = br.BehaviouralEvaluator(br.RuleConfig(
            doc_window_s=10.0, doc_threshold=4, alert_cooldown_s=20.0,
        ))
        a1 = ev.process_stream(
            br.ProcessEvent(ts=2000.0 + i * 0.1, kind="write", pid=111,
                            path=f"/home/wcos-user/Documents/a_{i}.txt")
            for i in range(10)
        )
        self.assertEqual(len(a1), 1)
        # Second burst after cooldown elapses should alert again.
        a2 = ev.process_stream(
            br.ProcessEvent(ts=2025.0 + i * 0.1, kind="write", pid=111,
                            path=f"/home/wcos-user/Documents/b_{i}.txt")
            for i in range(4)
        )
        self.assertEqual(len(a2), 1)

    def test_pid_flood_stays_strictly_bounded_by_lru(self):
        cfg = br.RuleConfig(max_tracked_pids=64, max_events_per_pid=16, max_alert_history=32)
        ev = br.BehaviouralEvaluator(cfg)
        for pid in range(1, 5001):
            ev.process(br.ProcessEvent(
                ts=3000.0 + pid * 0.001,
                kind="write",
                pid=pid,
                path=f"/home/wcos-user/Documents/doc_{pid}.txt",
            ))
        self.assertEqual(ev.tracked_pid_count, 64)
        self.assertEqual(ev.stats["pids_evicted"], 5000 - 64)

    def test_single_pid_event_flood_and_huge_path_bounded(self):
        cfg = br.RuleConfig(max_tracked_pids=16, max_events_per_pid=32, max_alert_history=10)
        ev = br.BehaviouralEvaluator(cfg)
        huge_path = "/home/wcos-user/Documents/" + ("a" * 50000) + ".docx"
        for i in range(2000):
            ev.process(br.ProcessEvent(
                ts=4000.0 + i * 0.001,
                kind="write",
                pid=777,
                path=huge_path if i == 0 else f"/home/wcos-user/Documents/f_{i}.docx",
            ))
        st = ev._pids[777]
        self.assertLessEqual(len(st.doc_events), 32)
        for _, p in st.doc_events:
            self.assertLessEqual(len(p), br.MAX_PATH_LEN)
        self.assertLessEqual(len(ev.recent_alerts), 10)

    def test_exit_event_frees_pid_state(self):
        ev = br.BehaviouralEvaluator()
        ev.process(br.ProcessEvent(ts=5000.0, kind="write", pid=888, path="/home/wcos-user/Documents/x.txt"))
        self.assertEqual(ev.tracked_pid_count, 1)
        ev.process(br.ProcessEvent(ts=5001.0, kind="exit", pid=888))
        self.assertEqual(ev.tracked_pid_count, 0)
        self.assertEqual(ev.stats["pids_exited"], 1)

    def test_invalid_events_and_configs_rejected(self):
        with self.assertRaises(ValueError):
            br.ProcessEvent(ts=math.nan, kind="write", pid=1)
        with self.assertRaises(ValueError):
            br.ProcessEvent(ts=1.0, kind="bogus", pid=1)
        with self.assertRaises(ValueError):
            br.ProcessEvent(ts=1.0, kind="write", pid=0)
        with self.assertRaises(ValueError):
            br.RuleConfig(doc_threshold=1)
        with self.assertRaises(ValueError):
            br.RuleConfig(max_tracked_pids=0)
        ev = br.BehaviouralEvaluator()
        # Null-byte path is ignored safely without raising or alerting.
        self.assertEqual(ev.process(br.ProcessEvent(
            ts=6000.0, kind="write", pid=999, path="/etc/cron.d/\x00evil",
        )), [])


if __name__ == "__main__":
    unittest.main()
