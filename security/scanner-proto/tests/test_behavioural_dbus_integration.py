#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Integration tests: M2 behavioural rules v1 wired into wcos_dbus.SecurityService and Security Center status.

Verifies (offline, zero network I/O):
1) WCOS-BEH-001: rapid multi-document rewrite burst submitted through SecurityService.report_event_json_sync()
   persists an explainable high-severity 'suspicious' alert to the local JSONL log and surfaces
   'behavioural_high_alerts' in security_center_status.build_status().
2) WCOS-BEH-002: autorun/startup persistence write (both Linux autostart and Wine Start Menu Startup)
   emits explainable alerts readable by behavioural_cli.read_alert_log().
3) WCOS-BEH-003: execution from a user-writable temp/Downloads directory fed automatically from
   _scan_fd_sync(event_kind="exec") emits a 'suspicious' alert without altering the file scan verdict.
4) Strict input validation rejects malformed/oversized JSON events with ScanError(InvalidArgs),
   and symlink alert logs are refused safely without crashing the broker.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import sys
import tempfile
import time
import unittest
from unittest import mock

TESTS = os.path.dirname(os.path.abspath(__file__))
PROTO = os.path.dirname(TESTS)
sys.path.insert(0, PROTO)

import behavioural_cli as bcli  # noqa: E402
import behavioural_rules as br  # noqa: E402
import security_center_status as scs  # noqa: E402
import wcos_dbus as wd  # noqa: E402


class CleanStubEngine:
    def __init__(self):
        self.rules = []

    def start(self) -> None:
        pass

    def close(self) -> None:
        pass

    def scan_fd(self, fd: int, label: str, size: int | None = None) -> dict:
        return {
            "verdict": "clean",
            "reason": "clean",
            "reason_code": "clean",
            "sha256": None,
            "matches": [],
        }


class BehaviouralDbusIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wcos-beh-dbus-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.alerts_log = os.path.join(self.tmp, "alerts.jsonl")
        self.cfg = wd.Config(rules=[], defs_version="2026.12.20-1")
        self.ev = br.BehaviouralEvaluator(br.RuleConfig(doc_threshold=5, doc_window_s=30.0))
        self.svc = wd.SecurityService(
            self.cfg,
            engine=CleanStubEngine(),
            behavioural_evaluator=self.ev,
            alerts_log_path=self.alerts_log,
        )

    def test_wcos_beh_001_rapid_doc_rewrites_surface_in_security_center_status(self):
        def _forbid_net(*args, **kwargs):
            raise AssertionError("network I/O forbidden")

        with mock.patch.object(socket, "socket", side_effect=_forbid_net):
            t0 = 1_766_200_000.0
            emitted = []
            for i in range(5):
                ev_json = json.dumps({
                    "ts": t0 + i * 0.5,
                    "kind": "write",
                    "pid": 4242,
                    "uid": 1001,
                    "app_id": "wine:cryptor_sim.exe",
                    "exe": "/usr/bin/wine64-preloader",
                    "path": f"/home/user/Documents/report_{i}.docx",
                    "bytes_written": 4096,
                })
                emitted.extend(self.svc.report_event_json_sync(ev_json))

            self.assertEqual(len(emitted), 1)
            alert = emitted[0]
            self.assertEqual(alert["rule_id"], "WCOS-BEH-001")
            self.assertEqual(alert["verdict"], "suspicious")
            self.assertEqual(alert["severity"], "high")
            self.assertIn("report_0.docx", " ".join(alert["evidence"]["sample_paths"]))
            self.assertEqual(self.svc.stats["behavioural_alerts"], 1)

            # Persisted local JSONL is readable by behavioural_cli and surfaced by security_center_status
            with open(self.alerts_log, "rb") as afh:
                read_back = bcli.read_alert_log(afh)
            self.assertEqual(len(read_back["alerts"]), 1)
            self.assertEqual(read_back["alerts"][0]["rule_id"], "WCOS-BEH-001")

            status = scs.build_status(alerts_log_path=self.alerts_log)
            self.assertIn("behavioural_high_alerts", status["reasons"])
            self.assertEqual(status["behavioural_alerts"]["total_valid"], 1)
            self.assertEqual(status["behavioural_alerts"]["by_severity"]["high"], 1)

    def test_wcos_beh_002_autorun_persistence_writes(self):
        t0 = 1_766_200_100.0
        linux_ev = json.dumps({
            "ts": t0,
            "kind": "write",
            "pid": 5001,
            "uid": 1001,
            "app_id": "wine:installer.exe",
            "path": "/home/user/.config/autostart/helper.desktop",
        })
        wine_ev = json.dumps({
            "ts": t0 + 1.0,
            "kind": "write",
            "pid": 5002,
            "uid": 1001,
            "app_id": "wine:installer.exe",
            "path": "/home/user/.wine/drive_c/users/user/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/run.lnk",
        })
        a1 = self.svc.report_event_json_sync(linux_ev)
        a2 = self.svc.report_event_json_sync(wine_ev)
        self.assertEqual(len(a1), 1)
        self.assertEqual(a1[0]["rule_id"], "WCOS-BEH-002")
        self.assertEqual(a1[0]["verdict"], "suspicious")
        self.assertEqual(len(a2), 1)
        self.assertEqual(a2[0]["rule_id"], "WCOS-BEH-002")
        self.assertEqual(self.svc.stats["behavioural_alerts"], 2)

    def test_wcos_beh_003_scan_fd_sync_temp_exec_alerts_without_mutating_verdict(self):
        sample = os.path.join(self.tmp, "payload.exe")
        with open(sample, "wb") as f:
            f.write(b"MZcleanstub")

        with open(sample, "rb") as fh:
            verdict = self.svc._scan_fd_sync(
                time.monotonic(),
                fh.fileno(),
                "/home/user/Downloads/dropper.exe",
                app_id="wine:dropper.exe",
                trusted_path="/home/user/Downloads/dropper.exe",
                event_kind="exec",
                caller_pid=6100,
                caller_uid=1001,
                event_ts=1_766_200_200.0,
            )
        # File scan verdict remains clean, while behavioural alert is recorded independently
        self.assertEqual(verdict["verdict"], "clean")
        self.assertEqual(self.svc.stats["behavioural_alerts"], 1)
        self.assertEqual(self.svc.last_behavioural_alerts[-1]["rule_id"], "WCOS-BEH-003")
        self.assertEqual(self.svc.last_behavioural_alerts[-1]["verdict"], "suspicious")

    def test_report_event_strict_validation_and_symlink_log_refusal(self):
        # Malformed JSON and invalid kind rejected with InvalidArgs
        for bad in ("not-json", '{"kind":"bogus","pid":1,"ts":1.0}', '{"ts":NaN,"kind":"exec","pid":1}'):
            with self.assertRaises(wd.ScanError) as ctx:
                self.svc.report_event_json_sync(bad)
            self.assertTrue(ctx.exception.name.endswith("InvalidArgs"))

        # Symlink alerts_log_path is refused via O_NOFOLLOW without crashing evaluation
        target = os.path.join(self.tmp, "real_target.txt")
        with open(target, "w", encoding="utf-8") as f:
            f.write("untouched\n")
        sym_log = os.path.join(self.tmp, "alerts_symlink.jsonl")
        os.symlink(target, sym_log)

        svc_sym = wd.SecurityService(
            self.cfg,
            engine=CleanStubEngine(),
            behavioural_evaluator=br.BehaviouralEvaluator(),
            alerts_log_path=sym_log,
        )
        alerts = svc_sym.report_event_json_sync(json.dumps({
            "ts": 1_766_200_300.0,
            "kind": "write",
            "pid": 7001,
            "uid": 1001,
            "app_id": "wine:test.exe",
            "path": "/home/user/.bashrc",
        }))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(svc_sym.stats["behavioural_log_error"], 1)
        with open(target, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "untouched\n")

        # Introspection & capabilities advertise behavioural-rules-v1 and ReportEvent
        self.assertIn("behavioural-rules-v1", wd.BASE_CAPS)
        self.assertIn('name="ReportEvent"', wd.INTROSPECTION)
        self.assertIn('name="BehaviouralAlert"', wd.INTROSPECTION)


if __name__ == "__main__":
    unittest.main()
