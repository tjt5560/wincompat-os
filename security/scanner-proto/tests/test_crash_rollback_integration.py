#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Integration tests: CrashLoopGuard wired into wcos_dbus.SecurityService and security_center_status.

Verifies:
1) Repeated engine crashes during probation after an A/B definition activation
   automatically roll the DefinitionStore back to the previous known-good slot,
   reload SecurityService onto the rolled-back rules/version, clear cache, and
   surface the rollback event in security_center_status.summarize_definitions().
2) A healthy scan after the probation window clears probation without rolling
   back, even if later engine failures occur.
3) Anti-replay monotonic highest_sequence survives rollback so the bad bundle
   cannot be re-applied.
"""

from __future__ import annotations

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
sys.path.insert(0, TESTS)

import crash_rollback as cr  # noqa: E402
import definitions as defs  # noqa: E402
import defs_fixtures as fx  # noqa: E402
import security_center_status as scs  # noqa: E402
import wcos_broker as wb  # noqa: E402
import wcos_dbus as wd  # noqa: E402

HAVE_CRYPTO = defs._backend_name() == "cryptography"


class FlakyEngine:
    """Stub engine that simulates crashes on a bad rule slot and succeeds on good rules."""

    def __init__(self, rules: list[str], bad_slot_dir: str):
        self.rules = list(rules)
        self.bad_slot_dir = bad_slot_dir
        self.starts = 0
        self.closes = 0
        self.mode = "crash_protocol"  # "crash_protocol" | "broker_error" | "ok"

    def _is_bad(self) -> bool:
        return any(self.bad_slot_dir in r for r in self.rules)

    def start(self) -> None:
        self.starts += 1

    def close(self) -> None:
        self.closes += 1

    def scan_fd(self, fd: int, label: str, size: int | None = None) -> dict:
        if self._is_bad():
            if self.mode == "broker_error":
                raise wb.BrokerError("simulated engine spawn failure")
            return wb.failed(label, "engine_crashed", "simulated engine segfault")
        return {
            "verdict": "clean",
            "reason": "clean",
            "reason_code": "clean",
            "sha256": None,
            "matches": [],
        }


class CrashRollbackIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wcos-cr-int-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

        self.keys_dir = os.path.join(self.tmp, "keys")
        self.key = fx.TestKey(use_openssl=not HAVE_CRYPTO)
        self.addCleanup(self.key.cleanup)
        self.key.write_pub(self.keys_dir)
        self.keys = defs.load_keys(self.keys_dir)
        self.store_dir = os.path.join(self.tmp, "store")

        self.clock = [float(fx.T0)]
        self.store = defs.DefinitionStore(self.store_dir, self.keys, now=lambda: self.clock[0])

        self.set1 = os.path.join(self.tmp, "set1")
        self.set2 = os.path.join(self.tmp, "set2")
        fx.make_set(
            self.set1, self.key, sequence=1, version="2026.12.18-1",
            created=fx.T0 - 60, expires=fx.T0 + 86400,
        )
        fx.make_set(
            self.set2, self.key, sequence=2, version="2026.12.19-2",
            created=fx.T0 - 30, expires=fx.T0 + 86400 * 2,
        )
        self.store.apply(self.set1)  # slot A
        self.clock[0] += 10.0
        self.store.apply(self.set2)  # slot B (active), previous=A

        self.sample = os.path.join(self.tmp, "sample.bin")
        with open(self.sample, "wb") as f:
            f.write(b"hello world")

    def _slot_rules(self, slot: str) -> list[str]:
        rdir = os.path.join(self.store.slot_path(slot), "rules")
        return sorted(
            os.path.join(rdir, name)
            for name in os.listdir(rdir)
            if name.endswith((".yar", ".yara"))
        )

    def test_auto_rollback_on_probation_crash_loop_and_status_report(self):
        def _forbid_net(*args, **kwargs):
            raise AssertionError("network I/O forbidden")

        with mock.patch.object(socket, "socket", side_effect=_forbid_net):
            guard = cr.CrashLoopGuard(
                self.store,
                probation_seconds=300.0,
                crash_threshold=3,
                now_fn=lambda: self.clock[0],
            )
            slot_b_dir = self.store.slot_path("B")
            b_rules = self._slot_rules("B")
            self.assertTrue(b_rules)
            engine = FlakyEngine(b_rules, bad_slot_dir=slot_b_dir)
            cfg = wd.Config(rules=b_rules, defs_version="2026.12.19-2")
            svc = wd.SecurityService(cfg, engine=engine, crash_guard=guard)

            # First two engine crashes within probation: stay on slot B
            for _ in range(2):
                self.clock[0] += 20.0
                with open(self.sample, "rb") as fh:
                    verdict = svc._scan_fd_sync(time.monotonic(), fh.fileno(), self.sample)
                self.assertEqual(verdict["verdict"], "unscannable")
                self.assertEqual(self.store.load_state()["active"], "B")
                self.assertIsNone(svc.last_rollback)

            # Third crash within probation triggers automatic rollback to slot A
            self.clock[0] += 20.0
            with open(self.sample, "rb") as fh:
                verdict = svc._scan_fd_sync(time.monotonic(), fh.fileno(), self.sample)
            self.assertEqual(verdict["verdict"], "unscannable")
            self.assertEqual(self.store.load_state()["active"], "A")
            self.assertIsNotNone(svc.last_rollback)
            self.assertTrue(svc.last_rollback["rolled_back"])
            self.assertEqual(svc.last_rollback["from_slot"], "B")
            self.assertEqual(svc.last_rollback["to_slot"], "A")
            self.assertEqual(svc.defs_version, "2026.12.18-1")
            self.assertEqual(svc.stats["auto_rollback"], 1)
            self.assertTrue(all(self.store.slot_path("A") in r for r in engine.rules))

            # Next scan succeeds cleanly on rolled-back slot A
            with open(self.sample, "rb") as fh:
                verdict = svc._scan_fd_sync(time.monotonic(), fh.fileno(), self.sample)
            self.assertEqual(verdict["verdict"], "clean")

            # Anti-replay: bad set2 (seq=2) cannot be re-applied
            with self.assertRaises(defs.DefinitionsError):
                self.store.apply(self.set2)

            # security_center_status surfaces crash_guard status
            summary = scs.summarize_definitions(
                defs_dir=self.store_dir,
                keys_dir=self.keys_dir,
                now_fn=lambda: self.clock[0],
            )
            self.assertEqual(summary["status"], "ok")
            self.assertEqual(summary["slot"], "A")
            self.assertIn("crash_guard", summary)
            self.assertIsInstance(summary["crash_guard"], dict)
            self.assertEqual(summary["crash_guard"].get("active_slot"), "A")
            self.assertIsNotNone(summary["crash_guard"].get("last_rollback"))

    def test_healthy_scan_after_probation_clears_probation(self):
        guard = cr.CrashLoopGuard(
            self.store,
            probation_seconds=300.0,
            crash_threshold=3,
            now_fn=lambda: self.clock[0],
        )
        b_rules = self._slot_rules("B")
        engine = FlakyEngine(b_rules, bad_slot_dir="/nonexistent-slot-marker")
        cfg = wd.Config(rules=b_rules, defs_version="2026.12.19-2")
        svc = wd.SecurityService(cfg, engine=engine, crash_guard=guard)

        # Advance past probation window and perform a clean scan
        self.clock[0] += 301.0
        with open(self.sample, "rb") as fh:
            verdict = svc._scan_fd_sync(time.monotonic(), fh.fileno(), self.sample)
        self.assertEqual(verdict["verdict"], "clean")
        self.assertFalse(guard.status()["in_probation"])

        # Subsequent engine failures on uncached files should NOT roll back now that probation passed
        engine.bad_slot_dir = self.store.slot_path("B")
        sample2 = os.path.join(self.tmp, "sample2.bin")
        with open(sample2, "wb") as f:
            f.write(b"uncached payload")
        for _ in range(4):
            with open(sample2, "rb") as fh:
                verdict = svc._scan_fd_sync(time.monotonic(), fh.fileno(), sample2)
            self.assertEqual(verdict["verdict"], "unscannable")
        self.assertEqual(self.store.load_state()["active"], "B")
        self.assertIsNone(svc.last_rollback)


    def test_broker_error_crash_loop_triggers_rollback(self):
        guard = cr.CrashLoopGuard(
            self.store,
            probation_seconds=300.0,
            crash_threshold=3,
            now_fn=lambda: self.clock[0],
        )
        slot_b_dir = self.store.slot_path("B")
        b_rules = self._slot_rules("B")
        engine = FlakyEngine(b_rules, bad_slot_dir=slot_b_dir)
        engine.mode = "broker_error"
        cfg = wd.Config(rules=b_rules, defs_version="2026.12.19-2")
        svc = wd.SecurityService(cfg, engine=engine, crash_guard=guard)

        for i in range(3):
            self.clock[0] += 10.0
            with open(self.sample, "rb") as fh:
                with self.assertRaises(wd.ScanError):
                    svc._scan_fd_sync(time.monotonic(), fh.fileno(), self.sample)
        self.assertEqual(self.store.load_state()["active"], "A")
        self.assertEqual(svc.defs_version, "2026.12.18-1")
        self.assertEqual(svc.stats["auto_rollback"], 1)
        # Subsequent scan on slot A succeeds cleanly
        with open(self.sample, "rb") as fh:
            verdict = svc._scan_fd_sync(time.monotonic(), fh.fileno(), self.sample)
        self.assertEqual(verdict["verdict"], "clean")

    def test_amsi_scan_crash_loop_triggers_rollback(self):
        import amsi_stub as amsi

        guard = cr.CrashLoopGuard(
            self.store,
            probation_seconds=300.0,
            crash_threshold=3,
            now_fn=lambda: self.clock[0],
        )
        slot_b_dir = self.store.slot_path("B")
        b_rules = self._slot_rules("B")
        engine = FlakyEngine(b_rules, bad_slot_dir=slot_b_dir)
        cfg = wd.Config(rules=b_rules, defs_version="2026.12.19-2")
        svc = wd.SecurityService(cfg, engine=engine, crash_guard=guard)

        # 3 AMSI buffer-scan engine crashes during probation -> fail-closed + auto-rollback to slot A
        for _ in range(3):
            self.clock[0] += 15.0
            with open(self.sample, "rb") as fh:
                v = svc._scan_amsi_fd_sync(
                    time.monotonic(), fh.fileno(), "amsi:script.ps1", "wine:powershell.exe", 1 << 20
                )
            self.assertEqual(v["verdict"], "unscannable")
            self.assertIs(v["allowed"], False)
            self.assertEqual(v["amsi_result"], amsi.AMSI_RESULT_BLOCKED_BY_ADMIN_START)

        self.assertEqual(self.store.load_state()["active"], "A")
        self.assertEqual(svc.defs_version, "2026.12.18-1")
        self.assertEqual(svc.stats["auto_rollback"], 1)

        # Next AMSI buffer scan succeeds cleanly on slot A
        with open(self.sample, "rb") as fh:
            v = svc._scan_amsi_fd_sync(
                time.monotonic(), fh.fileno(), "amsi:script.ps1", "wine:powershell.exe", 1 << 20
            )
        self.assertEqual(v["verdict"], "clean")
        self.assertIs(v["allowed"], True)
        self.assertEqual(v["amsi_result"], amsi.AMSI_RESULT_CLEAN)

    def test_config_cli_overrides_and_build_crash_guard(self):
        import json

        raw = json.dumps({
            "defs_store_dir": self.store_dir,
            "defs_keys_dir": self.keys_dir,
            "crash_probation_seconds": 180.0,
            "crash_threshold": 2,
            "alerts_log_path": os.path.join(self.tmp, "alerts.jsonl"),
        }).encode("utf-8")
        cfg = wd.Config.parse(raw)
        self.assertEqual(cfg.defs_store_dir, self.store_dir)
        self.assertEqual(cfg.defs_keys_dir, self.keys_dir)
        self.assertEqual(cfg.crash_probation_seconds, 180.0)
        self.assertEqual(cfg.crash_threshold, 2)

        guard = wd.build_crash_guard(cfg)
        self.assertIsNotNone(guard)
        self.assertEqual(guard.probation_seconds, 180.0)
        self.assertEqual(guard.crash_threshold, 2)
        self.assertEqual(guard.status()["active_slot"], "B")

        # CLI flags override config values cleanly
        ap = wd.build_arg_parser()
        args = ap.parse_args([
            "serve", "--address", "unix:path=/tmp/unused",
            "--defs-store-dir", self.store_dir,
            "--defs-keys-dir", self.keys_dir,
            "--crash-probation-seconds", "240",
            "--crash-threshold", "4",
            "--alerts-log", os.path.join(self.tmp, "cli_alerts.jsonl"),
        ])
        cfg2 = wd.apply_serve_cli_overrides(wd.Config(), args)
        self.assertEqual(cfg2.crash_probation_seconds, 240.0)
        self.assertEqual(cfg2.crash_threshold, 4)
        self.assertTrue(cfg2.alerts_log_path.endswith("cli_alerts.jsonl"))

        # Validation: crash_threshold < 1 and partial store/keys config fail fast
        with self.assertRaises(ValueError):
            wd.Config(crash_threshold=0)
        with self.assertRaises(ValueError):
            wd.build_crash_guard(wd.Config(defs_store_dir=self.store_dir))
        self.assertIsNone(wd.build_crash_guard(wd.Config()))

    def test_systemd_unit_spec_supports_crash_guard_and_hardening(self):
        unit_path = os.path.join(PROTO, "systemd", "wcos-security-broker.service")
        with open(unit_path, encoding="utf-8") as fh:
            unit_txt = fh.read()
        self.assertIn("ReadWritePaths=-/var/lib/wcos-sec -/var/lib/wcos/security", unit_txt)
        self.assertIn("NoNewPrivileges=yes", unit_txt)
        self.assertIn("ProtectSystem=strict", unit_txt)
        self.assertIn("RestrictAddressFamilies=AF_UNIX", unit_txt)
        self.assertIn("crash_rollback.py", unit_txt)
        self.assertIn("--defs-store-dir", unit_txt)

if __name__ == "__main__":
    unittest.main()
