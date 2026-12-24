#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Unit and fault-injection tests for M2 post-activation crash-loop auto-rollback."""
import io
import json
import os
import shutil
import socket
import sys
import tempfile
import unittest
from unittest import mock

TESTS = os.path.dirname(os.path.abspath(__file__))
PROTO = os.path.dirname(TESTS)
sys.path.insert(0, PROTO)
sys.path.insert(0, TESTS)

import crash_rollback as cr
import definitions as defs
import defs_fixtures as fx

HAVE_CRYPTO = defs._backend_name() == "cryptography"


class TestCrashLoopGuard(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wcos-crash-rb-")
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
        fx.make_set(self.set1, self.key, sequence=1, version="2026.12.18-1", created=fx.T0 - 60, expires=fx.T0 + 86400)
        fx.make_set(self.set2, self.key, sequence=2, version="2026.12.18-2", created=fx.T0 - 30, expires=fx.T0 + 86400 * 2)

        self.store.apply(self.set1)  # slot A
        self.clock[0] += 10.0
        self.store.apply(self.set2)  # slot B, previous=A, applied_at=T0+10

    def test_auto_rollback_within_probation_and_anti_replay(self):
        def _forbid_net(*args, **kwargs):
            raise AssertionError("network I/O forbidden")

        with mock.patch.object(socket, "socket", side_effect=_forbid_net):
            guard = cr.CrashLoopGuard(self.store, probation_seconds=300.0, crash_threshold=3, now_fn=lambda: self.clock[0])
            st0 = guard.status()
            self.assertTrue(st0["in_probation"])
            self.assertEqual(st0["active_slot"], "B")
            self.assertEqual(st0["crash_count"], 0)
            self.assertIs(st0["telemetry_enabled"], False)

            # Crash 1 & 2: recorded, no rollback yet
            self.clock[0] += 30.0
            r1 = guard.record_engine_crash("SIGSEGV")
            self.assertEqual(r1["action"], "recorded")
            self.assertFalse(r1["rolled_back"])
            self.assertEqual(r1["crash_count"], 1)

            self.clock[0] += 40.0
            r2 = guard.record_engine_crash("SIGABRT")
            self.assertEqual(r2["action"], "recorded")
            self.assertFalse(r2["rolled_back"])
            self.assertEqual(r2["crash_count"], 2)

            # Crash 3 at +120s (well within 300s M2 gate) -> auto-rollback B -> A
            self.clock[0] += 50.0
            r3 = guard.record_engine_crash("SIGSYS")
            self.assertEqual(r3["action"], "rolled_back")
            self.assertTrue(r3["rolled_back"])
            self.assertEqual(r3["from_slot"], "B")
            self.assertEqual(r3["to_slot"], "A")
            self.assertEqual(r3["from_sequence"], 2)
            self.assertEqual(r3["to_sequence"], 1)

            # Store is now back on slot A, previous=None, and highest_sequence stays 2 (anti-replay)
            st = self.store.load_state()
            self.assertEqual(st["active"], "A")
            self.assertIsNone(st["previous"])
            self.assertEqual(st["highest_sequence"], 2)
            with self.assertRaises(defs.DefinitionsError) as ctx:
                self.store.apply(self.set2)
            self.assertEqual(ctx.exception.code, "rollback")

            # Guard status records last_rollback audit and clears crash_count
            gs = guard.status()
            self.assertFalse(gs["in_probation"])
            self.assertEqual(gs["crash_count"], 0)
            self.assertIsNotNone(gs["last_rollback"])
            self.assertEqual(gs["last_rollback"]["to_slot"], "A")

    def test_outside_probation_window_does_not_rollback_and_healthy_stabilizes(self):
        guard = cr.CrashLoopGuard(self.store, probation_seconds=300.0, crash_threshold=2, now_fn=lambda: self.clock[0])
        self.clock[0] += 305.0  # past 5-minute probation window
        res = guard.record_engine_crash("late_crash")
        self.assertEqual(res["action"], "none")
        self.assertEqual(res["reason"], "outside_probation_window")
        self.assertFalse(res["rolled_back"])
        self.assertEqual(self.store.load_state()["active"], "B")

        h = guard.record_healthy_scan()
        self.assertTrue(h["stabilized"])
        self.assertTrue(guard.status()["stabilized"])

    def test_corrupted_previous_slot_reports_rollback_failed_cleanly(self):
        # Corrupt slot A's manifest.sig so rollback cannot verify previous slot
        sig_path = os.path.join(self.store.slot_path("A"), "manifest.sig")
        with open(sig_path, "wb") as fh:
            fh.write(b"corrupted-signature")

        guard = cr.CrashLoopGuard(self.store, probation_seconds=300.0, crash_threshold=1, now_fn=lambda: self.clock[0])
        self.clock[0] += 15.0
        res = guard.record_engine_crash("SIGSEGV")
        self.assertEqual(res["action"], "rollback_failed")
        self.assertFalse(res["rolled_back"])
        self.assertEqual(res["reason"], "no_definitions")

    def test_cli_status_and_record_crash(self):
        out = io.StringIO()
        with mock.patch.object(sys, "stdout", out):
            rc = cr.main(["status", "--store", self.store_dir, "--keys-dir", self.keys_dir])
        self.assertEqual(rc, 0)
        doc = json.loads(out.getvalue())
        self.assertEqual(doc["active_slot"], "B")
        self.assertIs(doc["telemetry_enabled"], False)


    def test_symlinked_state_dir_and_state_file_refused_on_read_and_write(self):
        import errno

        victim = os.path.join(self.tmp, "victim.json")
        with open(victim, "w", encoding="utf-8") as fh:
            fh.write('{"schema":"wcos.crash_rollback.state.v1","crash_count":2}\n')

        # 1. Symlinked state file
        state_file = os.path.join(self.store_dir, cr.STATE_FILENAME)
        os.symlink(victim, state_file)
        self.assertIsNone(cr._read_json_nofollow(state_file))
        with self.assertRaises(OSError) as ctx:
            cr._write_json_atomic(state_file, {"schema": cr.SCHEMA_VERSION})
        self.assertEqual(ctx.exception.errno, errno.ELOOP)
        os.unlink(state_file)

        # 2. Symlinked parent directory
        real_dir = os.path.join(self.tmp, "real_state_dir")
        os.mkdir(real_dir)
        link_dir = os.path.join(self.tmp, "link_state_dir")
        os.symlink(real_dir, link_dir)
        link_path = os.path.join(link_dir, cr.STATE_FILENAME)
        self.assertIsNone(cr._read_json_nofollow(link_path))
        with self.assertRaises(OSError) as ctx2:
            cr._write_json_atomic(link_path, {"schema": cr.SCHEMA_VERSION})
        self.assertEqual(ctx2.exception.errno, errno.ELOOP)
        self.assertEqual(os.listdir(real_dir), [])

    def test_fifo_truncated_oversized_duplicate_key_and_bool_state_handled_safely(self):
        state_file = os.path.join(self.store_dir, cr.STATE_FILENAME)

        # FIFO must return None immediately without blocking
        os.mkfifo(state_file)
        self.assertIsNone(cr._read_json_nofollow(state_file))
        os.unlink(state_file)

        # Truncated JSON, duplicate keys, non-dict JSON, oversized state
        for raw in (
            b"{truncated",
            b'{"schema":"wcos.crash_rollback.state.v1","crash_count":1,"crash_count":9}',
            b"[1,2,3]",
            b" " * (cr.MAX_STATE_BYTES + 10),
        ):
            with open(state_file, "wb") as fh:
                fh.write(raw)
            self.assertIsNone(cr._read_json_nofollow(state_file))

        # Crafted bool / negative crash_count and bad timestamps sanitize cleanly to 0 / []
        with open(state_file, "w", encoding="utf-8") as fh:
            json.dump({
                "schema": cr.SCHEMA_VERSION,
                "tracked_slot": "B",
                "tracked_sequence": 2,
                "crash_count": True,
                "crash_timestamps": [True, "bad", 1234],
            }, fh)
        guard = cr.CrashLoopGuard(self.store, probation_seconds=300.0, crash_threshold=3, now_fn=lambda: self.clock[0])
        gs = guard._load_guard_state()
        self.assertEqual(gs["crash_count"], 0)
        self.assertEqual(gs["crash_timestamps"], [1234])

    def test_atomic_write_cleans_temp_file_on_replace_failure(self):
        work_dir = os.path.join(self.tmp, "atomic_cr")
        os.mkdir(work_dir)
        state_file = os.path.join(work_dir, cr.STATE_FILENAME)
        cr._write_json_atomic(state_file, {"schema": cr.SCHEMA_VERSION, "crash_count": 1})

        with mock.patch("crash_rollback.os.replace", side_effect=OSError("simulated replace error")):
            with self.assertRaises(OSError):
                cr._write_json_atomic(state_file, {"schema": cr.SCHEMA_VERSION, "crash_count": 2})

        self.assertEqual(os.listdir(work_dir), [cr.STATE_FILENAME])
        self.assertEqual(cr._read_json_nofollow(state_file)["crash_count"], 1)

    def test_guard_init_rejects_bool_and_non_finite_parameters(self):
        for bad_prob in (0, -1.0, float("nan"), float("inf"), True):
            with self.assertRaises(ValueError):
                cr.CrashLoopGuard(self.store, probation_seconds=bad_prob)
        for bad_thr in (0, -2, True):
            with self.assertRaises(ValueError):
                cr.CrashLoopGuard(self.store, crash_threshold=bad_thr)

if __name__ == "__main__":
    unittest.main()
