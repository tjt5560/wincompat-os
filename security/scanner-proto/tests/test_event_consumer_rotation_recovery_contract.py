#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for recovering interrupted rotated event consumption."""
from __future__ import annotations

import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
SP = Path(__file__).resolve().parents[1]


def load(name: str):
    spec = importlib.util.spec_from_file_location("wcos_recovery_test_" + name, SP / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


og = load("wcos_open_gate")
ar = load("app_receipts")

CRASH = r'''
import importlib.util, os, sys
from pathlib import Path
sp = Path(sys.argv[1])
point = sys.argv[2]
sys.path.insert(0, str(sp))
import event_consumer as ec

def die():
    os._exit(86)

if point == "before_cursor":
    ec._RotatedInput.commit = lambda self: die()
elif point == "after_cursor":
    ec._ConsumerRecovery.cleanup = lambda self, batch: die()
elif point == "after_prepare":
    original = ec._ConsumerRecovery.save
    def save(self, batch):
        original(self, batch)
        die()
    ec._ConsumerRecovery.save = save
elif point == "after_alerts":
    original_output = ec._atomic_rotated_output
    def output(path, content, stream):
        original_output(path, content, stream)
        if path.endswith("alerts.jsonl"):
            die()
    ec._atomic_rotated_output = output
elif point == "after_receipts":
    original_load = ec._load_app_receipts
    def load_receipts():
        module = original_load()
        original_append = module.append_receipt_batch
        def append(*args, **kwargs):
            original_append(*args, **kwargs)
            die()
        module.append_receipt_batch = append
        return module
    ec._load_app_receipts = load_receipts
elif point == "fallback_after_receipts":
    import errno
    original_load = ec._load_app_receipts
    def load_receipts():
        module = original_load()
        original_append = module.append_receipt_batch
        def append(*args, **kwargs):
            original_set = os.setxattr
            def unsupported(*a, **kw):
                raise OSError(errno.ENOTSUP, "unsupported")
            os.setxattr = unsupported
            try:
                original_append(*args, **kwargs)
            finally:
                os.setxattr = original_set
            die()
        module.append_receipt_batch = append
        return module
    ec._load_app_receipts = load_receipts
else:
    raise SystemExit("unknown crash point")
raise SystemExit(ec.main(sys.argv[3:]))
'''


def event(kind: str, pid: int = 100, **kw) -> dict:
    rec = {
        "schema": "wcos.security.event.v1",
        "ts": 1734470400.5,
        "source": "bpf_lsm",
        "kind": kind,
        "pid": pid,
        "app_id": "app-example.scope",
    }
    rec.update(kw)
    return rec


class EventConsumerRotationRecoveryContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-consumer-recovery-")
        self.addCleanup(td.cleanup)
        self.base = Path(td.name).resolve()
        os.chmod(self.base, 0o700)
        self.events = self.base / "events.jsonl"
        self.alerts = self.base / "alerts.jsonl"
        self.normalized = self.base / "normalized.jsonl"
        self.receipts = self.base / "receipts" / "receipts.jsonl"
        self.pending = Path(str(self.events) + ".consumer-pending")
        cfg = og.GateConfig(events_out=str(self.events), events_rotation=True, events_segments=2)
        output = og.GateEventOutput(cfg, start_worker=False)
        output.close()
        self.records = [
            event("connect", dst_addr="192.0.2.44", dst_port=8443, proto="tcp"),
            event("connect", dst_addr="192.0.2.44", dst_port=8443, proto="tcp"),
            event("exec", exe="/home/synthetic-user/Downloads/private-tool",
                  path="/home/synthetic-user/Downloads/private-tool"),
        ]
        self.write_events(self.records)

    def write_events(self, records):
        with self.events.open("a", encoding="utf-8") as fh:
            for rec in records:
                fh.write(json.dumps(rec) + "\n")

    def args(self):
        return [
            str(self.events), "--rotated",
            "--events-out", str(self.normalized),
            "--alerts-out", str(self.alerts),
            "--receipts-store", str(self.receipts),
        ]

    def run_process(self, command):
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env.update(HOME="/nonexistent", PYTHONDONTWRITEBYTECODE="1")
        return subprocess.run(command, cwd=self.base, env=env, capture_output=True,
                              text=True, timeout=30, check=False)

    def consume(self, args=None):
        return self.run_process([
            sys.executable, "-B", "-W", "error::ResourceWarning",
            str(SP / "event_consumer.py"), *(self.args() if args is None else args)])

    def crash(self, point):
        result = self.run_process([
            sys.executable, "-B", "-W", "error::ResourceWarning",
            "-c", CRASH, str(SP), point, *self.args()])
        self.assertEqual(result.returncode, 86, result.stderr)
        self.assertTrue(self.pending.exists())
        self.assertEqual(stat.S_IMODE(self.pending.stat().st_mode), 0o600)

    def rows(self, path):
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]

    def cursor(self):
        fd = os.open(str(self.events) + ".cursor", os.O_RDONLY)
        try:
            return og._rotation_read(fd)[1]["offset"]
        finally:
            os.close(fd)

    def assert_complete(self):
        self.assertEqual(len(self.rows(self.alerts)), 1)
        self.assertEqual(len(self.rows(self.normalized)), 1)
        receipts = self.rows(self.receipts)
        consumer_receipts = [r for r in receipts if r["app_id"] == "app-example.scope"]
        self.assertEqual([r["event_type"] for r in consumer_receipts],
                         ["network_egress", "network_egress", "file_touch_summary"])
        self.assertEqual(self.cursor(), len(self.records))
        self.assertFalse(self.pending.exists())

    def test_crash_before_cursor_recovers_without_duplicates(self):
        self.crash("before_cursor")
        self.assertEqual(self.cursor(), 0)
        self.assert_outputs_written()
        result = self.consume()
        self.assertEqual(result.returncode, 1, result.stderr)
        summary = json.loads(result.stdout)
        self.assertTrue(summary["rotation_recovered"])
        self.assertEqual(summary["alerts_emitted"], 1)
        self.assertEqual(summary["receipts_written"], 3)
        self.assert_complete()

        again = self.consume()
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertEqual(json.loads(again.stdout)["records"], 0)
        self.assertEqual(len(self.rows(self.receipts)), 3)

    def assert_outputs_written(self):
        self.assertEqual(len(self.rows(self.alerts)), 1)
        self.assertEqual(len(self.rows(self.receipts)), 3)

    def test_crashes_at_other_publication_points(self):
        for point in ("after_prepare", "after_alerts", "after_receipts",
                      "fallback_after_receipts", "after_cursor"):
            with self.subTest(point=point):
                # Each subtest uses the same initial state.
                self.reset_files()
                self.crash(point)
                result = self.consume([str(self.events), "--rotated"])
                self.assertIn(result.returncode, (0, 1), result.stderr)
                self.assert_complete()

    def reset_files(self):
        for path in (self.alerts, self.normalized, self.receipts, self.pending):
            if path.exists():
                path.unlink()
        self.events.write_bytes(b"")
        self.write_events(self.records)
        fd = os.open(str(self.events) + ".cursor", os.O_RDWR)
        try:
            _, cursor = og._rotation_read(fd)
            cursor.pop("checksum", None)
            cursor["offset"] = 0
            og._rotation_save(fd, cursor)
        finally:
            os.close(fd)

    def test_recovery_preserves_receipts_from_other_writers(self):
        self.crash("after_receipts")
        other = ar.build_receipt(
            app_id="other-app", app_name="other-app", event_type="file_touch_summary",
            resource="write", outcome="info", summary="Other activity",
            timestamp_unix=1734470401)
        ar.append_receipt(self.receipts, other)
        ar.prune_receipts(self.receipts, now_unix=1734470402)
        result = self.consume()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assert_complete()
        self.assertEqual(sum(r["app_id"] == "other-app" for r in self.rows(self.receipts)), 1)

    def test_fallback_stops_if_another_writer_changes_receipts(self):
        self.crash("fallback_after_receipts")
        other = ar.build_receipt(
            app_id="other-app", app_name="other-app", event_type="file_touch_summary",
            resource="write", outcome="info", summary="Other activity",
            timestamp_unix=1734470401)
        ar.append_receipt(self.receipts, other)
        before = self.receipts.read_bytes()
        result = self.consume()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(self.receipts.read_bytes(), before)
        self.assertEqual(self.cursor(), 0)
        self.assertTrue(self.pending.exists())

    def test_recovery_uses_saved_batch_and_leaves_new_events(self):
        self.crash("before_cursor")
        self.write_events([event("connect", pid=101)])
        changed = self.consume([
            str(self.events), "--rotated", "--alerts-out", str(self.base / "different.jsonl")])
        self.assertEqual(changed.returncode, 2)
        self.assertTrue(self.pending.exists())
        self.assertEqual(self.cursor(), 0)

        result = self.consume()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assert_complete()
        later = self.consume()
        self.assertEqual(later.returncode, 0, later.stderr)
        self.assertEqual(json.loads(later.stdout)["records"], 1)
        self.assertEqual(len(self.rows(self.receipts)), 4)

    def test_unsafe_or_damaged_recovery_file_is_rejected(self):
        self.crash("before_cursor")
        original = self.pending.read_bytes()
        self.pending.write_bytes(b"damaged")
        self.assertEqual(self.consume().returncode, 2)
        self.assertEqual(self.cursor(), 0)
        self.pending.write_bytes(original)

        os.chmod(self.pending, 0o644)
        self.assertEqual(self.consume().returncode, 2)
        os.chmod(self.pending, 0o600)

        saved = self.base / "saved-pending"
        self.pending.rename(saved)
        self.pending.symlink_to(saved)
        self.assertEqual(self.consume().returncode, 2)
        self.pending.unlink()
        saved.rename(self.pending)

        overlap = self.consume([str(self.events), "--rotated", "--alerts-out", str(self.pending)])
        self.assertEqual(overlap.returncode, 2)
        result = self.consume()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assert_complete()

    def test_receipt_failure_is_reported_and_not_repeated(self):
        self.receipts.parent.mkdir()
        self.receipts.mkdir()
        result = self.consume()
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertEqual(json.loads(result.stdout)["receipt_write_failures"], 3)
        self.assertEqual(self.cursor(), len(self.records))
        self.assertFalse(self.pending.exists())
        self.assertEqual(len(self.rows(self.alerts)), 1)

    def test_normal_and_nonrotated_consumption(self):
        result = self.consume()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertNotIn("rotation_recovered", json.loads(result.stdout))
        self.assert_complete()

        plain = self.base / "plain.jsonl"
        plain.write_text(json.dumps(self.records[0]) + "\n", encoding="utf-8")
        result = self.consume([str(plain), "--receipts-store", str(self.receipts)])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.rows(self.receipts)), 4)
        self.assertFalse(Path(str(plain) + ".consumer-pending").exists())


if __name__ == "__main__":
    unittest.main()
