#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone contract for optional app receipts from synthetic security events."""
from __future__ import annotations

import copy
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
PROTO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROTO))


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, PROTO / (name + ".py"))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


ec = _load("event_consumer")
ar = _load("app_receipts")


def event(kind: str, pid: int = 100, **kw) -> dict:
    rec = {
        "schema": ec.SCHEMA_V1,
        "ts": 1734470400.5,
        "source": "fanotify" if kind in ("write", "open_exec_perm") else "bpf_lsm",
        "kind": kind,
        "pid": pid,
        "app_id": "app-example.scope",
    }
    rec.update(kw)
    return rec


def connect(pid: int = 100, **kw) -> dict:
    data = {"dst_addr": "192.0.2.44", "dst_port": 8443, "proto": "tcp"}
    data.update(kw)
    return event("connect", pid, **data)


def suspicious(pid: int = 100, **kw) -> dict:
    data = {
        "exe": "/home/synthetic-user/Downloads/private-tool",
        "path": "/home/synthetic-user/Downloads/private-tool",
    }
    data.update(kw)
    return event("exec", pid, **data)


def stream(records: list) -> io.BytesIO:
    lines = [r if isinstance(r, bytes) else json.dumps(r).encode("utf-8") for r in records]
    return io.BytesIO(b"\n".join(lines) + b"\n")


class TestEventConsumerAppReceipts(unittest.TestCase):
    def setUp(self) -> None:
        td = tempfile.TemporaryDirectory(prefix="wcos-event-receipts-")
        self.addCleanup(td.cleanup)
        self.base = Path(td.name).resolve()
        self.store = self.base / "receipts" / "receipts.jsonl"

    def receipts(self) -> list[dict]:
        if not self.store.exists():
            return []
        rows = [json.loads(line) for line in self.store.read_text(encoding="utf-8").splitlines()]
        for row in rows:
            self.assertEqual(ar.validate_receipt(row), [])
        return rows

    def test_default_consumer_writes_no_receipts(self) -> None:
        consumer = ec.EventConsumer()
        with mock.patch.object(ec, "_load_app_receipts", side_effect=AssertionError("loaded")):
            self.assertEqual(consumer.consume_record(event("connect")), (None, []))
            with self.assertRaises(ValueError):
                consumer.consume_record(connect())
            summary = consumer.consume_jsonl_stream(stream([event("connect"), suspicious()]))
        self.assertEqual(summary["alerts_emitted"], 1)
        self.assertEqual(
            set(summary),
            {"records", "malformed_lines", "alerts_emitted", "ring_drops",
             "wine_tracked", "wine_evictions", "wine_attributed", "wine_inherited"},
        )
        self.assertNotIn("receipts_written", consumer.stats)
        self.assertEqual(list(self.base.iterdir()), [])

    def test_network_and_behavioural_receipts_are_redacted(self) -> None:
        consumer = ec.EventConsumer(receipts_store=self.store)
        self.assertFalse(self.store.parent.exists())
        first = connect(path="/home/synthetic-user/private-document.txt")
        original = copy.deepcopy(first)
        self.assertEqual(consumer.consume_record(first), (None, []))
        self.assertEqual(first, original)
        consumer.consume_record(connect(dst_addr="2001:db8::44", dst_port=5353, proto="udp"))
        consumer.consume_record(event("connect"))
        baseline = ec.EventConsumer()
        self.assertEqual(consumer.consume_record(suspicious()), baseline.consume_record(suspicious()))
        rows = self.receipts()
        self.assertEqual(
            [r["event_type"] for r in rows],
            ["network_egress", "network_egress", "network_egress", "file_touch_summary"],
        )
        self.assertIn("TCP", rows[0]["summary"])
        self.assertIn("UDP", rows[1]["summary"])
        self.assertIn("WCOS-BEH-003", rows[3]["summary"])
        for row in rows:
            self.assertEqual(row["app_id"], "app-example.scope")
            self.assertEqual(row["outcome"], "info")
            self.assertEqual(row["timestamp_unix"], 1734470400)
            self.assertFalse(row["telemetry_enabled"])
        text = self.store.read_text(encoding="utf-8")
        for secret in ("192.0.2.44", "2001:db8::44", "8443", "5353", "synthetic-user", "private-"):
            self.assertNotIn(secret, text)
        self.assertEqual(consumer.stats["receipts_written"], 4)
        self.assertEqual(consumer.stats["receipt_write_failures"], 0)

    def test_wine_attribution_and_private_app_ids(self) -> None:
        consumer = ec.EventConsumer(receipts_store=self.store)
        wine = {
            "pid": 200,
            "wineserver_pid": 199,
            "prefix": "/home/synthetic-user/.wine",
            "pe_path": r"C:\Users\synthetic-user\Downloads\tool.exe",
        }
        consumer.consume_record(event("fork", 200, wine=wine))
        consumer.consume_record(event("fork", 201, ppid=200))
        consumer.consume_record(event("write", 201, path="/tmp/ordinary.txt"))
        self.assertEqual(self.receipts(), [])
        consumer.consume_record(connect(201))
        _, alerts = consumer.consume_record(suspicious(201))
        self.assertEqual(len(alerts), 1)
        self.assertEqual([r["app_id"] for r in self.receipts()], ["wine.tool.exe", "wine.tool.exe"])
        private = [
            "person@example.invalid",
            "/home/synthetic-user/app",
            "192.0.2.44",
            "ghp_" + "A" * 24,
        ]
        for app in private:
            consumer.consume_record(connect(300, app_id=app))
        self.assertEqual([r["app_id"] for r in self.receipts()[2:]], ["unknown"] * len(private))

    def test_invalid_events_write_nothing(self) -> None:
        consumer = ec.EventConsumer(receipts_store=self.store)
        bad = [
            [],
            connect(schema="wrong"),
            connect(pid=0),
            connect(source="unknown"),
            connect(ts=float("nan")),
            connect(unknown_field=1),
            connect(dst_addr="not-an-address"),
            connect(dst_addr=["192.0.2.1"]),
            connect(dst_port=0),
            connect(dst_port=65536),
            connect(dst_port=True),
            connect(proto="icmp"),
            connect(proto=[]),
            connect(source="fanotify"),
            event("connect", dst_addr="192.0.2.44"),
            event("exec", dst_addr="192.0.2.44", dst_port=443, proto="tcp"),
            suspicious(wine={"pid": 999}),
        ]
        for rec in bad:
            with self.subTest(rec=rec), self.assertRaises(ValueError):
                consumer.consume_record(rec)
        self.assertFalse(self.store.parent.exists())
        self.assertEqual(consumer.stats["records"], 0)

        consumer.consume_record(connect(ts=-1))
        _, alerts = consumer.consume_record(suspicious(400, ts=-1))
        self.assertEqual(len(alerts), 1)
        self.assertFalse(self.store.exists())

        consumer.consume_record(connect())
        before = self.store.read_bytes()
        valid_bad = [r for r in bad if not (isinstance(r, dict) and r.get("ts") != r.get("ts"))]
        summary = consumer.consume_jsonl_stream(stream([b"{broken", *valid_bad]))
        self.assertEqual(summary["malformed_lines"], len(valid_bad) + 1)
        self.assertEqual(self.store.read_bytes(), before)

    def test_evaluator_failure_writes_no_receipt(self) -> None:
        evaluator = mock.Mock()
        evaluator.process.side_effect = ValueError("synthetic evaluator failure")
        consumer = ec.EventConsumer(evaluator=evaluator, receipts_store=self.store)
        with self.assertRaises(ValueError):
            consumer.consume_record(suspicious())
        self.assertFalse(self.store.exists())

    def test_write_failure_preserves_alerts_and_recovers(self) -> None:
        target = self.base / "target.jsonl"
        target.write_text("unchanged\n", encoding="utf-8")
        self.store.parent.mkdir()
        self.store.symlink_to(target)
        consumer = ec.EventConsumer(receipts_store=self.store)
        alerts_out = self.base / "alerts.jsonl"
        with self.assertLogs(ec.__name__, level="WARNING") as logs:
            summary = consumer.consume_jsonl_stream(
                stream([connect(), suspicious(), b"not-json"]),
                alerts_out_path=str(alerts_out),
            )
        self.assertEqual(summary["receipt_write_failures"], 2)
        self.assertEqual(summary["receipts_written"], 0)
        self.assertEqual(summary["last_receipt_error"], "receipt_write_failed")
        self.assertEqual(summary["alerts_emitted"], 1)
        self.assertEqual(summary["malformed_lines"], 1)
        saved = [json.loads(line) for line in alerts_out.read_text(encoding="utf-8").splitlines()]
        _, expected = ec.EventConsumer().consume_record(suspicious())
        self.assertEqual(saved, expected)
        self.assertEqual(target.read_text(encoding="utf-8"), "unchanged\n")
        self.assertNotIn("synthetic-user", "\n".join(logs.output))
        self.assertNotIn(str(self.store), "\n".join(logs.output))

        with mock.patch.object(consumer._receipts_module, "append_receipt", side_effect=ValueError("failed")):
            with self.assertLogs(ec.__name__, level="WARNING"):
                _, alerts = consumer.consume_record(suspicious(500))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(consumer.stats["receipt_write_failures"], 3)

        self.store.unlink()
        consumer.consume_record(connect())
        self.assertEqual(len(self.receipts()), 1)
        self.assertEqual(consumer.stats["receipts_written"], 1)

    def test_unavailable_receipts_module_preserves_alerts(self) -> None:
        consumer = ec.EventConsumer(receipts_store=self.store)
        with mock.patch.object(ec, "_load_app_receipts", side_effect=ImportError("unavailable")):
            with self.assertLogs(ec.__name__, level="WARNING"):
                result = consumer.consume_record(suspicious())
        self.assertEqual(result, ec.EventConsumer().consume_record(suspicious()))
        self.assertEqual(consumer.stats["receipt_write_failures"], 1)

    def test_stream_does_not_overwrite_receipts_store(self) -> None:
        consumer = ec.EventConsumer(receipts_store=self.store)
        consumer.consume_record(connect())
        before = self.store.read_bytes()
        alias = self.base / "alias.jsonl"
        os.link(self.store, alias)
        for kwargs in (
            {"events_out_path": str(self.store)},
            {"alerts_out_path": str(self.store)},
            {"alerts_out_path": str(alias)},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                consumer.consume_jsonl_stream(stream([connect()]), **kwargs)
        self.assertEqual(self.store.read_bytes(), before)
        summary = consumer.consume_jsonl_stream(stream([connect(), suspicious()]))
        self.assertEqual(summary["receipts_written"], 3)
        self.assertEqual(summary["receipt_write_failures"], 0)
        self.assertEqual(summary["last_receipt_error"], "")
        self.assertEqual(len(self.receipts()), 3)


if __name__ == "__main__":
    unittest.main()
