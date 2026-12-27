#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone contract for the host-only event consumer CLI, using synthetic events."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
CLI = Path(__file__).resolve().parents[1] / "event_consumer.py"


def event(kind: str, pid: int = 100, **kw) -> dict:
    rec = {
        "schema": "wcos.security.event.v1",
        "ts": 1734470400,
        "source": "bpf_lsm",
        "kind": kind,
        "pid": pid,
        "app_id": "app-example.scope",
    }
    rec.update(kw)
    return rec


def encode(*records) -> bytes:
    return b"".join(
        (r if isinstance(r, bytes) else json.dumps(r).encode("utf-8")) + b"\n"
        for r in records
    )


CONNECT = event("connect")
DETAILED = event("connect", dst_addr="192.0.2.44", dst_port=8443, proto="tcp")
ALERT = event(
    "exec", 200,
    exe="/home/synthetic-user/Downloads/tool",
    path="/home/synthetic-user/Downloads/tool",
)


class TestEventConsumerCLI(unittest.TestCase):
    def setUp(self) -> None:
        td = tempfile.TemporaryDirectory(prefix="wcos-event-cli-")
        self.addCleanup(td.cleanup)
        self.base = Path(td.name).resolve()
        self.store = self.base / "receipts" / "receipts.jsonl"
        self.tmp = self.base / "tmp"
        self.tmp.mkdir()

    def run_cli(self, *args: str, data: bytes = b"") -> subprocess.CompletedProcess:
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env.update({"HOME": "/nonexistent", "PYTHONDONTWRITEBYTECODE": "1", "TMPDIR": str(self.tmp)})
        result = subprocess.run(
            [sys.executable, "-B", "-W", "error::ResourceWarning", str(CLI), *args],
            input=data, cwd=str(self.base), env=env, capture_output=True, timeout=30, check=False,
        )
        self.assertEqual(list(self.tmp.iterdir()), [])
        return result

    def summary(self, result: subprocess.CompletedProcess, code: int) -> dict:
        self.assertEqual(result.returncode, code, (result.stdout, result.stderr))
        return json.loads(result.stdout)

    def rows(self, path: Path) -> list[dict]:
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]

    def test_default_stdin_and_file_write_no_receipts(self) -> None:
        data = encode(CONNECT, DETAILED, b"not-json")
        result = self.run_cli(data=data)
        summary = self.summary(result, 0)
        self.assertEqual(summary["records"], 1)
        self.assertEqual(summary["malformed_lines"], 2)
        self.assertNotIn("receipts_written", summary)
        self.assertEqual(result.stderr, b"")
        src = self.base / "events.jsonl"
        src.write_bytes(data)
        self.assertEqual(self.summary(self.run_cli(str(src)), 0), summary)
        self.assertEqual(self.summary(self.run_cli("-"), 0)["records"], 0)
        self.summary(self.run_cli(str(src), "--strict"), 2)
        self.assertEqual(sorted(p.name for p in self.base.iterdir()), ["events.jsonl", "tmp"])

    def test_receipts_are_redacted_and_appended(self) -> None:
        alerts = self.base / "alerts.jsonl"
        events = self.base / "normalized.jsonl"
        data = encode(DETAILED, event("connect", pid=0), ALERT, b"{bad")
        summary = self.summary(self.run_cli(
            "--receipts-store", str(self.store),
            "--alerts-out", str(alerts),
            "--events-out", str(events),
            data=data,
        ), 1)
        self.assertEqual(summary["records"], 2)
        self.assertEqual(summary["malformed_lines"], 2)
        self.assertEqual(summary["receipts_written"], 2)
        self.assertEqual(summary["receipt_write_failures"], 0)
        rows = self.rows(self.store)
        self.assertEqual([r["event_type"] for r in rows], ["network_egress", "file_touch_summary"])
        self.assertEqual(len(self.rows(alerts)), 1)
        self.assertEqual(len(self.rows(events)), 1)
        text = self.store.read_text(encoding="utf-8")
        for private in ("192.0.2.44", "8443", "synthetic-user"):
            self.assertNotIn(private, text)
        for path in (alerts, events):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.summary(self.run_cli("--receipts-store", str(self.store), data=encode(CONNECT)), 0)
        self.assertEqual(len(self.rows(self.store)), 3)

    def test_receipt_failure_preserves_alerts(self) -> None:
        self.store.parent.mkdir()
        target = self.base / "target"
        target.write_bytes(b"unchanged\n")
        self.store.symlink_to(target)
        alerts = self.base / "alerts.jsonl"
        result = self.run_cli(
            "--receipts-store", str(self.store), "--alerts-out", str(alerts),
            data=encode(DETAILED, ALERT),
        )
        summary = self.summary(result, 3)
        self.assertEqual(summary["receipt_write_failures"], 2)
        self.assertEqual(summary["last_receipt_error"], "receipt_write_failed")
        self.assertEqual(summary["alerts_emitted"], 1)
        self.assertEqual(len(self.rows(alerts)), 1)
        self.assertEqual(target.read_bytes(), b"unchanged\n")
        self.assertIn(b"app receipt write failed", result.stderr)

    def test_limits_reject_excess_input_before_writing(self) -> None:
        data = encode(CONNECT, CONNECT)
        opts = ("--receipts-store", str(self.store), "--events-out", str(self.base / "out"))
        self.summary(self.run_cli("--max-lines", "2", "--max-input-bytes", str(len(data)), data=data), 0)
        for extra in (
            ("--max-lines", "1"),
            ("--max-input-bytes", str(len(data) - 1)),
            ("--max-lines", "0"),
            ("--max-line-bytes", "0"),
            ("--max-input-bytes", str(64 * 1024 * 1024 + 1)),
        ):
            with self.subTest(extra=extra):
                result = self.run_cli(*opts, *extra, data=data)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, b"")
                self.assertFalse(self.store.parent.exists())
                self.assertFalse((self.base / "out").exists())
        result = self.run_cli("--max-lines", "1", data=data.rstrip(b"\n"))
        self.assertEqual(result.returncode, 2)
        summary = self.summary(self.run_cli(
            "--receipts-store", str(self.store), "--max-line-bytes", "300",
            data=encode(b"x" * 301, CONNECT),
        ), 0)
        self.assertEqual(summary["malformed_lines"], 1)
        self.assertEqual(summary["receipts_written"], 1)

    def test_unsafe_inputs_and_collisions_are_refused(self) -> None:
        src = self.base / "events.jsonl"
        data = encode(CONNECT)
        src.write_bytes(data)
        link = self.base / "link.jsonl"
        link.symlink_to(src)
        hard = self.base / "hard.jsonl"
        os.link(src, hard)
        fifo = self.base / "fifo"
        os.mkfifo(fifo)
        cases = [
            (str(link),),
            (str(fifo),),
            (str(self.base),),
            (str(self.base / "missing"),),
            (str(src), "--events-out", str(src)),
            (str(src), "--alerts-out", str(hard)),
            (str(src), "--receipts-store", str(hard)),
            ("-", "--receipts-store", ""),
            ("-", "--events-out", str(self.base / "same"), "--alerts-out", str(self.base / "same")),
            ("-", "--events-out", str(self.base / "same"), "--receipts-store", str(self.base / "same")),
        ]
        for args in cases:
            with self.subTest(args=args):
                result = self.run_cli(*args, data=data)
                self.assertEqual(result.returncode, 2, (args, result.stdout, result.stderr))
                self.assertEqual(result.stdout, b"")
        self.assertEqual(src.read_bytes(), data)
        self.assertFalse((self.base / "same").exists())


if __name__ == "__main__":
    unittest.main()
