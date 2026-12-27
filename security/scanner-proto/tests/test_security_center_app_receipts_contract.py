#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone contract for read-only app activity receipts in Security Center status."""

from __future__ import annotations

import contextlib
import copy
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
REPO_ROOT = Path(__file__).resolve().parents[3]
PROTO = REPO_ROOT / "security" / "scanner-proto"
STATUS = PROTO / "security_center_status.py"


def _load(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, PROTO / filename)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestSecurityCenterAppReceiptsContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.scs = _load("wcos_contract_security_center_receipts", "security_center_status.py")
        cls.ar = _load("wcos_contract_app_receipts", "app_receipts.py")

    def setUp(self) -> None:
        td = tempfile.TemporaryDirectory(prefix="wcos-receipts-status-")
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name).resolve()
        self.store = self.tmp / "receipts.jsonl"
        self.rows = [self._receipt(i) for i in range(15)]
        self._write(self.rows)

    def _receipt(self, i: int) -> dict:
        denied = i % 2 == 1
        return self.ar.build_receipt(
            app_id="org.example.editor",
            app_name="Example Editor",
            event_type="permission_denied" if denied else "scan_verdict",
            resource="camera" if denied else "editor.exe",
            outcome="denied" if denied else "clean",
            summary=f"Synthetic activity {i}",
            timestamp_unix=1000 + i,
        )

    def _write(self, rows) -> None:
        self.store.write_text(
            "".join(json.dumps(r, sort_keys=True) + "\n" for r in rows), encoding="utf-8"
        )

    @contextlib.contextmanager
    def _healthy(self):
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(
                self.scs, "summarize_protection",
                return_value={"state": "ready", "degraded": False, "degraded_reason": ""},
            ))
            stack.enter_context(mock.patch.object(
                self.scs, "summarize_definitions", return_value={"status": "ok"},
            ))
            stack.enter_context(mock.patch.object(
                self.scs, "summarize_quarantine", return_value={"corrupt_count": 0},
            ))
            stack.enter_context(mock.patch.object(
                self.scs, "summarize_behavioural_alerts", return_value={"by_severity": {}},
            ))
            stack.enter_context(mock.patch.object(
                self.scs, "summarize_exclusions", return_value={"status": "ok"},
            ))
            yield

    def _status(self, **kwargs):
        return self.scs.build_status(now_fn=lambda: 2000, **kwargs)

    def _cli(self, *args: str) -> dict:
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env["HOME"] = "/nonexistent"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        result = subprocess.run(
            [sys.executable, "-B", "-W", "error::ResourceWarning", str(STATUS), *args],
            cwd=str(self.tmp),
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def _assert_degraded(self, path, reason=None) -> dict:
        with self._healthy():
            doc = self._status(receipts_store_path=path)
        self.assertEqual(doc["overall"], "degraded")
        rec = doc["app_receipts"]
        self.assertEqual(rec["status"], "degraded")
        self.assertTrue(rec["read_only"])
        self.assertTrue(rec["fail_closed"])
        self.assertEqual(rec["receipts"], [])
        self.assertEqual(rec["total_count"], 0)
        self.assertEqual(rec["returned_count"], 0)
        self.assertEqual(rec["by_event_type"], {})
        self.assertEqual(rec["by_outcome"], {})
        self.assertIn(rec["reason"], doc["reasons"])
        if reason:
            self.assertEqual(rec["reason"], reason)
        self.assertNotIn(str(self.tmp), json.dumps(doc))
        return doc

    def test_valid_store_is_bounded_and_unchanged(self) -> None:
        self.store.chmod(0o440)
        before = self.store.read_bytes()
        before_stat = self.store.stat()
        with self._healthy(), mock.patch.object(
            self.scs, "_load_app_receipts", return_value=self.ar
        ), mock.patch.object(
            self.ar, "query_receipts", wraps=self.ar.query_receipts
        ) as query, mock.patch.object(
            self.ar, "_write_lines_atomic", side_effect=AssertionError("store must not be written")
        ):
            base = self._status()
            doc = self._status(receipts_store_path=self.store)
        query.assert_called_once()
        self.assertEqual(doc["overall"], "protected")
        self.assertEqual(doc["reasons"], [])
        rec = doc.pop("app_receipts")
        self.assertEqual(doc, base)
        self.assertEqual(rec["status"], "ok")
        self.assertTrue(rec["read_only"])
        self.assertFalse(rec["fail_closed"])
        self.assertEqual(rec["total_count"], 15)
        self.assertEqual(rec["returned_count"], 10)
        self.assertTrue(rec["truncated"])
        self.assertEqual(rec["receipts"], list(reversed(self.rows))[:10])
        self.assertEqual(rec["by_event_type"], {"permission_denied": 7, "scan_verdict": 8})
        self.assertEqual(rec["by_outcome"], {"clean": 8, "denied": 7})
        self.assertEqual(self.store.read_bytes(), before)
        after_stat = self.store.stat()
        self.assertEqual(after_stat.st_mtime_ns, before_stat.st_mtime_ns)
        self.assertEqual(stat.S_IMODE(after_stat.st_mode), 0o440)
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir()), ["receipts.jsonl"])

        cli = self._cli("--receipts-store", str(self.store))
        self.assertEqual(cli["app_receipts"], rec)
        views = self.scs.build_progressive_views(cli)
        self.assertEqual(views["advanced_view"]["app_receipts"], rec)

        limited = self._cli("--receipts-store", str(self.store), "--recent-limit", "2")
        self.assertEqual(limited["app_receipts"]["receipts"], list(reversed(self.rows))[:2])
        capped = self.scs.summarize_app_receipts(self.store, recent_limit=1000)
        self.assertEqual(capped["returned_count"], 15)
        self.assertFalse(capped["truncated"])

    def test_no_store_preserves_existing_output(self) -> None:
        expected_keys = {
            "schema", "schema_version", "generated_at", "overall", "reasons",
            "telemetry_enabled", "network_io", "protection", "definitions",
            "quarantine", "behavioural_alerts", "exclusions",
        }
        with self._healthy(), mock.patch.object(
            self.scs, "_load_app_receipts",
            side_effect=AssertionError("receipts module must not load by default"),
        ):
            base = self._status()
            explicit = self._status(receipts_store_path=None)
        self.assertEqual(set(base), expected_keys)
        self.assertEqual(base, explicit)
        self.assertEqual(base["overall"], "protected")
        self.assertNotIn("app_receipts", self.scs.build_progressive_views(base)["advanced_view"])
        self.assertEqual(set(self._cli()), expected_keys)

        permissions = self.tmp / "permissions.json"
        permissions.write_text(json.dumps({
            "schema": "wcos-app-permissions-v1",
            "schema_version": 1,
            "telemetry_enabled": False,
            "default_policy": "deny",
            "updated_unix": 1000,
            "apps": {},
        }), encoding="utf-8")
        with self._healthy():
            both = self._status(permissions_store_path=permissions, receipts_store_path=self.store)
        self.assertEqual(both["overall"], "protected")
        self.assertEqual(both["app_permissions"]["status"], "ok")
        self.assertEqual(both["app_receipts"]["status"], "ok")

    def test_cleared_store_is_valid_and_text_is_redacted(self) -> None:
        self.store.write_bytes(b"")
        with self._healthy():
            doc = self._status(receipts_store_path=self.store)
        self.assertEqual(doc["overall"], "protected")
        self.assertEqual(doc["app_receipts"]["status"], "ok")
        self.assertEqual(doc["app_receipts"]["receipts"], [])
        self.assertFalse(doc["app_receipts"]["truncated"])

        row = copy.deepcopy(self.rows[0])
        row["summary"] = "Contact person@example.test about " + "/home/" + "example/doc"
        row["app_name"] = "x" * 500
        self._write([row])
        rec = self.scs.summarize_app_receipts(self.store)
        self.assertEqual(rec["status"], "ok")
        item = rec["receipts"][0]
        self.assertNotIn("person@example.test", item["summary"])
        self.assertNotIn("/home/" + "example", item["summary"])
        self.assertLessEqual(len(item["app_name"]), self.ar.MAX_LABEL_LEN)

    def test_missing_store_degrades_and_is_not_created(self) -> None:
        missing = self.tmp / "missing.jsonl"
        self._assert_degraded(missing, "app_receipts_missing")
        self._assert_degraded(self.tmp / "absent" / "missing.jsonl", "app_receipts_missing")
        self._assert_degraded("", "app_receipts_invalid")
        cli = self._cli("--receipts-store", str(missing))
        self.assertEqual(cli["overall"], "degraded")
        self.assertIn("app_receipts_missing", cli["reasons"])
        self.assertEqual(cli["app_receipts"]["receipts"], [])
        self.assertFalse(missing.exists())
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir()), ["receipts.jsonl"])

    def test_corrupt_store_reports_no_receipts(self) -> None:
        good = json.dumps(self.rows[-1]).encode() + b"\n"

        def changed(**fields):
            row = copy.deepcopy(self.rows[0])
            row.update(fields)
            return good + json.dumps(row).encode() + b"\n"

        duplicate = json.dumps(self.rows[0])[:-1] + ', "outcome": "clean"}'
        cases = [
            b"{broken",
            b"\xff\xfe",
            b"[]",
            b"NaN",
            good + b"{broken\n",
            good + b"[" * 2000 + b"]" * 2000 + b"\n",
            good + duplicate.encode() + b"\n",
            changed(schema_version=True),
            changed(schema_version=2),
            changed(event_type=[]),
            changed(outcome="unknown"),
            changed(telemetry_enabled=True),
            changed(unexpected="field"),
            changed(summary="\ud800"),
            changed(app_id="org.example.editor\n"),
            good + b" " * (self.ar.DEFAULT_MAX_BYTES + 1),
        ]
        for index, data in enumerate(cases):
            with self.subTest(case=index):
                self.store.write_bytes(data)
                self._assert_degraded(self.store, "app_receipts_invalid")
                self.assertEqual(self.store.read_bytes(), data)
        self.store.write_bytes(good + b"{broken\n")
        cli = self._cli("--receipts-store", str(self.store))
        self.assertEqual(cli["overall"], "degraded")
        self.assertEqual(cli["app_receipts"]["receipts"], [])

    def test_symlinks_and_special_files_are_refused(self) -> None:
        link = self.tmp / "link.jsonl"
        link.symlink_to(self.store)
        dangling = self.tmp / "dangling.jsonl"
        dangling.symlink_to(self.tmp / "absent.jsonl")
        parent = self.tmp / "parent"
        parent.symlink_to(self.tmp, target_is_directory=True)
        fifo = self.tmp / "fifo"
        os.mkfifo(fifo)
        before = self.store.read_bytes()
        for path in (link, dangling, parent / "receipts.jsonl", fifo, self.tmp):
            with self.subTest(path=path.name):
                self._assert_degraded(path, "app_receipts_invalid")
                cli = self._cli("--receipts-store", str(path))
                self.assertEqual(cli["overall"], "degraded")
                self.assertEqual(cli["app_receipts"]["receipts"], [])
        self.assertTrue(link.is_symlink())
        self.assertEqual(self.store.read_bytes(), before)

    def test_query_uses_the_validated_snapshot(self) -> None:
        original = self.ar.query_receipts

        def replace_then_query(path, **kwargs):
            self.store.unlink()
            return original(path, **kwargs)

        with self._healthy(), mock.patch.object(
            self.scs, "_load_app_receipts", return_value=self.ar
        ), mock.patch.object(self.ar, "query_receipts", side_effect=replace_then_query):
            doc = self._status(receipts_store_path=self.store)
        self.assertEqual(doc["app_receipts"]["status"], "ok")
        self.assertEqual(doc["app_receipts"]["receipts"], list(reversed(self.rows))[:10])


if __name__ == "__main__":
    unittest.main()
