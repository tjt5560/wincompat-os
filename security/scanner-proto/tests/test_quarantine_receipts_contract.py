#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone host-only contract for optional quarantine receipts."""
from __future__ import annotations

import ast
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
PROTO = Path(__file__).resolve().parents[1]
REPO = PROTO.parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, PROTO / filename)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def eicar():
    return b"".join([
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
        b"EICAR-STANDARD-",
        b"ANTIVIRUS-TEST-FILE!",
        b"$H+H*",
    ])


class QuarantineReceiptsContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-quarantine-receipts-")
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name).resolve()
        self.store = self.tmp / "private-quarantine"
        self.receipts = self.tmp / "receipts" / "receipts.jsonl"
        self.q = load("quarantine_receipts_subject", "quarantine.py")
        self.ar = load("quarantine_receipts_schema", "app_receipts.py")
        self.counter = 0

    def sample(self):
        self.counter += 1
        p = self.tmp / f"confidential-sample-{self.counter}.com"
        p.write_bytes(eicar())
        return p

    def records(self):
        if not self.receipts.exists():
            return []
        return [json.loads(line) for line in self.receipts.read_text().splitlines()]

    def outcomes(self):
        return [(r["resource"], r["outcome"]) for r in self.records()]

    def test_disabled_by_default(self):
        p = self.sample()
        with mock.patch.object(self.q, "_load_quarantine_receipts",
                               side_effect=AssertionError("receipts must remain disabled")):
            meta = self.q.quarantine_file(str(p), str(self.store))
            self.assertEqual(self.q.restore_file(str(self.store), meta["id"]), str(p))
            self.assertEqual(p.read_bytes(), eicar())
            meta = self.q.quarantine_file(str(p), str(self.store))
            self.q.delete_file(str(self.store), meta["id"])
            with self.assertRaises(self.q.QuarantineError):
                self.q.delete_file(str(self.store), "missing")
        self.assertFalse(self.receipts.parent.exists())
        self.assertEqual(self.q.list_quarantine(str(self.store)), [])

    def test_detected_file_lifecycle_records_redacted_receipts(self):
        p = self.sample()
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        env.update(HOME=str(self.tmp / "home"), PYTHONDONTWRITEBYTECODE="1")
        scan = subprocess.run(
            [sys.executable, "-B", str(PROTO / "wcos_scan.py"), "scan", "--json",
             "--store=" + str(self.tmp / "scan-store"), "--", str(p)],
            cwd=self.tmp, env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(scan.returncode, 1, scan.stdout + scan.stderr)
        result = json.loads(scan.stdout)["results"][0]
        self.assertEqual(result["verdict"], "malicious")

        meta = self.q.quarantine_file(
            str(p), str(self.store), result["detections"],
            expect_sha256=result["sha256"], receipts_store=self.receipts)
        self.assertFalse(p.exists())
        restored = self.tmp / "confidential-restored.com"
        self.assertEqual(
            self.q.restore_file(str(self.store), meta["id"], str(restored),
                                receipts_store=str(self.receipts)),
            str(restored))
        self.assertEqual(restored.read_bytes(), eicar())
        second = self.q.quarantine_file(str(restored), str(self.store),
                                        receipts_store=self.receipts)
        self.assertIsNone(self.q.delete_file(str(self.store), second["id"],
                                             receipts_store=self.receipts))
        self.assertFalse(restored.exists())
        self.assertEqual(self.q.list_quarantine(str(self.store)), [])
        self.assertEqual(self.outcomes(), [
            ("quarantine-quarantine", "quarantined"),
            ("quarantine-restore", "allowed"),
            ("quarantine-quarantine", "quarantined"),
            ("quarantine-delete", "allowed"),
        ])
        for record in self.records():
            self.assertEqual(self.ar.validate_receipt(record), [])
            self.assertEqual(record["schema"], "wcos-app-receipt-v1")
            self.assertEqual(record["event_type"], "file_touch_summary")
            self.assertIs(record["telemetry_enabled"], False)
        text = self.receipts.read_text()
        for secret in (str(self.tmp), p.name, restored.name, "confidential",
                       meta["id"], second["id"], hashlib.sha256(eicar()).hexdigest(),
                       eicar().decode()):
            self.assertNotIn(secret, text)

    def test_failed_operations_are_denied(self):
        p = self.sample()
        with self.assertRaises(self.q.QuarantineError):
            self.q.quarantine_file(str(p), str(self.store), expect_sha256="0" * 64,
                                   receipts_store=self.receipts)
        self.assertEqual(p.read_bytes(), eicar())
        meta = self.q.quarantine_file(str(p), str(self.store))
        p.write_bytes(b"existing file")
        with self.assertRaises(self.q.QuarantineError):
            self.q.restore_file(str(self.store), meta["id"], receipts_store=self.receipts)
        self.assertEqual(p.read_bytes(), b"existing file")
        with self.assertRaises(self.q.QuarantineError):
            self.q.delete_file(str(self.store), "confidential-missing",
                               receipts_store=self.receipts)
        with mock.patch.object(self.q.os, "remove", side_effect=PermissionError("denied")):
            with self.assertRaises(PermissionError):
                self.q.delete_file(str(self.store), meta["id"], receipts_store=self.receipts)
        self.assertEqual(self.outcomes(), [
            ("quarantine-quarantine", "denied"),
            ("quarantine-restore", "denied"),
            ("quarantine-delete", "denied"),
            ("quarantine-delete", "denied"),
        ])
        self.assertEqual([m["id"] for m in self.q.list_quarantine(str(self.store))],
                         [meta["id"]])
        self.assertNotIn("confidential", self.receipts.read_text())

    def test_receipt_failure_preserves_operations_and_errors(self):
        corrupt = self.tmp / "corrupt.jsonl"
        corrupt.write_bytes(b"unrelated content\n")
        target = self.tmp / "target.jsonl"
        target.write_bytes(b"")
        link = self.tmp / "link.jsonl"
        link.symlink_to(target)
        blocker = self.tmp / "blocker"
        blocker.write_bytes(b"not a directory")

        for store in (corrupt, link, blocker / "r.jsonl", "", "relative.jsonl",
                      self.store / "receipts.jsonl"):
            with self.subTest(store=str(store)):
                p = self.sample()
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    meta = self.q.quarantine_file(str(p), str(self.store), receipts_store=store)
                    self.assertFalse(p.exists())
                    self.assertEqual(
                        self.q.restore_file(str(self.store), meta["id"], receipts_store=store),
                        str(p))
                    self.assertEqual(p.read_bytes(), eicar())
                    meta = self.q.quarantine_file(str(p), str(self.store))
                    self.q.delete_file(str(self.store), meta["id"], receipts_store=store)
                    with self.assertRaisesRegex(self.q.QuarantineError, "no such quarantine item"):
                        self.q.delete_file(str(self.store), "missing", receipts_store=store)
                self.assertEqual(err.getvalue(), "quarantine: receipt write failed\n" * 4)
                self.assertEqual(self.q.list_quarantine(str(self.store)), [])

        self.assertEqual(corrupt.read_bytes(), b"unrelated content\n")
        self.assertEqual(target.read_bytes(), b"")
        self.assertTrue(link.is_symlink())
        self.assertFalse((self.store / "receipts.jsonl").exists())

        p = self.sample()
        with mock.patch.object(self.q, "_load_quarantine_receipts", return_value=self.ar):
            with mock.patch.object(self.ar, "append_receipt", side_effect=OSError("disk full")):
                with contextlib.redirect_stderr(io.StringIO()) as err:
                    meta = self.q.quarantine_file(str(p), str(self.store),
                                                  receipts_store=self.receipts)
        self.assertFalse(p.exists())
        self.assertEqual(self.q.list_quarantine(str(self.store))[0]["id"], meta["id"])
        self.assertEqual(err.getvalue(), "quarantine: receipt write failed\n")

    def test_receipts_do_not_overwrite_source_or_restore_target(self):
        p = self.sample()
        with contextlib.redirect_stderr(io.StringIO()) as err:
            meta = self.q.quarantine_file(str(p), str(self.store), receipts_store=p)
            self.assertFalse(p.exists())
            with self.assertRaises(self.q.QuarantineError):
                self.q.restore_file(str(self.store), meta["id"],
                                    dest=str(self.store / "inside"), receipts_store=p)
            self.assertFalse(p.exists())
            destination = self.tmp / "destination.com"
            with self.assertRaises(self.q.QuarantineError):
                self.q.restore_file(str(self.store), "missing", dest=str(destination),
                                    receipts_store=destination)
            self.assertFalse(destination.exists())
            self.q.restore_file(str(self.store), meta["id"], dest=str(destination),
                                receipts_store=destination)
        self.assertEqual(destination.read_bytes(), eicar())
        self.assertEqual(err.getvalue(), "quarantine: receipt write failed\n" * 4)

    def test_existing_scanner_and_broker_callers_remain_disabled(self):
        for name in ("wcos_scan.py", "wcos_broker.py", "wcos_dbus.py", "engine_worker.py"):
            text = (PROTO / name).read_text(encoding="utf-8")
            for node in ast.walk(ast.parse(text)):
                if isinstance(node, ast.Call):
                    called = node.func.attr if isinstance(node.func, ast.Attribute) else (
                        node.func.id if isinstance(node.func, ast.Name) else "")
                    if called in ("quarantine_file", "restore_file", "delete_file"):
                        values = [k.value for k in node.keywords if k.arg == "receipts_store"]
                        if name == "wcos_broker.py" and called == "quarantine_file":
                            # The broker may forward only its own optional, disabled-by-default setting.
                            for value in values:
                                self.assertEqual(ast.dump(value), ast.dump(ast.parse(
                                    "self.receipts_store", mode="eval").body))
                        elif name == "wcos_scan.py":
                            for value in values:
                                self.assertEqual(ast.dump(value), ast.dump(ast.parse(
                                    "receipts", mode="eval").body))
                        else:
                            self.assertEqual(values, [], name)
            if name == "wcos_broker.py":
                broker = next(n for n in ast.parse(text).body
                              if isinstance(n, ast.ClassDef) and n.name == "Broker")
                init = next(n for n in broker.body
                            if isinstance(n, ast.FunctionDef) and n.name == "__init__")
                defaults = {a.arg: d for a, d in zip(init.args.kwonlyargs, init.args.kw_defaults)}
                self.assertIn("receipts_store", defaults)
                self.assertIsInstance(defaults["receipts_store"], ast.Constant)
                self.assertIsNone(defaults["receipts_store"].value)


if __name__ == "__main__":
    unittest.main()
