#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone host-only contract for optional broker quarantine receipts."""
from __future__ import annotations

import ast
import contextlib
import hashlib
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


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, PROTO / filename)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def eicar():
    return b"".join([
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
        b"EICAR-STANDARD-",
        b"ANTIVIRUS-TEST-FILE!",
        b"$H+H*",
    ])


class HookedEngine:
    def __init__(self, engine):
        self.engine = engine
        self.after = None

    def scan_fd(self, fd, label):
        result = self.engine.scan_fd(fd, label)
        if self.after is not None:
            action, self.after = self.after, None
            action()
        return result


class BrokerQuarantineReceiptsContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.wb = load("wcos_broker_quarantine_receipts_subject", "wcos_broker.py")
        cls.ar = load("broker_quarantine_receipts_schema", "app_receipts.py")
        cls.engine = cls.wb.Engine()
        cls.addClassCleanup(cls.engine.close)
        cls.engine.start()

    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-broker-quarantine-")
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name).resolve()
        self.store = self.tmp / "private-quarantine"
        self.receipts = self.tmp / "receipts" / "receipts.jsonl"
        self.hooked = HookedEngine(self.engine)
        self.broker = self.wb.Broker(self.hooked, str(self.store), receipts_store=self.receipts)
        self.counter = 0

    def sample(self, data=None):
        self.counter += 1
        p = self.tmp / f"confidential-sample-{self.counter}.com"
        p.write_bytes(eicar() if data is None else data)
        return p

    def scan(self, p, action=None, broker=None, quarantine=True):
        self.hooked.after = action
        return (broker or self.broker).scan_path(str(p), quarantine=quarantine)

    def records(self):
        if not self.receipts.exists():
            return []
        return [json.loads(line) for line in self.receipts.read_text().splitlines()]

    def outcomes(self):
        return [(r["resource"], r["outcome"]) for r in self.records()]

    def items(self):
        if not self.store.exists():
            return []
        return self.wb.qmod.list_quarantine(str(self.store))

    def assert_redacted(self, *paths):
        text = self.receipts.read_text()
        for r in self.records():
            self.assertEqual(self.ar.validate_receipt(r), [])
            self.assertEqual(r["schema"], "wcos-app-receipt-v1")
            self.assertEqual(r["event_type"], "file_touch_summary")
            self.assertIs(r["telemetry_enabled"], False)
        secrets = [str(self.tmp), "confidential", self.store.name,
                   hashlib.sha256(eicar()).hexdigest(), eicar().decode()]
        secrets.extend(p.name for p in paths)
        secrets.extend(item["id"] for item in self.items())
        for secret in secrets:
            self.assertNotIn(secret, text)

    def test_disabled_by_default(self):
        broker = self.wb.Broker(self.hooked, str(self.store))
        self.assertIsNone(broker.receipts_store)
        original = self.wb.qmod.quarantine_file
        p = self.sample()
        with mock.patch.object(self.wb.qmod, "_load_quarantine_receipts",
                               side_effect=AssertionError("receipts must remain disabled")), \
             mock.patch.object(self.wb.qmod, "quarantine_file", wraps=original) as call:
            result = self.scan(p, broker=broker)
            self.assertEqual(result["verdict"], "malicious")
            self.assertIn("quarantined_as", result)
            self.assertNotIn("receipts_store", call.call_args.kwargs)
            changed = self.sample()
            result = self.scan(changed, lambda: changed.write_bytes(b"changed"), broker=broker)
            self.assertEqual(result["quarantine_error"],
                             "file changed after it was scanned; not quarantined")
        self.assertEqual(sorted(x.name for x in self.tmp.iterdir()),
                         sorted([changed.name, self.store.name]))

    def test_successful_quarantine_and_unchanged_verdicts(self):
        p = self.sample()
        result = self.scan(p)
        self.assertEqual(result["verdict"], "malicious")
        self.assertIn("quarantined_as", result)
        self.assertFalse(p.exists())
        self.assertEqual(self.outcomes(), [("quarantine-quarantine", "quarantined")])
        self.assert_redacted(p)

        clean = self.sample(b"ordinary clean content\n")
        detected = self.sample()
        disabled = self.wb.Broker(self.hooked, str(self.store))
        for path in (clean, detected):
            for quarantine in ((False, True) if path == clean else (False,)):
                actual = self.scan(path, quarantine=quarantine)
                expected = self.scan(path, broker=disabled, quarantine=quarantine)
                actual.pop("ms", None)
                expected.pop("ms", None)
                self.assertEqual(actual, expected)
        self.assertEqual(len(self.records()), 1)
        self.assertEqual(self.scan(clean)["verdict"], "clean")

    def test_changed_files_record_one_denied_receipt(self):
        def append(p):
            with p.open("ab") as f:
                f.write(b"\nchanged")

        def replace(p):
            other = self.tmp / "replacement"
            other.write_bytes(eicar())
            os.replace(other, p)

        def same_metadata(p):
            before = p.stat()
            p.write_bytes(b"A" * len(eicar()))
            os.utime(p, ns=(before.st_atime_ns, before.st_mtime_ns))

        paths = []
        for change in (append, replace, same_metadata, lambda p: p.unlink()):
            p = self.sample()
            paths.append(p)
            before = len(self.records())
            with self.subTest(change=len(paths)):
                result = self.scan(p, lambda change=change, p=p: change(p))
                self.assertEqual(result["verdict"], "malicious")
                self.assertIn("quarantine_error", result)
                self.assertNotIn("quarantined_as", result)
                self.assertEqual(len(self.records()), before + 1)
                self.assertEqual(self.outcomes()[-1], ("quarantine-quarantine", "denied"))
        self.assertEqual(self.items(), [])
        for p in paths[:3]:
            self.assertTrue(p.exists())
        self.assert_redacted(*paths)

    def test_receipt_failure_preserves_results(self):
        corrupt = self.tmp / "corrupt.jsonl"
        corrupt.write_bytes(b"unrelated content\n")
        broker = self.wb.Broker(self.hooked, str(self.store), receipts_store=corrupt)
        disabled = self.wb.Broker(self.hooked, str(self.store))

        p = self.sample()
        with contextlib.redirect_stderr(io.StringIO()) as err:
            result = self.scan(p, broker=broker)
        self.assertEqual(result["verdict"], "malicious")
        self.assertIn("quarantined_as", result)
        self.assertFalse(p.exists())
        self.assertEqual(err.getvalue(), "quarantine: receipt write failed\n")

        p = self.sample()
        with contextlib.redirect_stderr(io.StringIO()) as err:
            result = self.scan(p, lambda: p.write_bytes(b"changed"), broker=broker)
        q = self.sample()
        baseline = self.scan(q, lambda: q.write_bytes(b"changed"), broker=disabled)
        self.assertEqual({k: v for k, v in result.items() if k not in ("path", "ms")},
                         {k: v for k, v in baseline.items() if k not in ("path", "ms")})
        self.assertEqual(err.getvalue(), "quarantine: receipt write failed\n")
        self.assertEqual(p.read_bytes(), b"changed")
        self.assertEqual(corrupt.read_bytes(), b"unrelated content\n")

        p = self.sample()
        overlap = self.wb.Broker(self.hooked, str(self.store), receipts_store=p)
        with contextlib.redirect_stderr(io.StringIO()) as err:
            result = self.scan(p, lambda: p.write_bytes(b"changed again"), broker=overlap)
        self.assertIn("quarantine_error", result)
        self.assertEqual(p.read_bytes(), b"changed again")
        self.assertEqual(err.getvalue(), "quarantine: receipt write failed\n")

    def test_default_entry_points_do_not_enable_receipts(self):
        guest = json.loads((PROTO / "dbus/broker.guest.json").read_text())
        self.assertFalse(guest.get("receipts_store"))
        for name in ("wcos_broker.py", "wcos_dbus.py"):
            tree = ast.parse((PROTO / name).read_text())
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    called = node.func.attr if isinstance(node.func, ast.Attribute) else (
                        node.func.id if isinstance(node.func, ast.Name) else "")
                    if called == "Broker":
                        values = [k.value for k in node.keywords if k.arg == "receipts_store"]
                        if name == "wcos_broker.py":
                            for value in values:
                                self.assertEqual(ast.dump(value), ast.dump(ast.Name(id="receipts", ctx=ast.Load())))
                        else:
                            self.assertEqual(values, [], name)


if __name__ == "__main__":
    unittest.main()
