#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone host-only contract for optional scanner command-line receipts."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
PROTO = Path(__file__).resolve().parents[1]


def eicar():
    return b"".join([
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
        b"EICAR-STANDARD-",
        b"ANTIVIRUS-TEST-FILE!",
        b"$H+H*",
    ])


class ScannerCliReceiptsContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-scanner-cli-")
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name).resolve()
        self.inputs = self.tmp / "inputs"
        self.inputs.mkdir()
        self.sample = self.inputs / "confidential-sample.com"
        self.sample.write_bytes(eicar())
        self.store = self.tmp / "quarantine"
        self.receipts = self.tmp / "receipts" / "receipts.jsonl"
        self.env = dict(os.environ)
        self.env.pop("PYTHONPATH", None)
        self.env.update(HOME=str(self.tmp / "home"), PYTHONDONTWRITEBYTECODE="1",
                        XDG_STATE_HOME=str(self.tmp / "state"))

    def run_cli(self, args, script="wcos_scan.py"):
        return subprocess.run([sys.executable, "-B", str(PROTO / script), *args],
                              cwd=self.tmp, env=self.env, capture_output=True,
                              text=True, timeout=30)

    def scan_args(self, quarantine=True):
        args = ["scan", "--store", str(self.store), "--json"]
        if quarantine:
            args.append("--quarantine")
        return args + [str(self.sample)]

    def qargs(self, action, qid=None):
        args = ["quarantine", action]
        if qid is not None:
            args.append(qid)
        return args + ["--store", str(self.store)]

    def quarantine(self, enabled=False):
        if not self.sample.exists():
            self.sample.write_bytes(eicar())
        args = self.scan_args()
        if enabled:
            args += ["--receipts-store", str(self.receipts)]
        result = self.run_cli(args)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        item = json.loads(result.stdout)["results"][0]
        self.assertEqual(item["verdict"], "malicious")
        self.assertFalse(self.sample.exists())
        return item["quarantined_as"]

    def records(self):
        if not self.receipts.exists():
            return []
        return [json.loads(line) for line in self.receipts.read_text().splitlines()]

    def items(self):
        result = self.run_cli(self.qargs("list") + ["--json"])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return json.loads(result.stdout)

    def test_default_operations_write_no_receipts(self):
        qid = self.quarantine()
        restored = self.run_cli(self.qargs("restore", qid))
        self.assertEqual(restored.returncode, 0, restored.stderr)
        self.assertEqual(self.sample.read_bytes(), eicar())
        qid = self.quarantine()
        deleted = self.run_cli(self.qargs("delete", qid))
        self.assertEqual(deleted.returncode, 0, deleted.stderr)
        self.assertEqual(self.items(), [])
        self.assertEqual(list(self.tmp.rglob("*.jsonl")), [])
        guest = json.loads((PROTO / "dbus/broker.guest.json").read_text())
        self.assertFalse(guest.get("receipts_store"))

    def test_enabled_lifecycle_and_failed_operations(self):
        qid = self.quarantine(enabled=True)
        dest = self.tmp / "confidential-restored.com"
        restored = self.run_cli(self.qargs("restore", qid) +
                                ["--to", str(dest), "--receipts-store", str(self.receipts)])
        self.assertEqual(restored.returncode, 0, restored.stderr)
        self.assertEqual(dest.read_bytes(), eicar())
        second = self.quarantine(enabled=True)
        deleted = self.run_cli(self.qargs("delete", second) +
                               ["--receipts-store=" + str(self.receipts)])
        self.assertEqual(deleted.returncode, 0, deleted.stderr)
        for action in ("restore", "delete"):
            failed = self.run_cli(self.qargs(action, "missing") +
                                  ["--receipts-store", str(self.receipts)])
            self.assertEqual(failed.returncode, 2, failed.stdout + failed.stderr)
        self.assertEqual(self.items(), [])

        records = self.records()
        self.assertEqual([(r["resource"], r["outcome"]) for r in records], [
            ("quarantine-quarantine", "quarantined"),
            ("quarantine-restore", "allowed"),
            ("quarantine-quarantine", "quarantined"),
            ("quarantine-delete", "allowed"),
            ("quarantine-restore", "denied"),
            ("quarantine-delete", "denied"),
        ])
        spec = importlib.util.spec_from_file_location("scanner_cli_receipts_schema",
                                                      PROTO / "app_receipts.py")
        ar = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ar)
        for record in records:
            self.assertEqual(ar.validate_receipt(record), [])
            self.assertEqual(record["schema"], "wcos-app-receipt-v1")
        text = self.receipts.read_text()
        for secret in (str(self.tmp), self.sample.name, dest.name, "confidential",
                       qid, second, hashlib.sha256(eicar()).hexdigest(), eicar().decode()):
            self.assertNotIn(secret, text)

    def test_unsupported_commands_are_rejected(self):
        result = self.run_cli(self.scan_args(quarantine=False) +
                              ["--receipts-store", str(self.receipts)])
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("--receipts-store", result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertTrue(self.sample.exists())
        self.assertFalse(self.store.exists())

        qid = self.quarantine()
        result = self.run_cli(self.qargs("list") + ["--receipts-store", str(self.receipts)])
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("--receipts-store", result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual([item["id"] for item in self.items()], [qid])
        self.assertFalse(self.receipts.parent.exists())

    def test_unsafe_paths_match_broker_and_change_nothing(self):
        directory = self.tmp / "directory"
        directory.mkdir()
        link = self.tmp / "link"
        link.symlink_to(directory, target_is_directory=True)
        corrupt = self.tmp / "corrupt.jsonl"
        corrupt.write_bytes(b"unrelated content\n")
        other = self.tmp / "other"
        other.write_bytes(b"")
        hard = self.tmp / "hard"
        os.link(other, hard)
        fifo = self.tmp / "fifo"
        os.mkfifo(fifo)
        readonly = self.tmp / "readonly"
        readonly.mkdir()
        readonly.chmod(0o555)
        self.addCleanup(readonly.chmod, 0o755)

        unsafe = [
            "", "relative.jsonl", str(self.tmp) + "/../escape.jsonl",
            "/dev/r.jsonl", "/proc/r.jsonl", "/sys/r.jsonl",
            str(self.tmp / "bad\nname"), str(directory), str(directory) + "/",
            str(link / "r.jsonl"), str(corrupt), str(hard), str(fifo),
            str(readonly / "r.jsonl"), str(corrupt / "child"),
            str(self.store), str(self.store / "r.jsonl"),
            str(PROTO / "wcos_scan.py"), str(PROTO / "new-receipts.jsonl"),
        ]
        for path in unsafe:
            with self.subTest(path=path):
                result = self.run_cli(self.scan_args() + ["--receipts-store=" + path])
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("--receipts-store", result.stderr)
                broker = self.run_cli(
                    ["scan", "--store", str(self.store), "--quarantine", str(self.sample),
                     "--receipts-store=" + path], script="wcos_broker.py")
                self.assertEqual(broker.returncode, 2, broker.stdout + broker.stderr)
                self.assertIn("--receipts-store", broker.stderr)
        self.assertEqual(self.sample.read_bytes(), eicar())
        self.assertFalse(self.store.exists())

        qid = self.quarantine()
        for action in ("restore", "delete"):
            for path in ("relative.jsonl", str(self.store / "r.jsonl"),
                         str(link / "r.jsonl"), str(corrupt), str(self.sample)):
                with self.subTest(action=action, path=path):
                    result = self.run_cli(self.qargs(action, qid) +
                                          ["--receipts-store=" + path])
                    self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                    self.assertIn("--receipts-store", result.stderr)
        self.assertEqual([item["id"] for item in self.items()], [qid])
        self.assertEqual(corrupt.read_bytes(), b"unrelated content\n")
        self.assertFalse(self.sample.exists())

    def test_scanner_inputs_and_restore_destination_are_protected(self):
        rules = self.tmp / "rules.yar"
        hashes = self.tmp / "hashes.json"
        definitions = self.tmp / "definitions"
        keys = self.tmp / "keys"
        cases = [
            (["--rules", str(rules)], rules),
            (["--hashes", str(hashes)], hashes),
            (["--definitions", str(definitions)], definitions / "r.jsonl"),
            (["--definitions", str(definitions), "--keys", str(keys)], keys / "r.jsonl"),
            ([], self.sample),
        ]
        for extra, path in cases:
            with self.subTest(path=str(path)):
                result = self.run_cli(self.scan_args() + extra +
                                      ["--receipts-store", str(path)])
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("overlaps", result.stderr)
        result = self.run_cli(["scan", "--quarantine", "--store", str(self.store),
                               str(self.inputs), "--receipts-store",
                               str(self.inputs / "new.jsonl")])
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertFalse(self.store.exists())

        qid = self.quarantine()
        dest = self.tmp / "destination.com"
        result = self.run_cli(self.qargs("restore", qid) +
                              ["--to", str(dest), "--receipts-store", str(dest)])
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("overlaps", result.stderr)
        self.assertFalse(dest.exists())
        self.assertEqual([item["id"] for item in self.items()], [qid])


if __name__ == "__main__":
    unittest.main()
