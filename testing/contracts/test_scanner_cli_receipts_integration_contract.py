#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only integration from staged scanner command-line receipts to published status."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
DESKTOP = ROOT / "kernel/systemd-image/desktop"
SOURCE = ROOT / "security/scanner-proto"


def eicar():
    return b"".join([
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
        b"EICAR-STANDARD-",
        b"ANTIVIRUS-TEST-FILE!",
        b"$H+H*",
    ])


class ScannerCliReceiptsIntegrationContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-scanner-receipts-integration-")
        self.addCleanup(td.cleanup)
        self.base = Path(td.name).resolve()
        self.root = self.base / "rootfs"
        (self.root / "etc/wcos/security").mkdir(parents=True)
        (self.root / "run").mkdir()
        gid = os.getgid()
        (self.root / "etc/group").write_text(
            f"wcos-users:x:{gid}:wcos-user\nwcos-app:x:{gid + 1}:\n", encoding="utf-8")
        (self.root / "etc/passwd").write_text(
            f"wcos-user:x:1002:{gid}::/:/bin/false\n"
            f"wcos-app:x:1001:{gid + 1}::/:/bin/false\n", encoding="utf-8")
        self.config = self.root / "etc/wcos/security/broker.json"
        shutil.copyfile(SOURCE / "dbus/broker.guest.json", self.config)
        self.initial_config = self.config.read_bytes()
        self.library = self.root / "usr/lib/wcos/security"
        self.scanner = self.library / "wcos_scan.py"
        self.store = self.root / "var/lib/wcos-sec/quarantine"
        self.receipts = self.root / "var/lib/wcos-security/receipts/receipts.jsonl"
        self.inputs = self.base / "private-input-folder"
        self.inputs.mkdir()
        self.env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.base / "home"),
            "XDG_STATE_HOME": str(self.base / "state"),
            "TMPDIR": str(self.base),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        self.counter = 0
        self.secrets = {
            str(self.base), self.base.name, self.inputs.name,
            "var/lib/wcos-sec/quarantine", "var/lib/wcos-security/receipts",
            "receipts.jsonl", "wcos_scan.py",
            hashlib.sha256(eicar()).hexdigest(), eicar().decode(),
        }
        for name in ("stage_archive_hook.py", "stage_security_status.py"):
            self.ok(self.run_cmd(str(DESKTOP / name), str(self.root)))
        self.assertEqual(self.scanner.read_bytes(), (SOURCE / "wcos_scan.py").read_bytes())

    def run_cmd(self, *args):
        return subprocess.run(
            [sys.executable, "-B", "-I", "-W", "error::ResourceWarning", *args],
            cwd=self.base, env=self.env, capture_output=True, text=True, timeout=90)

    def ok(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def cli(self, args, enabled=False, path=None):
        args = list(args)
        if enabled:
            args += ["--receipts-store", str(self.receipts if path is None else path)]
        return self.run_cmd(str(self.scanner), *args)

    def sample(self, label, data=None):
        self.counter += 1
        path = self.inputs / f"private-{label}-{self.counter}.com"
        path.write_bytes(eicar() if data is None else data)
        self.secrets.update((str(path), path.name, path.stem))
        return path

    def scan(self, paths, enabled=False, quarantine=True):
        args = ["scan", "--store", str(self.store), "--json"]
        if quarantine:
            args.append("--quarantine")
        return self.cli(args + [str(p) for p in paths], enabled)

    def quarantine(self, label, enabled=False):
        path = self.sample(label)
        result = self.scan([path], enabled)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        item = json.loads(result.stdout)["results"][0]
        self.assertEqual(item["verdict"], "malicious")
        self.assertFalse(path.exists())
        qid = item["quarantined_as"]
        self.secrets.add(qid)
        return path, qid

    def qargs(self, action, qid=None):
        args = ["quarantine", action]
        if qid is not None:
            args.append(qid)
        return args + ["--store", str(self.store)]

    def items(self):
        return json.loads(self.ok(self.cli(self.qargs("list") + ["--json"])).stdout)

    def destination(self):
        path = self.base / "private-restored-document.com"
        self.secrets.update((str(path), path.name, path.stem))
        return path

    def records(self):
        if not self.receipts.exists():
            return []
        return [json.loads(line) for line in self.receipts.read_text().splitlines()]

    def publish(self):
        before = self.receipts.read_bytes() if self.receipts.exists() else None
        self.ok(self.run_cmd(
            str(self.root / "usr/libexec/wcos/wcos_security_status_publisher.py"),
            "run", "--test-root", str(self.root), "--once"))
        after = self.receipts.read_bytes() if self.receipts.exists() else None
        self.assertEqual(after, before)
        return json.loads((self.root / "run/wcos/security-status/status.json").read_text())

    def assert_private(self, value):
        if isinstance(value, dict):
            for key, child in value.items():
                self.assert_private(key)
                self.assert_private(child)
        elif isinstance(value, list):
            for child in value:
                self.assert_private(child)
        elif isinstance(value, str):
            self.assertNotIn("/", value)
            self.assertNotIn("\\", value)
            for secret in self.secrets:
                self.assertNotIn(secret, value)

    def assert_no_receipts_anywhere(self):
        for directory, _, files in os.walk(self.base):
            for name in files:
                path = Path(directory) / name
                if path.is_relative_to(self.library):
                    continue
                self.assertNotEqual(path.suffix, ".jsonl", str(path))
                if path.is_file() and not path.is_symlink():
                    data = path.read_bytes()
                    if path == self.root / "run/wcos/security-status/status.json":
                        continue
                    if path.is_relative_to(self.root / "usr"):
                        continue
                    self.assertNotIn(b"wcos-app-receipt-v1", data, str(path))
        self.assertFalse(self.receipts.parent.exists())
        self.assertFalse((self.base / "home").exists())
        self.assertFalse((self.base / "state").exists())

    def test_default_quarantine_restore_and_delete_write_no_receipts(self):
        original, first = self.quarantine("restore")
        self.assert_no_receipts_anywhere()
        self.assertEqual([item["id"] for item in self.items()], [first])
        self.ok(self.cli(self.qargs("restore", first)))
        self.assertEqual(original.read_bytes(), eicar())
        self.assert_no_receipts_anywhere()

        _, second = self.quarantine("alternate")
        dest = self.destination()
        self.ok(self.cli(self.qargs("restore", second) + ["--to", str(dest)]))
        self.assertEqual(dest.read_bytes(), eicar())
        self.assert_no_receipts_anywhere()

        deleted, third = self.quarantine("delete")
        self.ok(self.cli(self.qargs("delete", third)))
        self.assertFalse(deleted.exists())
        self.assertEqual(self.items(), [])
        for action in ("restore", "delete"):
            failed = self.cli(self.qargs(action, third))
            self.assertEqual(failed.returncode, 2, failed.stdout + failed.stderr)
        self.assert_no_receipts_anywhere()
        self.assertFalse(self.publish().get("app_receipts", {}).get("receipts"))
        self.assert_no_receipts_anywhere()
        self.assertEqual(self.config.read_bytes(), self.initial_config)
        self.assertFalse(json.loads(self.initial_config).get("receipts_store"))

    def test_enabled_receipts_are_private_and_published(self):
        clean = self.sample("clean", b"ordinary clean content\n")
        self.ok(self.scan([clean], enabled=True))
        self.assertEqual(clean.read_bytes(), b"ordinary clean content\n")
        self.assertEqual(self.records(), [])

        expected = []

        def check(resource, outcome):
            expected.append((resource, outcome))
            records = self.records()
            self.assertEqual([(r["resource"], r["outcome"]) for r in records], expected)
            self.assert_private(records)

        original, first = self.quarantine("restore", enabled=True)
        check("quarantine-quarantine", "quarantined")
        self.ok(self.cli(self.qargs("restore", first), enabled=True))
        self.assertEqual(original.read_bytes(), eicar())
        check("quarantine-restore", "allowed")

        _, second = self.quarantine("alternate", enabled=True)
        check("quarantine-quarantine", "quarantined")
        dest = self.destination()
        self.ok(self.cli(self.qargs("restore", second) + ["--to", str(dest)], enabled=True))
        self.assertEqual(dest.read_bytes(), eicar())
        check("quarantine-restore", "allowed")

        deleted, third = self.quarantine("delete", enabled=True)
        check("quarantine-quarantine", "quarantined")
        self.ok(self.cli(self.qargs("delete", third), enabled=True))
        self.assertFalse(deleted.exists())
        check("quarantine-delete", "allowed")
        self.assertEqual(self.items(), [])

        for action in ("restore", "delete"):
            failed = self.cli(self.qargs(action, third), enabled=True)
            self.assertEqual(failed.returncode, 2, failed.stdout + failed.stderr)
            check("quarantine-" + action, "denied")

        spec = importlib.util.spec_from_file_location(
            "staged_scanner_app_receipts", self.library / "app_receipts.py")
        schema = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(schema)
        for record in self.records():
            self.assertEqual(schema.validate_receipt(record), [])
            self.assertEqual(record["schema"], "wcos-app-receipt-v1")
            self.assertIs(record["telemetry_enabled"], False)

        published = self.publish()["app_receipts"]
        self.assertEqual(published["status"], "ok")
        self.assertEqual(published["total_count"], len(expected))
        self.assertEqual(
            sorted((r["resource"], r["outcome"]) for r in published["receipts"]),
            sorted(expected))
        self.assert_private(published["receipts"])
        text = json.dumps(published)
        for secret in self.secrets:
            self.assertNotIn(secret, text)
        self.assertEqual(self.config.read_bytes(), self.initial_config)

    def test_omitting_option_preserves_existing_receipts(self):
        original, first = self.quarantine("restore", enabled=True)
        before = self.receipts.read_bytes()
        self.ok(self.cli(self.qargs("restore", first)))
        self.assertEqual(original.read_bytes(), eicar())
        self.assertEqual(self.receipts.read_bytes(), before)

        _, second = self.quarantine("delete")
        self.assertEqual(self.receipts.read_bytes(), before)
        self.ok(self.cli(self.qargs("delete", second)))
        self.assertEqual(self.receipts.read_bytes(), before)

        _, third = self.quarantine("later")
        self.ok(self.cli(self.qargs("delete", third), enabled=True))
        self.assertTrue(self.receipts.read_bytes().startswith(before))
        self.assertEqual(
            [(r["resource"], r["outcome"]) for r in self.records()],
            [("quarantine-quarantine", "quarantined"), ("quarantine-delete", "allowed")])
        self.assert_private(self.records())
        self.assertEqual(self.items(), [])

    def test_rejected_receipt_options_leave_files_unchanged(self):
        pending = self.sample("pending")
        rejected = self.scan([pending], enabled=True, quarantine=False)
        self.assertEqual(rejected.returncode, 2, rejected.stdout + rejected.stderr)
        self.assertEqual(pending.read_bytes(), eicar())
        self.assertFalse(self.store.exists())

        original, qid = self.quarantine("protected")
        cases = [
            self.qargs("list"),
            self.qargs("restore", qid),
            self.qargs("delete", qid),
        ]
        for args in cases:
            path = self.receipts if args[1] == "list" else Path("relative-receipts.jsonl")
            result = self.cli(args, enabled=True, path=path)
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("--receipts-store", result.stderr)
            self.assertFalse(original.exists())
            self.assertEqual([item["id"] for item in self.items()], [qid])
        self.assert_no_receipts_anywhere()


if __name__ == "__main__":
    unittest.main()
