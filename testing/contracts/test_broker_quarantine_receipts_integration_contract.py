#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only integration from staged broker quarantine receipts to published status."""
from __future__ import annotations

import hashlib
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


WORKER = r"""
import json, os, sys
from pathlib import Path
base = Path(sys.argv[1])
mode = sys.argv[2]
root = base / "rootfs"
library = root / "usr/lib/wcos/security"
sys.path.insert(0, str(library))
import wcos_broker as wb
import app_receipts as ar
assert Path(wb.__file__).resolve().parent == library
assert Path(wb.qmod.__file__).resolve().parent == library
assert Path(ar.__file__).resolve().parent == library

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

store = root / "var/lib/wcos-sec/quarantine"
receipts = root / "var/lib/wcos-security/receipts/receipts.jsonl"
samples = base / "confidential-samples"
samples.mkdir(exist_ok=True)
counter = 0

def sample(data=None):
    global counter
    counter += 1
    p = samples / f"confidential-{mode}-{counter}.com"
    p.write_bytes(eicar() if data is None else data)
    return p

def records():
    if not receipts.exists() or mode == "corrupt":
        return []
    return [json.loads(line) for line in receipts.read_text().splitlines()]

engine = wb.Engine()
engine.start()
try:
    hooked = HookedEngine(engine)
    if mode == "enabled":
        broker = wb.Broker(hooked, str(store), receipts_store=receipts)
    elif mode == "corrupt":
        broker = wb.Broker(hooked, str(store), receipts_store=receipts)
    else:
        broker = wb.Broker(hooked, str(store))
        assert broker.receipts_store is None

    def scan(p, action=None, quarantine=True):
        hooked.after = action
        return broker.scan_path(str(p), quarantine=quarantine)

    clean = sample(b"ordinary clean content\n")
    clean_result = scan(clean)
    assert clean_result["verdict"] == "clean", clean_result
    assert clean.read_bytes() == b"ordinary clean content\n"

    scan_only = sample()
    only_result = scan(scan_only, quarantine=False)
    assert only_result["verdict"] == "malicious", only_result
    assert scan_only.read_bytes() == eicar()
    assert "quarantined_as" not in only_result

    before = records()
    detected = sample()
    quarantined = scan(detected)
    assert quarantined["verdict"] == "malicious", quarantined
    assert "quarantined_as" in quarantined, quarantined
    assert not detected.exists()
    after_quarantine = records()

    changed = sample()
    replacement = b"replacement content after scanning\n"
    refused = scan(changed, lambda: changed.write_bytes(replacement))
    assert refused["verdict"] == "malicious", refused
    assert refused["quarantine_error"] == "file changed after it was scanned; not quarantined", refused
    assert "quarantined_as" not in refused
    assert changed.read_bytes() == replacement
    after_refusal = records()

    items = wb.qmod.list_quarantine(str(store))
    assert len(items) == 1, items
    qid = items[0]["id"]
    restored = base / "restored-sample.com"
    wb.qmod.restore_file(str(store), qid, dest=str(restored))
    assert restored.read_bytes() == eicar()
    restored.unlink()
    assert wb.qmod.list_quarantine(str(store)) == []
    if receipts.exists() and mode != "corrupt":
        for r in records():
            assert ar.validate_receipt(r) == [], r

    print(json.dumps({
        "before": before,
        "after_quarantine": after_quarantine,
        "after_refusal": after_refusal,
        "quarantined": {k: v for k, v in quarantined.items() if k not in ("path", "ms", "quarantined_as")},
        "refused": {k: v for k, v in refused.items() if k not in ("path", "ms")},
        "qid": qid,
        "names": [p.name for p in (clean, scan_only, detected, changed)],
    }))
finally:
    engine.close()
"""


class BrokerQuarantineReceiptsIntegrationContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-broker-receipts-integration-")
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
        self.receipts = self.root / "var/lib/wcos-security/receipts/receipts.jsonl"
        self.env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.base / "home"),
            "XDG_STATE_HOME": str(self.base / "state"),
            "TMPDIR": str(self.base),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        for name in ("stage_archive_hook.py", "stage_security_status.py"):
            self.ok(self.run_cmd(str(DESKTOP / name), str(self.root)))

    def run_cmd(self, *args):
        return subprocess.run(
            [sys.executable, "-B", "-I", "-W", "error::ResourceWarning", *args],
            cwd=self.base, env=self.env, capture_output=True, text=True, timeout=90)

    def ok(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def scan(self, mode):
        return json.loads(self.ok(self.run_cmd("-c", WORKER, str(self.base), mode)).stdout)

    def publish(self):
        before = self.receipts.read_bytes() if self.receipts.exists() else None
        self.ok(self.run_cmd(
            str(self.root / "usr/libexec/wcos/wcos_security_status_publisher.py"),
            "run", "--test-root", str(self.root), "--once"))
        after = self.receipts.read_bytes() if self.receipts.exists() else None
        self.assertEqual(after, before)
        return json.loads((self.root / "run/wcos/security-status/status.json").read_text())

    def test_default_broker_writes_no_receipts(self):
        config = self.config.read_bytes()
        result = self.scan("default")
        for key in ("before", "after_quarantine", "after_refusal"):
            self.assertEqual(result[key], [])
        self.assertFalse(self.receipts.parent.exists())
        self.assertFalse((self.base / "home").exists())
        self.assertFalse((self.base / "state").exists())
        self.assertEqual(self.config.read_bytes(), config)
        self.assertFalse(json.loads(config).get("receipts_store"))
        self.assertFalse(self.publish().get("app_receipts", {}).get("receipts"))
        self.assertFalse(self.receipts.exists())

    def test_enabled_receipts_are_redacted_and_published(self):
        config = self.config.read_bytes()
        self.receipts.parent.mkdir(parents=True, mode=0o700)
        enabled = self.scan("enabled")
        self.assertEqual(enabled["before"], [])
        self.assertEqual(
            [(r["resource"], r["outcome"]) for r in enabled["after_quarantine"]],
            [("quarantine-quarantine", "quarantined")])
        records = enabled["after_refusal"]
        self.assertEqual(
            [(r["resource"], r["outcome"]) for r in records],
            [("quarantine-quarantine", "quarantined"), ("quarantine-quarantine", "denied")])
        for record in records:
            self.assertEqual(record["schema"], "wcos-app-receipt-v1")
            self.assertIs(record["telemetry_enabled"], False)

        published = self.publish()["app_receipts"]
        self.assertEqual(published["status"], "ok")
        self.assertEqual(published["total_count"], 2)
        self.assertEqual(
            sorted((r["resource"], r["outcome"]) for r in published["receipts"]),
            [("quarantine-quarantine", "denied"), ("quarantine-quarantine", "quarantined")])
        secrets = [
            str(self.base), "confidential", "confidential-samples",
            "/var/lib/wcos-sec/quarantine", "wcos-sec/quarantine",
            enabled["qid"], hashlib.sha256(eicar()).hexdigest(), eicar().decode(),
            "replacement content after scanning", *enabled["names"],
        ]
        for text in (self.receipts.read_text(), json.dumps(published)):
            for secret in secrets:
                self.assertNotIn(secret, text)

        before = self.receipts.read_bytes()
        shutil.rmtree(self.base / "confidential-samples")
        default = self.scan("default")
        self.assertEqual(self.receipts.read_bytes(), before)
        self.assertEqual(default["quarantined"], enabled["quarantined"])
        self.assertEqual(default["refused"], enabled["refused"])
        self.assertEqual(self.publish()["app_receipts"], published)
        self.assertEqual(self.config.read_bytes(), config)

    def test_receipt_write_failure_preserves_broker_results(self):
        default = self.scan("default")
        shutil.rmtree(self.base / "confidential-samples")
        self.receipts.parent.mkdir(parents=True, mode=0o700)
        self.receipts.write_bytes(b"invalid receipt data\n")
        corrupt = self.scan("corrupt")
        self.assertEqual(corrupt["quarantined"], default["quarantined"])
        self.assertEqual(corrupt["refused"], default["refused"])
        self.assertEqual(self.receipts.read_bytes(), b"invalid receipt data\n")


if __name__ == "__main__":
    unittest.main()
