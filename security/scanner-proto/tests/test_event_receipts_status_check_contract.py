#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone contract for the host-only event receipts to Security Center check."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
PROTO = Path(__file__).resolve().parents[1]
CHECK = "event_receipts_status_check.py"


class TestEventReceiptsStatusCheck(unittest.TestCase):
    def setUp(self) -> None:
        td = tempfile.TemporaryDirectory(prefix="wcos-receipts-check-contract-")
        self.addCleanup(td.cleanup)
        self.base = Path(td.name).resolve()
        self.tmp = self.base / "tmp"
        self.tmp.mkdir()
        self.cwd = self.base / "cwd"
        self.cwd.mkdir()

    def run_check(self, script: Path, *args: str) -> subprocess.CompletedProcess:
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env.update({"HOME": "/nonexistent", "TMPDIR": str(self.tmp), "PYTHONDONTWRITEBYTECODE": "1"})
        r = subprocess.run(
            [sys.executable, "-B", "-W", "error::ResourceWarning", str(script), *args],
            cwd=str(self.cwd), env=env, capture_output=True, text=True, timeout=120, check=False,
        )
        self.assertEqual(list(self.tmp.iterdir()), [], "temporary files were left behind")
        self.assertEqual(list(self.cwd.iterdir()), [], "check wrote into its working directory")
        return r

    def copy_modules(self) -> Path:
        dest = self.base / "modules"
        dest.mkdir()
        for src in PROTO.glob("*.py"):
            if src.is_file():
                shutil.copy2(src, dest / src.name)
        return dest

    def wrap(self, dest: Path, name: str, mutation: str) -> None:
        original = dest / name
        saved = dest / ("original_" + name)
        original.rename(saved)
        original.write_text(
            "import json, subprocess, sys\n"
            "from pathlib import Path\n"
            f"r = subprocess.run([sys.executable, '-B', {str(saved)!r}, *sys.argv[1:]], "
            "input=sys.stdin.buffer.read(), capture_output=True)\n"
            "doc = json.loads(r.stdout)\n"
            + mutation + "\n"
            "print(json.dumps(doc))\n"
            "sys.exit(r.returncode)\n",
            encoding="utf-8",
        )

    def assert_fails(self, dest: Path) -> dict:
        r = self.run_check(dest / CHECK)
        self.assertEqual(r.returncode, 1, (r.stdout, r.stderr))
        doc = json.loads(r.stdout)
        self.assertEqual(doc["result"], "fail")
        self.assertTrue(doc.get("error"))
        return doc

    def test_synthetic_events_reach_status_as_redacted_receipts(self) -> None:
        r = self.run_check(PROTO / CHECK)
        self.assertEqual(r.returncode, 0, (r.stdout, r.stderr))
        doc = json.loads(r.stdout)
        self.assertEqual(doc["result"], "pass")
        self.assertTrue(doc["host_only"])
        self.assertEqual(doc["checks"], {
            "invalid_events_create_nothing": True,
            "missing_store_degraded": True,
            "redacted_receipts_in_status": True,
            "invalid_events_preserve_store": True,
            "stored_receipt_text_redacted": True,
            "corrupt_store_degraded": True,
            "symlinked_store_degraded": True,
            "restored_store_readable": True,
        })

    def test_detects_private_data_in_status(self) -> None:
        dest = self.copy_modules()
        self.wrap(dest, "security_center_status.py",
                  "for row in doc['app_receipts']['receipts']:\n"
                  "    row['summary'] += ' 192.0.2.44'")
        doc = self.assert_fails(dest)
        self.assertNotIn("192.0.2.44", json.dumps(doc))

    def test_detects_missing_store_reported_as_ok(self) -> None:
        dest = self.copy_modules()
        self.wrap(dest, "security_center_status.py",
                  "if doc['app_receipts']['reason'] == 'app_receipts_missing':\n"
                  "    doc['app_receipts']['status'] = 'ok'")
        self.assert_fails(dest)

    def test_detects_corrupt_store_reported_as_ok(self) -> None:
        dest = self.copy_modules()
        self.wrap(dest, "security_center_status.py",
                  "if doc['app_receipts']['reason'] == 'app_receipts_invalid':\n"
                  "    doc['app_receipts']['status'] = 'ok'")
        doc = self.assert_fails(dest)
        self.assertTrue(doc["checks"].get("redacted_receipts_in_status"))

    def test_detects_invalid_events_creating_store(self) -> None:
        dest = self.copy_modules()
        self.wrap(dest, "event_consumer.py",
                  "store = Path(sys.argv[sys.argv.index('--receipts-store') + 1])\n"
                  "if not store.exists():\n"
                  "    store.parent.mkdir(parents=True)\n"
                  "    store.write_text('')")
        self.assert_fails(dest)

    def test_rejects_external_paths_and_reports_missing_command(self) -> None:
        target = self.base / "external"
        r = self.run_check(PROTO / CHECK, "--output", str(target))
        self.assertEqual(r.returncode, 2)
        self.assertFalse(target.exists())
        dest = self.copy_modules()
        (dest / "event_consumer.py").unlink()
        self.assert_fails(dest)


if __name__ == "__main__":
    unittest.main()
