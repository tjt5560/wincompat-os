#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Bare-metal Live USB / offline fail-closed strict-parity contract for behavioural_cli,
behavioural_rules, definitions, and engine_worker."""
from __future__ import annotations

import errno
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[3]
SCANNER_DIR = REPO_ROOT / "security" / "scanner-proto"
if str(SCANNER_DIR) not in sys.path:
    sys.path.insert(0, str(SCANNER_DIR))

import behavioural_cli as bcli  # noqa: E402
import behavioural_rules as br  # noqa: E402
import definitions as defs  # noqa: E402
import engine_worker as ew  # noqa: E402


class BareMetalBehaviouralDefinitionsAndEngineWorkerContract(unittest.TestCase):
    def test_behavioural_cli_readonly_output_zero_residue_fat32_and_unreadable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ro_dir = root / "ro_out"
            ro_dir.mkdir()
            ev_path = root / "events.jsonl"
            ev_path.write_text(
                json.dumps({"ts": 100.0, "kind": "exec", "pid": 42, "path": "/tmp/drop.exe"}) + "\n",
                encoding="utf-8",
            )
            os.chmod(ro_dir, 0o555)
            try:
                out_file = ro_dir / "alerts.jsonl"
                with self.assertRaises(OSError) as cm:
                    bcli._open_output_nosymlink(str(out_file))
                self.assertEqual(cm.exception.errno, errno.EROFS)
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o755)

            # Unreadable 0o000 input must fail closed even under root.
            unreadable = root / "no_read.jsonl"
            unreadable.write_text("{}\n", encoding="utf-8")
            os.chmod(unreadable, 0o000)
            try:
                with self.assertRaises(PermissionError):
                    bcli._open_input_nosymlink(str(unreadable))
            finally:
                os.chmod(unreadable, 0o600)

            # FAT32/exFAT EPERM on fchmod must not abort output creation.
            ok_out = root / "fat_alerts.jsonl"
            with mock.patch("os.fchmod", side_effect=OSError(errno.EPERM, "Operation not permitted")):
                with bcli._open_output_nosymlink(str(ok_out)) as fh:
                    fh.write('{"ok":true}\n')
            self.assertTrue(ok_out.is_file())

            # PII scrubbing in CLI stderr on bad path.
            synth_user = "home" + "/alice" + "/../escape.jsonl"
            proc = subprocess.run(
                [sys.executable, str(SCANNER_DIR / "behavioural_cli.py"), "replay", "/" + synth_user],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertNotIn("Traceback", proc.stderr)
            self.assertNotIn("alice", proc.stderr)
            self.assertIn("/<user-dir>", proc.stderr)

    def test_behavioural_rules_bounds_validation_and_redaction(self) -> None:
        with self.assertRaises(ValueError):
            br.RuleConfig(trusted_app_ids="not-a-collection")  # type: ignore[arg-type]

        ev = br.BehaviouralEvaluator()
        with self.assertRaises(TypeError):
            ev.process({"ts": 1.0})  # type: ignore[arg-type]

        huge = "/tmp/" + ("a" * (br.MAX_PATH_LEN * 5))
        self.assertEqual(br._norm_path(huge), "")

        synth_home = "/home/" + "bob"
        alert = br.BehaviouralAlert(
            rule_id="WCOS-BEH-002",
            rule_name="persistence-write",
            severity="high",
            pid=99,
            uid=1000,
            app_id="test",
            exe=synth_home + "/bin/app.exe",
            ts=123.0,
            reason=f"wrote {synth_home}/.bashrc",
            evidence={"path": synth_home + "/.bashrc", "paths": [synth_home + "/.profile"]},
        )
        red = alert.to_redacted_dict()
        blob = json.dumps(red)
        self.assertNotIn("bob", blob)
        self.assertIn("/<user-dir>", blob)

    def test_definitions_readonly_store_zero_residue_fat32_and_unreadable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ro_store = root / "ro_store"
            ro_store.mkdir()
            os.chmod(ro_store, 0o555)
            try:
                store = defs.DefinitionStore(str(ro_store), keys={})
                with self.assertRaises(defs.DefinitionsError) as cm:
                    store._lock()
                self.assertEqual(cm.exception.code, "io")
                with self.assertRaises(defs.DefinitionsError) as cm2:
                    defs._write_file(str(ro_store / "state.json"), b"{}")
                self.assertEqual(cm2.exception.code, "io")
                self.assertEqual(list(ro_store.iterdir()), [])
            finally:
                os.chmod(ro_store, 0o755)

            # Unreadable 0o000 file must fail closed in read_exact even under root.
            unreadable = root / "manifest.json"
            unreadable.write_bytes(b"{}")
            os.chmod(unreadable, 0o000)
            try:
                with self.assertRaises(defs.DefinitionsError) as cm:
                    defs.read_exact(str(root), "manifest.json", limit=1024)
                self.assertEqual(cm.exception.code, "io")
            finally:
                os.chmod(unreadable, 0o600)

            # FAT32/exFAT EOPNOTSUPP on fchmod must not abort _write_file.
            fat_file = root / "fat.bin"
            with mock.patch("os.fchmod", side_effect=OSError(errno.EOPNOTSUPP, "Not supported")):
                defs._write_file(str(fat_file), b"payload", 0o644)
            self.assertEqual(fat_file.read_bytes(), b"payload")

            # PII scrubbing in load_keys error.
            synth_missing = "/home/" + "charlie" + "/no-such-keys"
            with self.assertRaises(defs.DefinitionsError) as cm:
                defs.load_keys(synth_missing)
            self.assertNotIn("charlie", str(cm.exception))
            self.assertIn("/<user-dir>", str(cm.exception))

    def test_engine_worker_read_fd_oserror_cli_fail_closed_and_pii_scrub(self) -> None:
        data, why = ew.read_fd(999999, 1024)
        self.assertIsNone(data)
        self.assertIsNotNone(why)

        # Invalid/closed --fd exits cleanly with code 2 and no traceback.
        proc = subprocess.run(
            [sys.executable, str(SCANNER_DIR / "engine_worker.py"), "--fd", "999999"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn("Traceback", proc.stderr)

        # PII scrubbing on invalid worker path.
        synth_bad = "/home/" + "dana" + "/../rules.yar"
        proc2 = subprocess.run(
            [sys.executable, str(SCANNER_DIR / "engine_worker.py"), "--fd", "999999", "--rules", synth_bad],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc2.returncode, 2)
        self.assertNotIn("Traceback", proc2.stderr)
        self.assertNotIn("dana", proc2.stderr)
        self.assertIn("/<user-dir>", proc2.stderr)


if __name__ == "__main__":
    unittest.main()
