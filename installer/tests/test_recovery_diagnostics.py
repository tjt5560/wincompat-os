#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for Phase 6 boot-rollback & rescue diagnostics.

Tests `installer/recovery_verify.py`'s `diagnose_recovery_state()`,
`capture_recovery_diagnostic()`, and `diagnose` CLI subcommand across:
  - healthy active A/B slots,
  - automatic A/B rollback states,
  - interrupted/partial installs with preserved Windows boot entries,
  - missing, empty, oversized, symlinked, and malformed `boot_entries.json`,
  - offline `0600` PII-redacted diagnostic capture + `/dev`/symlink refusal,
  - static AST zero-network imports.
"""

from __future__ import annotations

import ast
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
INSTALLER_DIR = REPO_ROOT / "installer"
if str(INSTALLER_DIR) not in sys.path:
    sys.path.insert(0, str(INSTALLER_DIR))

import recovery_verify as rec  # noqa: E402
import repart_validate as rv  # noqa: E402


class RecoveryDiagnosticsTests(unittest.TestCase):
    def test_healthy_active_slot(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            meta = Path(td)
            (meta / "boot_entries.json").write_text(
                json.dumps({"active_slot": "slot_a", "tries_left": 0}),
                encoding="utf-8",
            )
            diag = rec.diagnose_recovery_state(meta)
            self.assertEqual(diag.state, "healthy_active_slot")
            self.assertEqual(diag.severity, "ok")
            self.assertEqual(diag.safe_to_boot_target, "slot_a")
            self.assertFalse(diag.ab_rollback_active)
            self.assertTrue(diag.user_data_preserved)
            self.assertIn("slot_a", diag.plain_language_prompt)

    def test_ab_rollback_active_plain_language_prompt(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            meta = Path(td)
            (meta / "boot_entries.json").write_text(
                json.dumps(
                    {
                        "active_slot": "slot_a",
                        "candidate_slot": "slot_b",
                        "tries_left": 0,
                        "rollback_from": "slot_b",
                    }
                ),
                encoding="utf-8",
            )
            diag = rec.diagnose_recovery_state(meta)
            self.assertEqual(diag.state, "ab_rollback_active")
            self.assertEqual(diag.severity, "info")
            self.assertTrue(diag.ab_rollback_active)
            self.assertEqual(diag.safe_to_boot_target, "slot_a")
            self.assertTrue(diag.user_data_preserved)
            self.assertIn("automatically switched back", diag.plain_language_prompt)
            self.assertIn("personal files were not changed", diag.plain_language_prompt)

    def test_partial_install_with_dangling_tmp_preserves_windows(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            meta = Path(td)
            (meta / "boot_entries.json").write_text(
                json.dumps(
                    {
                        "active_slot": "windows",
                        "windows_boot_preserved": True,
                        "install_in_progress": True,
                    }
                ),
                encoding="utf-8",
            )
            (meta / "boot_entries.json.tmp").write_text("{", encoding="utf-8")

            diag = rec.diagnose_recovery_state(meta)
            self.assertEqual(diag.state, "partial_install")
            self.assertEqual(diag.severity, "rescue_needed")
            self.assertEqual(diag.safe_to_boot_target, "windows")
            self.assertEqual(diag.dangling_tmp_count, 1)
            self.assertTrue(diag.user_data_preserved)
            self.assertIn("still bootable", diag.plain_language_prompt)
            self.assertIn("WCOS USB drive", diag.plain_language_prompt)

    def test_malformed_empty_missing_oversized_and_symlink_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)

            # 1) Missing metadata directory
            d_missing = rec.diagnose_recovery_state(base / "does-not-exist")
            self.assertEqual(d_missing.state, "malformed_boot_metadata")
            self.assertEqual(d_missing.safe_to_boot_target, "live_usb_rescue")
            self.assertTrue(d_missing.user_data_preserved)

            # 2) Empty boot_entries.json
            m_empty = base / "empty"
            m_empty.mkdir()
            (m_empty / "boot_entries.json").write_text("", encoding="utf-8")
            d_empty = rec.diagnose_recovery_state(m_empty)
            self.assertEqual(d_empty.state, "malformed_boot_metadata")
            self.assertEqual(d_empty.severity, "rescue_needed")

            # 3) Corrupted JSON
            m_bad = base / "bad"
            m_bad.mkdir()
            (m_bad / "boot_entries.json").write_text("{not-json", encoding="utf-8")
            d_bad = rec.diagnose_recovery_state(m_bad)
            self.assertEqual(d_bad.state, "malformed_boot_metadata")
            self.assertIn("personal files were not touched", d_bad.plain_language_prompt)

            # 4) Oversized boot_entries.json (> 64 KiB cap)
            m_big = base / "big"
            m_big.mkdir()
            (m_big / "boot_entries.json").write_bytes(b" " * (rec.MAX_BOOT_META_BYTES + 16))
            d_big = rec.diagnose_recovery_state(m_big)
            self.assertEqual(d_big.state, "malformed_boot_metadata")

            # 5) Symlinked boot_entries.json (refused via O_NOFOLLOW)
            m_sym = base / "sym"
            m_sym.mkdir()
            real_target = base / "real.json"
            real_target.write_text('{"active_slot": "slot_a"}', encoding="utf-8")
            os.symlink(real_target, m_sym / "boot_entries.json")
            d_sym = rec.diagnose_recovery_state(m_sym)
            self.assertEqual(d_sym.state, "malformed_boot_metadata")

            # 6) Unknown active_slot
            m_unk = base / "unk"
            m_unk.mkdir()
            (m_unk / "boot_entries.json").write_text('{"active_slot": "slot_z"}', encoding="utf-8")
            d_unk = rec.diagnose_recovery_state(m_unk)
            self.assertEqual(d_unk.state, "malformed_boot_metadata")

    def test_offline_diagnostic_capture_0600_redaction_and_cli(self) -> None:
        self.assertEqual(
            rec._redact_diagnostic_text("path /home/alice/x and C:\\Users\\bob\\y and /Users/carol/z"),
            "path <redacted-path>/x and <redacted-path>\\y and <redacted-path>/z",
        )

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            meta = base / "meta"
            meta.mkdir()
            (meta / "boot_entries.json").write_text(
                json.dumps({"active_slot": "slot_b", "rollback_from": "slot_a", "tries_left": 0}),
                encoding="utf-8",
            )
            out_report = base / "out" / "recovery-diag.json"
            payload = rec.capture_recovery_diagnostic(meta, out_report)
            self.assertTrue(payload["redacted"])
            self.assertTrue(payload["offline_only"])
            self.assertEqual(payload["state"], "ab_rollback_active")
            mode = stat.S_IMODE(out_report.stat().st_mode)
            self.assertEqual(mode, 0o600)

            # Refuses /dev targets fail-closed
            with self.assertRaises(rv.UnsafeTargetError):
                rec.capture_recovery_diagnostic(meta, Path("/dev/null"))

            # CLI exit 0 on rollback info, exit 1 on malformed rescue_needed
            cli_ok = subprocess.run(
                [
                    sys.executable,
                    str(INSTALLER_DIR / "recovery_verify.py"),
                    "diagnose",
                    "--metadata-dir",
                    str(meta),
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cli_ok.returncode, 0, cli_ok.stderr)
            self.assertEqual(json.loads(cli_ok.stdout)["state"], "ab_rollback_active")

            bad_meta = base / "bad-meta"
            bad_meta.mkdir()
            (bad_meta / "boot_entries.json").write_text("{broken", encoding="utf-8")
            cli_rescue = subprocess.run(
                [
                    sys.executable,
                    str(INSTALLER_DIR / "recovery_verify.py"),
                    "diagnose",
                    "--metadata-dir",
                    str(bad_meta),
                    "--out-report",
                    str(base / "rescue-report.json"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cli_rescue.returncode, 1)
            self.assertIn("RECOVERY-DIAGNOSE: malformed_boot_metadata", cli_rescue.stdout)

    def test_zero_network_imports_ast(self) -> None:
        forbidden = {"socket", "urllib", "http", "ftplib", "requests", "httpx"}
        for path in (INSTALLER_DIR / "recovery_verify.py", Path(__file__)):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], forbidden)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], forbidden)


if __name__ == "__main__":
    unittest.main()
