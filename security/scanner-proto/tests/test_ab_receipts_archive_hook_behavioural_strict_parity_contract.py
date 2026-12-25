#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract tests for 5 security/scanner-proto/ modules:
  - ab_slot_policy.py
  - app_receipts.py
  - archive_scan_hook.py
  - behavioural_cli.py
  - behavioural_rules.py
"""

import ast
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
SP = REPO / "security" / "scanner-proto"
if str(SP) not in sys.path:
    sys.path.insert(0, str(SP))

import ab_slot_policy
import app_receipts
import archive_scan_hook
import behavioural_cli
import behavioural_rules

TARGETS = (
    "ab_slot_policy.py",
    "app_receipts.py",
    "archive_scan_hook.py",
    "behavioural_cli.py",
    "behavioural_rules.py",
)

FORBIDDEN_NET_IMPORTS = frozenset({
    "urllib", "urllib.request", "http", "http.client", "socket", "requests", "ftplib", "smtplib",
})


class SecurityScannerProtoFiveModulesStrictParityContractTest(unittest.TestCase):
    def test_spdx_zero_network_and_umask_markers(self) -> None:
        for name in TARGETS:
            text = (SP / name).read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text, name)
            tree = ast.parse(text, filename=name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS, name)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS, name)
            if name != "behavioural_rules.py":
                self.assertIn("os.umask(0o077)", text, name)

    def test_ab_slot_policy_strict_path_and_cli_boundaries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-ab-strict-") as td:
            fifo = Path(td) / "pipe.json"
            os.mkfifo(fifo)
            for bad in ("", "   ", "/tmp/../etc/x", "/proc/self/cmdline", "bad\x07.json", str(fifo)):
                with self.assertRaises(ab_slot_policy.ABSlotPolicyError):
                    ab_slot_policy._check_safe_path(bad)
            proc = subprocess.run(
                [sys.executable, str(SP / "ab_slot_policy.py"), "validate-state", "--state", "   "],
                cwd=REPO,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc.returncode, 2)

    def test_app_receipts_and_archive_hook_reject_empty_whitespace_and_fifo(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-rec-arc-strict-") as td:
            fifo = Path(td) / "pipe.dat"
            os.mkfifo(fifo)
            for mod in (app_receipts, archive_scan_hook):
                for bad in (Path("   "), Path("/tmp/../etc/x"), Path("/dev/null"), fifo):
                    with self.assertRaises(ValueError):
                        mod._reject_system_path(bad)

            for cmd in (
                [sys.executable, str(SP / "app_receipts.py"), "--path", "", "clear"],
                [sys.executable, str(SP / "app_receipts.py"), "--path", "   ", "clear"],
                [sys.executable, str(SP / "app_receipts.py"), "--path", str(fifo), "clear"],
                [sys.executable, str(SP / "archive_scan_hook.py"), "inspect", ""],
                [sys.executable, str(SP / "archive_scan_hook.py"), "inspect", "   "],
                [sys.executable, str(SP / "archive_scan_hook.py"), "inspect", str(fifo)],
            ):
                proc = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True, timeout=30, check=False)
                self.assertEqual(proc.returncode, 2, f"expected exit 2 for {cmd}: {proc.stderr}")

    def test_behavioural_cli_and_rules_strict_boundaries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-beh-strict-") as td:
            fifo = Path(td) / "events.jsonl"
            os.mkfifo(fifo)
            for bad in ("", "   ", "/tmp/../etc/x", "/sys/kernel", "bad\x07.jsonl", str(fifo)):
                with self.assertRaises(ValueError):
                    behavioural_cli._assert_safe_path(bad)

            proc = subprocess.run(
                [sys.executable, str(SP / "behavioural_cli.py"), "replay", "-", "--out", ""],
                input="",
                cwd=REPO,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc.returncode, 2)

        with self.assertRaises(ValueError):
            behavioural_rules.RuleConfig(max_tracked_pids=100_000)
        with self.assertRaises(ValueError):
            behavioural_rules.RuleConfig(doc_window_s=100_000.0)
        with self.assertRaises(ValueError):
            behavioural_rules.RuleConfig(trusted_app_ids=frozenset({"bad\napp"}))

        ev = behavioural_rules.BehaviouralEvaluator()
        alerts = ev.process(
            behavioural_rules.ProcessEvent(
                ts=100.0,
                kind="exec",
                pid=42,
                app_id="app\x1b[31m\n",
                exe="/tmp/evil\x07.exe",
                path="/tmp/payload.exe",
            )
        )
        self.assertEqual(len(alerts), 1)
        self.assertFalse(any(ord(c) < 0x20 or ord(c) == 0x7F for c in alerts[0].app_id))
        self.assertFalse(any(ord(c) < 0x20 or ord(c) == 0x7F for c in alerts[0].exe))
        self.assertFalse(any(ord(c) < 0x20 or ord(c) == 0x7F for c in alerts[0].reason))


if __name__ == "__main__":
    unittest.main()
