#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit & contract tests for P7-26 app_receipts.py."""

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

TESTS_DIR = Path(__file__).resolve().parent
PROTO_DIR = TESTS_DIR.parent

if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

import app_receipts as ar  # noqa: E402
import secret_leak_audit as sla  # noqa: E402

TARGET_MODULE = PROTO_DIR / "app_receipts.py"
FORBIDDEN_NET_IMPORTS = {
    "socket",
    "urllib",
    "urllib3",
    "http",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "ssl",
    "xmlrpc",
}


class AppReceiptsTests(unittest.TestCase):
    def test_append_query_redaction_and_ring_buffer_cap(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-receipts-") as td:
            rpath = Path(td) / "receipts.jsonl"
            synth_tok = "ghp_" + "1234567890abcdef1234567890abcdef1234"
            r1 = ar.build_receipt(
                app_id="voice-app",
                app_name="Voice App",
                event_type="device_access",
                resource="microphone",
                outcome="started",
                summary=f"Opened mic for bob@example.test /home/bob/doc 10.0.0.5 {synth_tok}",
                timestamp_unix=1766590001,
            )
            self.assertNotIn("bob@example.test", r1["summary"])
            self.assertNotIn("/home/bob", r1["summary"])
            self.assertNotIn("10.0.0.5", r1["summary"])
            self.assertNotIn(synth_tok, r1["summary"])
            ar.append_receipt(rpath, r1)
            self.assertEqual(stat.S_IMODE(rpath.stat().st_mode), 0o640)

            r2 = ar.build_receipt(
                app_id="game-x",
                app_name="Game X",
                event_type="permission_denied",
                resource="camera",
                outcome="denied",
                summary="Blocked camera access by per-app policy",
                timestamp_unix=1766590002,
            )
            ar.append_receipt(rpath, r2)

            all_rows = ar.query_receipts(rpath)
            self.assertEqual(len(all_rows), 2)
            self.assertEqual(all_rows[0]["app_id"], "game-x")
            only_voice = ar.query_receipts(rpath, app_id="voice-app")
            self.assertEqual(len(only_voice), 1)
            self.assertEqual(only_voice[0]["resource"], "microphone")

            # Ring buffer cap drops oldest entries cleanly
            cap_path = Path(td) / "capped.jsonl"
            for i in range(25):
                rec = ar.build_receipt(
                    app_id="writer",
                    app_name="Writer",
                    event_type="file_touch_summary",
                    resource="documents",
                    outcome="info",
                    summary=f"Batch write event number {i:03d} with padding text",
                    timestamp_unix=1766591000 + i,
                )
                ar.append_receipt(cap_path, rec, max_bytes=1200)
            self.assertLessEqual(cap_path.stat().st_size, 1200)
            kept = ar.query_receipts(cap_path)
            self.assertGreater(len(kept), 0)
            self.assertEqual(kept[0]["timestamp_unix"], 1766591024)

    def test_prune_clear_symlink_refusal_and_cli(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-receipts-cli-") as td:
            base = Path(td)
            rpath = base / "receipts.jsonl"
            old = ar.build_receipt(
                app_id="old-app",
                app_name="Old App",
                event_type="network_egress",
                resource="egress",
                outcome="denied",
                summary="Old blocked egress",
                timestamp_unix=1766000000,
            )
            fresh = ar.build_receipt(
                app_id="new-app",
                app_name="New App",
                event_type="scan_verdict",
                resource="installer.exe",
                outcome="clean",
                summary="Pre-launch scan clean",
                timestamp_unix=1766590000,
            )
            ar.append_receipt(rpath, old)
            ar.append_receipt(rpath, fresh)

            removed = ar.prune_receipts(rpath, retention_days=3, now_unix=1766590100)
            self.assertEqual(removed, 1)
            remaining = ar.query_receipts(rpath)
            self.assertEqual(len(remaining), 1)
            self.assertEqual(remaining[0]["app_id"], "new-app")

            # Symlink refusal
            sym = base / "sym.jsonl"
            sym.symlink_to(rpath)
            with self.assertRaises(ValueError):
                ar.query_receipts(sym)
            with self.assertRaises(ValueError):
                ar.clear_receipts(sym)

            # CLI round-trip including one-click clear
            for cmd in (
                [sys.executable, str(TARGET_MODULE), "--help"],
                [
                    sys.executable,
                    str(TARGET_MODULE),
                    "--path",
                    str(rpath),
                    "record",
                    "--app-id",
                    "calc",
                    "--app-name",
                    "Calculator",
                    "--event-type",
                    "sandbox_run",
                    "--resource",
                    "calc.exe",
                    "--outcome",
                    "stopped",
                    "--summary",
                    "Disposable sandbox exited cleanly",
                ],
                [sys.executable, str(TARGET_MODULE), "--path", str(rpath), "query", "--app-id", "calc"],
                [sys.executable, str(TARGET_MODULE), "--path", str(rpath), "clear"],
            ):
                r = subprocess.run(cmd, capture_output=True, text=True, check=False)
                self.assertEqual(r.returncode, 0, f"{cmd}: {r.stderr}")

            self.assertEqual(ar.query_receipts(rpath), [])

    def test_spdx_zero_network_ast_and_secret_hygiene(self) -> None:
        for path in (TARGET_MODULE, Path(__file__).resolve()):
            src = path.read_text(encoding="utf-8")
            self.assertTrue(src.startswith("#!/usr/bin/env python3\n"))
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:300])
            self.assertTrue(os.access(path, os.X_OK))
            self.assertEqual(sla.scan_text_for_secrets(path.name, src), [])
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)


if __name__ == "__main__":
    unittest.main()
