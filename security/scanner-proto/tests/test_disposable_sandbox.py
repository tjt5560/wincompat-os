#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit & contract tests for P7-25 disposable_sandbox.py."""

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

import disposable_sandbox as ds  # noqa: E402
import secret_leak_audit as sla  # noqa: E402

TARGET_MODULE = PROTO_DIR / "disposable_sandbox.py"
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


class DisposableSandboxTests(unittest.TestCase):
    def test_stage_and_zero_residue_teardown_for_windows_exe(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-sbx-test-") as td:
            base = Path(td)
            stage_root = base / "stages"
            sample = base / "demo_app.exe"
            sample.write_bytes(b"MZ" + b"\x00" * 128)

            plan = ds.stage_disposable_sandbox(
                sample,
                stage_root=stage_root,
                allow_network=False,
                scan_verdict="clean",
                base_env={
                    "DISPLAY": ":0",
                    "LD_PRELOAD": "/tmp/evil.so",
                    "SUDO_USER": "root",
                    "LANG": "C.UTF-8",
                },
                timestamp_unix=1766590500,
            )
            d = plan.to_dict()
            self.assertEqual(d["schema"], ds.SCHEMA_ID)
            self.assertFalse(d["telemetry_enabled"])
            self.assertEqual(d["network_mode"], "unshared-loopback-only")
            self.assertIn("--unshare-net", d["bwrap_argv"])
            self.assertIn("--unshare-pid", d["bwrap_argv"])
            self.assertIn("--tmpfs", d["bwrap_argv"])
            self.assertIn("/usr/bin/wine", d["bwrap_argv"])
            self.assertNotIn("DISPLAY", d["sanitized_env"])
            self.assertNotIn("LD_PRELOAD", d["sanitized_env"])
            self.assertNotIn("SUDO_USER", d["sanitized_env"])
            self.assertEqual(d["sanitized_env"]["LANG"], "C.UTF-8")

            stage_dir = Path(plan.stage_dir)
            self.assertTrue(stage_dir.is_dir())
            staged_bin = stage_dir / "in" / "demo_app.exe"
            self.assertEqual(stat.S_IMODE(staged_bin.stat().st_mode), 0o400)

            res = ds.teardown_disposable_sandbox(stage_dir, stage_root=stage_root)
            self.assertTrue(res["zero_residue"])
            self.assertEqual(res["remaining_paths"], [])
            self.assertFalse(stage_dir.exists())

    def test_fail_closed_on_blocked_scan_symlink_and_containment_escape(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-sbx-fail-") as td:
            base = Path(td)
            stage_root = base / "stages"
            stage_root.mkdir()
            sample = base / "prog.bin"
            sample.write_bytes(b"\x7fELF" + b"\x00" * 64)

            # Non-clean scanner verdict is rejected fail-closed
            with self.assertRaises(PermissionError):
                ds.stage_disposable_sandbox(sample, stage_root=stage_root, scan_verdict="malicious")
            with self.assertRaises(PermissionError):
                ds.stage_disposable_sandbox(sample, stage_root=stage_root, scan_verdict="unknown")

            # Symlink target rejected
            sym = base / "link.exe"
            sym.symlink_to(sample)
            with self.assertRaises(ValueError):
                ds.stage_disposable_sandbox(sym, stage_root=stage_root, scan_verdict="clean")

            # Teardown outside stage_root rejected
            outside = base / "outside"
            outside.mkdir()
            with self.assertRaises(ValueError):
                ds.teardown_disposable_sandbox(outside, stage_root=stage_root)
            with self.assertRaises(ValueError):
                ds.teardown_disposable_sandbox(stage_root, stage_root=stage_root)

    def test_cli_stage_and_teardown_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-sbx-cli-") as td:
            base = Path(td)
            stage_root = base / "stages"
            sample = base / "tool.exe"
            sample.write_bytes(b"MZtestpayload")

            r_help = subprocess.run([sys.executable, str(TARGET_MODULE), "--help"], capture_output=True, text=True)
            self.assertEqual(r_help.returncode, 0, r_help.stderr)

            r_stage = subprocess.run(
                [sys.executable, str(TARGET_MODULE), "stage", str(sample), "--stage-root", str(stage_root)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_stage.returncode, 0, r_stage.stderr)
            plan = json.loads(r_stage.stdout)
            self.assertTrue(Path(plan["stage_dir"]).is_dir())

            r_tear = subprocess.run(
                [sys.executable, str(TARGET_MODULE), "teardown", plan["stage_dir"], "--stage-root", str(stage_root)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_tear.returncode, 0, r_tear.stderr)
            res = json.loads(r_tear.stdout)
            self.assertTrue(res["zero_residue"])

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
