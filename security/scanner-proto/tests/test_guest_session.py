#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit & contract tests for P7-37 guest_session.py."""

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

import guest_session as gs  # noqa: E402
import secret_leak_audit as sla  # noqa: E402

TARGET_MODULE = PROTO_DIR / "guest_session.py"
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


class GuestSessionTests(unittest.TestCase):
    def test_ephemeral_non_privileged_profile_and_zero_residue_reset(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-guest-test-") as td:
            root = Path(td) / "guests"
            prof = gs.create_guest_session(sessions_root=root, timestamp_unix=1766590600)
            self.assertEqual(gs.validate_guest_profile(prof), [])
            self.assertFalse(prof["privileged"])
            self.assertTrue(prof["ephemeral_tmpfs"])
            self.assertFalse(prof["telemetry_enabled"])
            self.assertEqual(prof["permissions"]["primary_user_files"], "deny")
            self.assertEqual(prof["permissions"]["sudo"], "deny")
            self.assertEqual(prof["permissions"]["polkit_admin"], "deny")
            self.assertEqual(prof["permissions"]["microphone"], "deny")
            self.assertEqual(prof["permissions"]["camera"], "deny")

            home = Path(prof["home_dir"])
            self.assertEqual(stat.S_IMODE(home.stat().st_mode), 0o700)
            (home / "Downloads" / "temp.txt").write_text("guest scratch", encoding="utf-8")

            res = gs.reset_guest_session(home, sessions_root=root)
            self.assertTrue(res["zero_residue"])
            self.assertEqual(res["remaining_paths"], [])
            self.assertFalse(home.exists())

    def test_validation_rejects_privileged_groups_and_containment_escape(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-guest-fail-") as td:
            root = Path(td) / "guests"
            prof = gs.create_guest_session(sessions_root=root)
            bad_prof = dict(prof, groups=["wcos-guest", "sudo"])
            errs = gs.validate_guest_profile(bad_prof)
            self.assertTrue(any("forbidden privileged groups" in e for e in errs))

            bad_perm = dict(prof, permissions={**prof["permissions"], "primary_user_files": "allow"})
            errs2 = gs.validate_guest_profile(bad_perm)
            self.assertTrue(any("primary_user_files" in e for e in errs2))

            outside = Path(td) / "primary-user-home"
            outside.mkdir()
            with self.assertRaises(ValueError):
                gs.reset_guest_session(outside, sessions_root=root)
            with self.assertRaises(ValueError):
                gs.reset_guest_session(root, sessions_root=root)

    def test_cli_start_validate_and_reset(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-guest-cli-") as td:
            root = Path(td) / "guests"
            r_help = subprocess.run([sys.executable, str(TARGET_MODULE), "--help"], capture_output=True, text=True)
            self.assertEqual(r_help.returncode, 0, r_help.stderr)

            r_start = subprocess.run(
                [sys.executable, str(TARGET_MODULE), "start", "--sessions-root", str(root)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_start.returncode, 0, r_start.stderr)
            prof = json.loads(r_start.stdout)
            prof_file = Path(prof["home_dir"]) / ".wcos-guest-profile.json"

            r_val = subprocess.run(
                [sys.executable, str(TARGET_MODULE), "validate", str(prof_file)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_val.returncode, 0, r_val.stderr)
            self.assertEqual(r_val.stdout.strip(), "OK")

            r_reset = subprocess.run(
                [sys.executable, str(TARGET_MODULE), "reset", prof["home_dir"], "--sessions-root", str(root)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_reset.returncode, 0, r_reset.stderr)
            self.assertTrue(json.loads(r_reset.stdout)["zero_residue"])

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
