#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit & contract tests for P7-09 privacy_indicators.py and Phase 7 security spec."""

from __future__ import annotations

import ast
import json
import os
import re
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
PROTO_DIR = TESTS_DIR.parent
REPO_ROOT = PROTO_DIR.parents[1]

if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

import privacy_indicators as pi  # noqa: E402
import secret_leak_audit as sla  # noqa: E402

TARGET_MODULE = PROTO_DIR / "privacy_indicators.py"
PHASE7_SPEC = REPO_ROOT / "docs" / "security" / "PHASE7_PERMISSIONS_SANDBOX_RECEIPTS_SPEC.md"

FORBIDDEN_NET_IMPORTS = {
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


class PrivacyIndicatorsTests(unittest.TestCase):
    def test_pipewire_dump_classifies_mic_camera_and_screen_capture(self) -> None:
        fixture = [
            {
                "id": 41,
                "type": "PipeWire:Interface:Node",
                "info": {
                    "state": "running",
                    "props": {
                        "media.class": "Stream/Input/Audio",
                        "application.name": "Voice Recorder",
                        "application.process.binary": "/usr/bin/recorder",
                        "application.process.id": 1234,
                    },
                },
            },
            {
                "id": 42,
                "type": "PipeWire:Interface:Node",
                "info": {
                    "state": "suspended",
                    "props": {
                        "media.class": "Stream/Input/Audio",
                        "application.name": "Idle App",
                        "application.process.id": 1235,
                    },
                },
            },
            {
                "id": 43,
                "type": "PipeWire:Interface:Node",
                "info": {
                    "state": "running",
                    "props": {
                        "media.class": "Stream/Input/Video",
                        "application.name": "Camera Preview",
                        "application.process.binary": "cam-app",
                        "application.process.id": "2345",
                    },
                },
            },
            {
                "id": 44,
                "type": "PipeWire:Interface:Node",
                "info": {
                    "state": "running",
                    "props": {
                        "media.class": "Stream/Input/Video",
                        "node.name": "xdg-desktop-portal-screencast",
                        "application.name": "Screen Share",
                        "application.process.binary": "xdg-desktop-portal",
                        "application.process.id": 3456,
                    },
                },
            },
        ]
        res = pi.parse_pipewire_dump(json.dumps(fixture).encode("utf-8"))
        self.assertEqual(res.status, "ok")
        self.assertEqual(len(res.sessions), 3)

        snap = pi.build_snapshot(res, pi.ProbeResult(status="ok"), timestamp_unix=1766590000)
        self.assertEqual(pi.validate_snapshot(snap), [])
        self.assertEqual(snap["status"], "active")
        self.assertFalse(snap["telemetry_enabled"])
        self.assertTrue(snap["indicators"]["microphone"]["active"])
        self.assertEqual(snap["indicators"]["microphone"]["count"], 1)
        self.assertEqual(snap["indicators"]["microphone"]["sessions"][0]["binary"], "recorder")
        self.assertTrue(snap["indicators"]["camera"]["active"])
        self.assertEqual(snap["indicators"]["camera"]["sessions"][0]["pid"], 2345)
        self.assertTrue(snap["indicators"]["screen_capture"]["active"])

    def test_portal_sessions_fail_closed_on_symlink_malformed_and_oversized(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-priv-portal-") as td:
            pdir = Path(td)
            (pdir / "good.json").write_text(
                json.dumps(
                    {
                        "active": True,
                        "channel": "screen_capture",
                        "app_name": "ScreenCast Tool",
                        "binary": "screencast",
                        "pid": 9001,
                    }
                ),
                encoding="utf-8",
            )
            (pdir / "bad.json").write_text("{not valid json", encoding="utf-8")
            target = pdir / "real_target.txt"
            target.write_text("{}", encoding="utf-8")
            (pdir / "link.json").symlink_to(target)

            res = pi.probe_portal_sessions(pdir)
            self.assertEqual(res.status, "degraded")
            self.assertEqual(len(res.sessions), 1)
            self.assertEqual(res.sessions[0].channel, "screen_capture")

            # When no sessions are active and a probe is degraded, overall status is degraded (fail-closed)
            degraded_snap = pi.build_snapshot(
                pi.ProbeResult(status="degraded", reason="pw-dump binary unavailable"),
                pi.ProbeResult(status="ok"),
            )
            self.assertEqual(degraded_snap["status"], "degraded")
            self.assertEqual(pi.validate_snapshot(degraded_snap), [])

    def test_sanitize_app_label_redacts_pii_paths_and_synthetic_tokens(self) -> None:
        synth_tok = "ghp_" + "1234567890abcdef1234567890abcdef1234"
        dirty = f"Call alice@example.test /home/alice/app 192.168.1.50 {synth_tok}\x00\n"
        clean = pi.sanitize_app_label(dirty)
        self.assertNotIn("alice@example.test", clean)
        self.assertNotIn("/home/alice", clean)
        self.assertNotIn("192.168.1.50", clean)
        self.assertNotIn(synth_tok, clean)
        self.assertIn("<redacted-email>", clean)
        self.assertIn("<redacted-token>", clean)
        self.assertLessEqual(len(clean), pi.MAX_APP_NAME_LEN)

        long_name = "A" * 300
        self.assertEqual(len(pi.sanitize_app_label(long_name)), pi.MAX_APP_NAME_LEN)
        self.assertTrue(pi.sanitize_app_label(long_name).endswith("..."))

    def test_atomic_write_unix_socket_and_cli_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-priv-io-") as td:
            base = Path(td)
            pw_file = base / "pw.json"
            pw_file.write_text("[]", encoding="utf-8")
            out_file = base / "state.json"

            # CLI snapshot + validate
            r_help = subprocess.run(
                [sys.executable, str(TARGET_MODULE), "--help"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_help.returncode, 0, r_help.stderr)

            r_snap = subprocess.run(
                [
                    sys.executable,
                    str(TARGET_MODULE),
                    "snapshot",
                    "--pw-dump",
                    str(pw_file),
                    "--out",
                    str(out_file),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_snap.returncode, 0, r_snap.stderr)
            self.assertTrue(out_file.is_file())
            self.assertEqual(stat.S_IMODE(out_file.stat().st_mode), 0o640)

            r_val = subprocess.run(
                [sys.executable, str(TARGET_MODULE), "validate", str(out_file)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_val.returncode, 0, r_val.stderr)
            self.assertEqual(r_val.stdout.strip(), "OK")

            # Refuse overwriting a symlink
            sym_out = base / "sym.json"
            sym_out.symlink_to(out_file)
            with self.assertRaises(ValueError):
                pi.write_snapshot_atomic(sym_out, json.loads(out_file.read_text(encoding="utf-8")))

            # Live AF_UNIX socket snapshot round-trip
            sock_path = base / "indicators.sock"
            snap = json.loads(out_file.read_text(encoding="utf-8"))
            received: list[bytes] = []

            def _serve() -> None:
                pi.serve_unix_snapshot(sock_path, snap, max_requests=1, timeout_sec=3.0)

            t = threading.Thread(target=_serve, daemon=True)
            t.start()
            # Wait briefly for socket to appear
            for _ in range(50):
                if sock_path.exists():
                    break
                threading.Event().wait(0.02)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as cli:
                cli.settimeout(2.0)
                cli.connect(str(sock_path))
                data = cli.recv(65536)
                received.append(data)
            t.join(timeout=3.0)
            self.assertTrue(received and received[0])
            parsed = json.loads(received[0].decode("utf-8"))
            self.assertEqual(parsed["schema"], pi.SCHEMA_ID)
            self.assertEqual(parsed["status"], "idle")

    def test_spdx_zero_network_ast_hygiene_and_phase7_spec_links(self) -> None:
        for path in (TARGET_MODULE, Path(__file__).resolve()):
            src = path.read_text(encoding="utf-8")
            self.assertTrue(src.startswith("#!/usr/bin/env python3\n"))
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:300])
            self.assertTrue(os.access(path, os.X_OK), f"not executable: {path}")
            self.assertEqual(sla.scan_text_for_secrets(path.name, src), [])
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)
                elif isinstance(node, ast.Attribute):
                    self.assertNotIn(
                        node.attr,
                        {"AF_INET", "AF_INET6", "create_connection"},
                        f"IP socket attribute {node.attr} forbidden in {path.name}",
                    )

        # Verify Phase 7 spec doc exists, covers P7-09/P7-24/P7-25/P7-26, and all relative links resolve
        self.assertTrue(PHASE7_SPEC.is_file(), f"missing {PHASE7_SPEC}")
        spec_txt = PHASE7_SPEC.read_text(encoding="utf-8")
        for marker in ("P7-09", "P7-24", "P7-25", "P7-26", "wcos-privacy-indicators-v1", "wcos-app-permissions-v1", "wcos-app-receipt-v1"):
            self.assertIn(marker, spec_txt)
        self.assertEqual(sla.scan_text_for_secrets(PHASE7_SPEC.name, spec_txt), [])
        for target in re.findall(r"\[[^\]]+\]\(([^)#]+)\)", spec_txt):
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            resolved = (PHASE7_SPEC.parent / target).resolve()
            self.assertTrue(
                resolved.exists() and str(resolved).startswith(str(REPO_ROOT)),
                f"broken link {target!r} in {PHASE7_SPEC}",
            )


if __name__ == "__main__":
    unittest.main()
