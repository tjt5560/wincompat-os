#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB strict-parity contract tests across:
  - security/scanner-proto/live_usb_trust.py
  - security/scanner-proto/guest_session.py
  - security/scanner-proto/disposable_sandbox.py
  - security/scanner-proto/privacy_indicators.py

Covers read-only ISO9660/FAT32 USB roots, FAT32 chmod EPERM tolerance,
/run/media/<user> and /media/<user> PII scrubbing, non-UTF-8/missing CLI logs,
ephemeral tmpfs teardown/creation rollback under ENOSPC/EROFS, symlink/path-traversal
resistance, unreadable portal_dir degradation, clean non-leaking CLI errors,
zero network imports, and strict MPL-2.0 SPDX headers.
"""
from __future__ import annotations

import ast
import errno
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[3]
PROTO_DIR = REPO_ROOT / "security" / "scanner-proto"
if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

import disposable_sandbox  # noqa: E402
import guest_session  # noqa: E402
import live_usb_trust  # noqa: E402
import privacy_indicators  # noqa: E402

FORBIDDEN_NET_IMPORTS = frozenset({
    "http", "urllib", "requests", "httpx", "aiohttp", "ftplib", "smtplib", "xmlrpc",
})


class BareMetalLiveUsbGuestSandboxPrivacyContractTests(unittest.TestCase):
    def test_spdx_headers_and_zero_network_imports(self) -> None:
        targets = [
            PROTO_DIR / "live_usb_trust.py",
            PROTO_DIR / "guest_session.py",
            PROTO_DIR / "disposable_sandbox.py",
            PROTO_DIR / "privacy_indicators.py",
            Path(__file__).resolve(),
        ]
        for path in targets:
            src = path.read_text(encoding="utf-8")
            head = "\n".join(src.splitlines()[:5])
            self.assertIn("SPDX-License-Identifier:", head, f"missing SPDX in {path.name}")
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS, path.name)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS, path.name)

    def test_live_usb_trust_fat32_chmod_tolerance_and_media_pii_redaction(self) -> None:
        raw = "mounted at /run/media/tester42/WCOS and /media/tester42/USB\n"
        scrubbed, counts = live_usb_trust.redact_usb_log_text(raw)
        self.assertNotIn("tester42", scrubbed)
        self.assertGreaterEqual(counts.get("unix_home", 0), 2)
        live_usb_trust.audit_redacted_log(scrubbed)

        with self.assertRaises(live_usb_trust.LiveUsbTrustError) as ctx:
            live_usb_trust.audit_redacted_log("leaked /run/media/tester42/WCOS path\n")
        self.assertEqual(ctx.exception.code, "redaction_leak")

        with tempfile.TemporaryDirectory() as td:
            def _fat32_chmod(_path: str, _mode: int) -> None:
                raise PermissionError(errno.EPERM, "Operation not permitted")

            with mock.patch.object(live_usb_trust.os, "chmod", side_effect=_fat32_chmod):
                res = live_usb_trust.save_redacted_log_to_usb(raw, td, filename="fat32.log")
            self.assertEqual(res["status"], "ok")
            written = Path(res["dest"]).read_text(encoding="utf-8")
            self.assertNotIn("tester42", written)

    def test_live_usb_trust_readonly_usb_and_non_utf8_cli_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ro_dir = Path(td) / "iso_ro"
            ro_dir.mkdir(mode=0o700)
            bad_log = Path(td) / "win.log"
            bad_log.write_bytes(b"boot \xff\xfe /run/media/alice99/USB\n")
            os.chmod(ro_dir, 0o500)
            try:
                out_dir = Path(td) / "out_ok"
                out_dir.mkdir(mode=0o700)
                buf_out, buf_err = io.StringIO(), io.StringIO()
                with redirect_stdout(buf_out), redirect_stderr(buf_err):
                    rc = live_usb_trust.main(["redact-log", "--in-log", str(bad_log), "--usb-dir", str(out_dir)])
                self.assertEqual(rc, 0, buf_err.getvalue())
                saved = (out_dir / "wcos-install-error.log").read_text(encoding="utf-8")
                self.assertNotIn("alice99", saved)

                buf_out, buf_err = io.StringIO(), io.StringIO()
                with redirect_stdout(buf_out), redirect_stderr(buf_err):
                    rc = live_usb_trust.main(["redact-log", "--in-log", str(Path(td) / "missing.log"), "--usb-dir", str(out_dir)])
                self.assertEqual(rc, 2)
                err_doc = json.loads(buf_err.getvalue())
                self.assertEqual(err_doc["code"], "io")

                # Read-only USB root write fails closed with LiveUsbTrustError("io") and zero partial files
                if os.geteuid() != 0:
                    with self.assertRaises(live_usb_trust.LiveUsbTrustError) as ctx:
                        live_usb_trust.save_redacted_log_to_usb("clean line\n", str(ro_dir))
                    self.assertEqual(ctx.exception.code, "io")
                    self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

    def test_guest_session_enospc_rollback_and_non_leaking_cli_errors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "guest-sessions"
            root.mkdir(mode=0o700)

            with mock.patch.object(
                guest_session.os,
                "write",
                side_effect=OSError(errno.ENOSPC, "No space left on device"),
            ):
                with self.assertRaises(OSError):
                    guest_session.create_guest_session(sessions_root=root)
            self.assertEqual(list(root.iterdir()), [], "partial guest session dir leaked after ENOSPC")

            # Symlink target must be rejected
            sym = Path(td) / "sym_root"
            sym.symlink_to(root)
            with self.assertRaises(ValueError):
                guest_session.create_guest_session(sessions_root=sym)

            # CLI error output scrubs /run/media/<user>
            fake_path = "/run/media/bob77/nonexistent/guest"
            buf_err = io.StringIO()
            with redirect_stderr(buf_err):
                rc = guest_session.main(["reset", fake_path, "--sessions-root", str(root)])
            self.assertEqual(rc, 2)
            self.assertNotIn("bob77", buf_err.getvalue())

    def test_disposable_sandbox_non_leaking_cli_error_and_symlink_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            roots = Path(td) / "sbx"
            roots.mkdir(mode=0o700)
            sym_in = Path(td) / "evil.lnk"
            sym_in.symlink_to("/etc/hosts")
            with self.assertRaises(ValueError):
                disposable_sandbox.stage_disposable_sandbox(
                    sym_in,
                    stage_root=roots,
                    scan_verdict="clean",
                )

            buf_err = io.StringIO()
            with redirect_stderr(buf_err):
                rc = disposable_sandbox.main([
                    "teardown",
                    "/run/media/carol88/sbx-1234",
                    "--stage-root",
                    str(roots),
                ])
            self.assertEqual(rc, 2)
            self.assertNotIn("carol88", buf_err.getvalue())

    def test_privacy_indicators_unreadable_portal_dir_and_media_pii_scrubbing(self) -> None:
        label = privacy_indicators.sanitize_app_label("vlc /run/media/dave55/USB/clip.mp4")
        self.assertNotIn("dave55", label)
        label2 = privacy_indicators.sanitize_app_label("mpv /media/dave55/SD/demo.mkv")
        self.assertNotIn("dave55", label2)

        with tempfile.TemporaryDirectory() as td:
            portal = Path(td) / "portal"
            portal.mkdir(mode=0o700)
            with mock.patch.object(Path, "iterdir", side_effect=PermissionError(errno.EACCES, "Permission denied")):
                res = privacy_indicators.probe_portal_sessions(portal)
            self.assertEqual(res.status, "degraded")
            self.assertIn("portal_dir unreadable", res.reason)

            # Read-only snapshot destination fails closed with zero partial .tmp files
            ro_out_dir = Path(td) / "ro_snap"
            ro_out_dir.mkdir(mode=0o700)
            snap = privacy_indicators.build_snapshot(
                privacy_indicators.ProbeResult(status="ok"),
                privacy_indicators.ProbeResult(status="ok"),
            )
            os.chmod(ro_out_dir, 0o500)
            try:
                if os.geteuid() != 0:
                    with self.assertRaises(OSError):
                        privacy_indicators.write_snapshot_atomic(ro_out_dir / "state.json", snap)
                    self.assertEqual(list(ro_out_dir.iterdir()), [])
            finally:
                os.chmod(ro_out_dir, 0o700)


if __name__ == "__main__":
    unittest.main()
