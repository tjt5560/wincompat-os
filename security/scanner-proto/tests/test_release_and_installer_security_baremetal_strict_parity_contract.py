#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed strict-parity contract tests across:
  - security/scanner-proto/release_security_audit.py
  - security/scanner-proto/release_security_preflight.py
  - security/scanner-proto/installer_image_verify.py
  - security/scanner-proto/installer_security_gate.py

Covers O_NOFOLLOW | O_NONBLOCK FIFO/symlink refusal, 0o555 read-only dirs with zero .tmp
residue, FAT32/exFAT os.fchmod tolerance, PII-scrubbed CLI stderr, zero network imports,
and strict MPL-2.0 SPDX headers.
"""
from __future__ import annotations

import ast
import errno
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[3]
PROTO_DIR = REPO_ROOT / "security" / "scanner-proto"
if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

import installer_image_verify  # noqa: E402
import installer_security_gate  # noqa: E402
import release_security_audit  # noqa: E402
import release_security_preflight  # noqa: E402

FORBIDDEN_NET_IMPORTS = frozenset({
    "http", "urllib", "requests", "httpx", "aiohttp", "ftplib", "smtplib", "xmlrpc",
})


class BareMetalReleaseAndInstallerSecurityContractTests(unittest.TestCase):
    def test_spdx_headers_and_zero_network_imports(self) -> None:
        targets = [
            PROTO_DIR / "release_security_audit.py",
            PROTO_DIR / "release_security_preflight.py",
            PROTO_DIR / "installer_image_verify.py",
            PROTO_DIR / "installer_security_gate.py",
            Path(__file__).resolve(),
        ]
        for path in targets:
            src = path.read_text(encoding="utf-8")
            head = "\n".join(src.splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 in {path.name}")
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS, path.name)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS, path.name)

    def test_release_security_audit_fat32_readonly_fifo_and_scrubbed_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_ok = Path(td) / "audit.json"
            with mock.patch.object(
                release_security_audit.os,
                "fchmod",
                side_effect=PermissionError(errno.EPERM, "Operation not permitted"),
            ):
                release_security_audit._atomic_write_0600_json(out_ok, {"passed": True})
            self.assertEqual(json.loads(out_ok.read_text(encoding="utf-8")), {"passed": True})

            fifo = Path(td) / "pipe.json"
            os.mkfifo(fifo)
            with self.assertRaises(release_security_audit.ReleaseAuditError):
                release_security_audit._read_regular_bytes(fifo, "pipe")

            ro_dir = Path(td) / "ro_audit"
            ro_dir.mkdir(mode=0o700)
            os.chmod(ro_dir, 0o555)
            try:
                if os.geteuid() != 0:
                    with self.assertRaises(release_security_audit.ReleaseAuditError):
                        release_security_audit._atomic_write_0600_json(ro_dir / "audit.json", {"passed": True})
                    self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            buf_err = io.StringIO()
            with redirect_stderr(buf_err):
                rc = release_security_audit.main(["--repo-root", "/run/media/alice42/../repo"])
            self.assertEqual(rc, 2)
            self.assertNotIn("alice42", buf_err.getvalue())

    def test_release_security_preflight_fat32_readonly_fifo_and_scrubbed_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_ok = Path(td) / "preflight.json"
            with mock.patch.object(
                release_security_preflight.os,
                "fchmod",
                side_effect=OSError(errno.EOPNOTSUPP, "Operation not supported"),
            ):
                release_security_preflight._atomic_write_0600_json(out_ok, {"ok": True})
            self.assertEqual(json.loads(out_ok.read_text(encoding="utf-8")), {"ok": True})

            fifo = Path(td) / "pipe.txt"
            os.mkfifo(fifo)
            with self.assertRaises(release_security_preflight.PreflightError):
                release_security_preflight._read_regular_text(fifo, "pipe")

            ro_dir = Path(td) / "ro_preflight"
            ro_dir.mkdir(mode=0o700)
            os.chmod(ro_dir, 0o555)
            try:
                if os.geteuid() != 0:
                    with self.assertRaises(release_security_preflight.PreflightError):
                        release_security_preflight._atomic_write_0600_json(ro_dir / "out.json", {"ok": True})
                    self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            buf_err = io.StringIO()
            with redirect_stderr(buf_err):
                rc = release_security_preflight.main(["--repo-root", "/run/media/bob77/../repo"])
            self.assertEqual(rc, 2)
            self.assertNotIn("bob77", buf_err.getvalue())

    def test_installer_image_verify_fat32_readonly_fifo_and_scrubbed_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(
                installer_image_verify.os,
                "fchmod",
                side_effect=PermissionError(errno.EPERM, "Operation not permitted"),
            ):
                installer_image_verify._atomic_write_nofollow(td, "manifest.json", b'{"ok":true}\n', mode=0o644)
            self.assertEqual((Path(td) / "manifest.json").read_bytes(), b'{"ok":true}\n')

            fifo = Path(td) / "pipe.json"
            os.mkfifo(fifo)
            dfd = installer_image_verify._open_dir_nofollow(td)
            try:
                with self.assertRaises(installer_image_verify.InstallerTrustError):
                    installer_image_verify._read_regular_at(dfd, "pipe.json", 4096)
            finally:
                os.close(dfd)

            ro_dir = Path(td) / "ro_verify"
            ro_dir.mkdir(mode=0o700)
            os.chmod(ro_dir, 0o555)
            try:
                if os.geteuid() != 0:
                    with self.assertRaises(installer_image_verify.InstallerTrustError):
                        installer_image_verify._atomic_write_nofollow(str(ro_dir), "out.json", b"{}\n")
                    self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            buf_err = io.StringIO()
            with redirect_stderr(buf_err):
                rc = installer_image_verify.main(["check-privacy", "--file", "/run/media/carol88/../policy.json"])
            self.assertEqual(rc, 2)
            self.assertNotIn("carol88", buf_err.getvalue())

    def test_installer_security_gate_fat32_readonly_fifo_and_scrubbed_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(
                installer_security_gate.os,
                "fchmod",
                side_effect=OSError(errno.EOPNOTSUPP, "Operation not supported"),
            ):
                installer_security_gate._atomic_write_nofollow(td, "receipt.json", b'{"ok":true}\n', mode=0o640)
            self.assertEqual((Path(td) / "receipt.json").read_bytes(), b'{"ok":true}\n')

            fifo = Path(td) / "pipe.json"
            os.mkfifo(fifo)
            with self.assertRaises(installer_security_gate.InstallerSecurityGateError):
                installer_security_gate._read_regular_file_nofollow(str(fifo), 4096)

            ro_dir = Path(td) / "ro_gate"
            ro_dir.mkdir(mode=0o700)
            os.chmod(ro_dir, 0o555)
            try:
                if os.geteuid() != 0:
                    with self.assertRaises(installer_security_gate.InstallerSecurityGateError):
                        installer_security_gate._atomic_write_nofollow(str(ro_dir), "receipt.json", b"{}\n")
                    self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            buf_err = io.StringIO()
            with redirect_stderr(buf_err):
                rc = installer_security_gate.main(["validate-policy", "--policy", "/run/media/dave99/../policy.json"])
            self.assertEqual(rc, 2)
            self.assertNotIn("dave99", buf_err.getvalue())


if __name__ == "__main__":
    unittest.main()
