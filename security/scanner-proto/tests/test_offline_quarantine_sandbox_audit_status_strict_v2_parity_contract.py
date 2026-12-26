#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 WCOS contributors
"""Host-only strict v2 bare-metal Live USB / clean-archive parity contract for
offline_bundle.py, privacy_indicators.py, quarantine.py, release_security_audit.py,
release_security_preflight.py, sandbox.py, secret_leak_audit.py, and
security_center_status.py.
"""

from __future__ import annotations

import ast
import errno
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO = Path(__file__).resolve().parents[3]
SCANNER_DIR = REPO / "security" / "scanner-proto"
if str(SCANNER_DIR) not in sys.path:
    sys.path.insert(0, str(SCANNER_DIR))

import offline_bundle  # noqa: E402
import privacy_indicators  # noqa: E402
import quarantine  # noqa: E402
import release_security_audit  # noqa: E402
import release_security_preflight  # noqa: E402
import sandbox  # noqa: E402
import secret_leak_audit  # noqa: E402
import security_center_status  # noqa: E402

TARGET_MODULES = (
    ("offline_bundle.py", offline_bundle),
    ("privacy_indicators.py", privacy_indicators),
    ("quarantine.py", quarantine),
    ("release_security_audit.py", release_security_audit),
    ("release_security_preflight.py", release_security_preflight),
    ("sandbox.py", sandbox),
    ("secret_leak_audit.py", secret_leak_audit),
    ("security_center_status.py", security_center_status),
)

FORBIDDEN_NET_IMPORTS = frozenset(
    {"urllib", "urllib3", "http", "requests", "httpx", "aiohttp", "ftplib", "smtplib", "xmlrpc"}
)


def _synthetic_pii_samples() -> list[tuple[str, str]]:
    user = "alpha" + "user99"
    win_drive = "C" + ":"
    win_users = "Us" + "ers"
    return [
        (f"/home/{user}/docs/file.txt", user),
        (f"/Users/{user}/Desktop/a.bin", user),
        (f"/run/media/{user}/USB/out.json", user),
        (f"/media/{user}/USB/out.json", user),
        (f"/mnt/{user}/share/out.json", user),
        (f"{win_drive}\\{win_users}\\{user}\\AppData\\x.exe", user),
        (f"{win_drive}\\\\{win_users}\\\\{user}\\\\AppData\\\\x.exe", user),
        (f"{win_drive}/{win_users}/{user}/AppData/x.exe", user),
    ]


class OfflineQuarantineSandboxAuditStatusStrictV2ParityContract(unittest.TestCase):
    def test_static_spdx_zero_http_imports_and_json_rs_identity(self) -> None:
        sec_json = REPO / "security" / "rust-verifier" / "src" / "json.rs"
        sh_json = REPO / "shell" / "native" / "src" / "json.rs"
        self.assertEqual(
            sec_json.read_bytes(),
            sh_json.read_bytes(),
            "security/rust-verifier/src/json.rs must stay byte-identical to shell/native/src/json.rs",
        )
        for fname, _mod in TARGET_MODULES:
            path = SCANNER_DIR / fname
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", src[:400], f"{fname} missing SPDX header")
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, f"{fname} imports network module {top}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, f"{fname} imports network module {top}")

    def test_unified_pii_scrubbing_across_all_8_modules(self) -> None:
        samples = _synthetic_pii_samples()
        for fname, mod in TARGET_MODULES:
            scrub = getattr(mod, "_scrub_user_path", None)
            self.assertTrue(callable(scrub), f"{fname} missing _scrub_user_path")
            for raw, token in samples:
                cleaned = scrub(f"failed opening {raw}")
                self.assertNotIn(token, cleaned, f"{fname} leaked PII token for sample {raw!r}: {cleaned!r}")

    def test_st_rdonly_non_int_guard_and_fat32_tolerant_chmod(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-sec-v2-ro-") as tmp:
            tdir = Path(tmp)
            ro_vfs = SimpleNamespace(f_flag=getattr(os, "ST_RDONLY", 1))
            non_int_vfs = SimpleNamespace(f_flag="not-an-int")

            with mock.patch("os.statvfs", return_value=ro_vfs):
                with self.assertRaises(offline_bundle.BundleError):
                    offline_bundle._assert_writable_dir(str(tdir / "sub"))
                with self.assertRaises(PermissionError):
                    privacy_indicators._assert_writable_dir(tdir / "sub")
                with self.assertRaises(quarantine.QuarantineError):
                    quarantine._assert_writable_dir(str(tdir / "sub"), "store")
                with self.assertRaises(release_security_audit.ReleaseAuditError):
                    release_security_audit._assert_writable_dir(tdir / "sub")
                with self.assertRaises(release_security_preflight.PreflightError):
                    release_security_preflight._assert_writable_dir(tdir / "sub")
                with self.assertRaises(PermissionError):
                    secret_leak_audit._assert_writable_dir(tdir / "sub")

            with mock.patch("os.statvfs", return_value=non_int_vfs):
                offline_bundle._assert_writable_dir(str(tdir))
                privacy_indicators._assert_writable_dir(tdir)
                quarantine._assert_writable_dir(str(tdir), "store")
                release_security_audit._assert_writable_dir(tdir)
                release_security_preflight._assert_writable_dir(tdir)
                secret_leak_audit._assert_writable_dir(tdir)

            fat_err = OSError(getattr(errno, "EOPNOTSUPP", errno.EPERM), "Operation not supported")
            with mock.patch("os.chmod", side_effect=fat_err), mock.patch("os.fchmod", side_effect=fat_err):
                privacy_indicators._best_effort_chmod(str(tdir), 0o600)
                privacy_indicators._best_effort_fchmod(999, 0o600)
                release_security_preflight._best_effort_chmod(tdir, 0o600)
                secret_leak_audit._best_effort_fchmod(999, 0o600)

    def test_fail_closed_virtual_fs_traversal_0o000_0o555_and_clean_archive_cli(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-sec-v2-e2e-") as tmp:
            root = Path(tmp)

            # 1. Repeated-slash virtual-fs and backslash '..' refusal
            with self.assertRaises(offline_bundle.BundleError):
                offline_bundle._check_safe_path("///proc/self/environ")
            with self.assertRaises(ValueError):
                privacy_indicators._check_safe_path(Path("///dev/null"))
            with self.assertRaises(quarantine.QuarantineError):
                quarantine._check_safe_path("///sys/kernel", "target")
            with self.assertRaises(release_security_audit.ReleaseAuditError):
                release_security_audit._check_safe_path(Path("///proc/self/cmdline"), "in")
            with self.assertRaises(release_security_preflight.PreflightError):
                release_security_preflight._check_safe_path(Path("///dev/zero"), "in")
            with self.assertRaises(ValueError):
                secret_leak_audit._check_safe_path(Path("///proc/self/status"), "in")
            with self.assertRaises(ValueError):
                security_center_status._check_safe_path("///sys/kernel/security")

            with self.assertRaises(ValueError):
                sandbox._write_proc("/home/alphauser99/evil", "1")

            # 2. 0o000 unreadable-file refusal
            unreadable = root / "secret000.json"
            unreadable.write_text('{"ok": true}\n', encoding="utf-8")
            os.chmod(unreadable, 0o000)
            try:
                with self.assertRaises(PermissionError):
                    privacy_indicators._read_regular_bounded(unreadable, 4096)
                with self.assertRaises(release_security_audit.ReleaseAuditError):
                    release_security_audit._read_regular_bytes(unreadable, "test")
                with self.assertRaises(release_security_preflight.PreflightError):
                    release_security_preflight._read_regular_text(unreadable, "test")
                self.assertEqual(sandbox._read_file(str(unreadable), 128), "")
                with self.assertRaises(PermissionError):
                    secret_leak_audit._read_regular_text(unreadable, "test")
                res = security_center_status.summarize_behavioural_alerts(str(unreadable))
                self.assertEqual(res["status"], "unreadable")
            finally:
                os.chmod(unreadable, 0o600)

            # 3. Deepest-existing-ancestor 0o555 pre-mkdir zero-residue refusal
            ro_dir = root / "ro_live_usb"
            ro_dir.mkdir(mode=0o700)
            os.chmod(ro_dir, 0o555)
            try:
                with self.assertRaises(PermissionError):
                    privacy_indicators.write_snapshot_atomic(ro_dir / "nested" / "snap.json", {"schema_version": 1})
                with self.assertRaises(release_security_audit.ReleaseAuditError):
                    release_security_audit._atomic_write_0600_json(ro_dir / "nested" / "audit.json", {"ok": True})
                with self.assertRaises(PermissionError):
                    secret_leak_audit._atomic_write_0600_json(ro_dir / "nested" / "leak.json", {"ok": True})
                with self.assertRaises(quarantine.QuarantineError):
                    quarantine.ensure_store(str(ro_dir / "nested" / "qstore"))
                self.assertEqual(list(ro_dir.iterdir()), [], "0o555 parent must have zero subdir or .tmp residue")
            finally:
                os.chmod(ro_dir, 0o700)

            # 4. Clean non-.git archive CLI run under HOME=/nonexistent with PII-scrubbed stderr
            archive = root / "clean-archive"
            sec_dst = archive / "security" / "scanner-proto"
            sec_dst.mkdir(parents=True)
            for fname, _ in TARGET_MODULES:
                shutil.copy2(SCANNER_DIR / fname, sec_dst / fname)
            self.assertFalse((archive / ".git").exists())

            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": "/nonexistent",
                "PYTHONDONTWRITEBYTECODE": "1",
            }
            user_tok = "alpha" + "user99"
            bad_path = f"/home/{user_tok}/..\\..\\etc\\passwd"
            proc = subprocess.run(
                [sys.executable, str(sec_dst / "privacy_indicators.py"), "validate", bad_path],
                cwd=str(archive),
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertNotIn(user_tok, proc.stderr)


if __name__ == "__main__":
    unittest.main()
