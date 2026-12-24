#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for release audit, offline bundle, live_usb_trust & defs modules.

Covers:
  - security/scanner-proto/license_inventory.py
  - security/scanner-proto/live_usb_trust.py
  - security/scanner-proto/offline_bundle.py
  - security/scanner-proto/precompiled_rules.py
  - security/scanner-proto/release_security_audit.py
  - security/scanner-proto/security_center_status.py
  - security/scanner-proto/wcos_defs.py
  - security/scanner-proto/wcos_update_install.py
"""

from __future__ import annotations

import ast
import os
import py_compile
import subprocess
import sys
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
PROTO_DIR = TESTS_DIR.parent

if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

import license_inventory  # noqa: E402
import live_usb_trust  # noqa: E402
import offline_bundle  # noqa: E402
import precompiled_rules  # noqa: E402
import release_security_audit  # noqa: E402
import secret_leak_audit as sla  # noqa: E402
import security_center_status  # noqa: E402
import wcos_defs  # noqa: E402
import wcos_update_install  # noqa: E402

TARGET_FILES = (
    PROTO_DIR / "license_inventory.py",
    PROTO_DIR / "live_usb_trust.py",
    PROTO_DIR / "offline_bundle.py",
    PROTO_DIR / "precompiled_rules.py",
    PROTO_DIR / "release_security_audit.py",
    PROTO_DIR / "security_center_status.py",
    PROTO_DIR / "wcos_defs.py",
    PROTO_DIR / "wcos_update_install.py",
)

EXECUTABLE_CLI_FILES = (
    PROTO_DIR / "license_inventory.py",
    PROTO_DIR / "live_usb_trust.py",
    PROTO_DIR / "offline_bundle.py",
    PROTO_DIR / "precompiled_rules.py",
    PROTO_DIR / "release_security_audit.py",
    PROTO_DIR / "security_center_status.py",
    PROTO_DIR / "wcos_defs.py",
)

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


class ReleaseAuditOfflineBundleAndDefsContractTests(unittest.TestCase):
    def test_all_eight_modules_help_cli_and_executable_bits(self) -> None:
        for p in EXECUTABLE_CLI_FILES:
            self.assertTrue(os.access(p, os.X_OK), f"not executable: {p.name}")

        for p in TARGET_FILES:
            proc = subprocess.run(
                [sys.executable, str(p), "--help"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"--help failed on {p.name}: {proc.stderr}")
            self.assertIn("usage:", proc.stdout.lower(), f"missing usage in {p.name} --help")

    def test_live_usb_trust_offline_bundle_and_precompiled_rules_fail_closed(self) -> None:
        # live_usb_trust
        self.assertEqual(live_usb_trust.LIVE_USB_FORMAT, 1)
        self.assertEqual(live_usb_trust.LIVE_USB_SIG_MAGIC, "wcos-live-usb-sig-v1")
        self.assertGreater(live_usb_trust.MAX_MANIFEST_BYTES, 0)
        self.assertGreater(live_usb_trust.MAX_SIG_BYTES, 0)
        self.assertGreater(live_usb_trust.MAX_ARTIFACT_BYTES, 0)
        with self.assertRaises(live_usb_trust.LiveUsbTrustError):
            live_usb_trust._validate_rel_path("../etc/passwd")
        with self.assertRaises(live_usb_trust.LiveUsbTrustError):
            live_usb_trust._reject_forbidden_system_path("/dev/null")

        # offline_bundle
        self.assertGreater(offline_bundle.MAX_BUNDLE_FILE_BYTES, 0)
        self.assertGreater(offline_bundle.MAX_TOTAL_EXTRACTED_BYTES, 0)
        self.assertGreater(offline_bundle.MAX_MEMBER_BYTES, 0)
        self.assertGreater(offline_bundle.MAX_MEMBERS, 0)
        with self.assertRaises(offline_bundle.BundleError):
            offline_bundle._validate_member_path("../evil", False)
        with self.assertRaises(offline_bundle.BundleError):
            offline_bundle._validate_member_path("/etc/passwd", False)

        # precompiled_rules
        self.assertEqual(precompiled_rules.PACK_FORMAT, 1)
        self.assertEqual(precompiled_rules.PACK_SIG_MAGIC, "wcos-compiled-sig-v1")
        self.assertGreater(precompiled_rules.MAX_PACK_META_BYTES, 0)
        self.assertGreater(precompiled_rules.MAX_PACK_SIG_BYTES, 0)
        self.assertGreater(precompiled_rules.MAX_PACK_RULES_BYTES, 0)
        self.assertTrue(issubclass(precompiled_rules.PrecompiledRulesError, Exception))

    def test_license_inventory_release_audit_and_security_center_invariants(self) -> None:
        # license_inventory
        self.assertGreater(license_inventory.MAX_FILE_BYTES, 0)
        ok, _ = license_inventory.validate_spdx_expression("MIT OR Apache-2.0")
        self.assertTrue(ok)
        ok_bad, reason = license_inventory.validate_spdx_expression("GPL-3.0-only")
        self.assertFalse(ok_bad)
        self.assertIn("GPL-3.0-only", reason)

        # release_security_audit
        self.assertGreater(release_security_audit.MAX_TEXT_BYTES, 0)
        self.assertIn("urllib", release_security_audit.FORBIDDEN_NET_IMPORTS)
        self.assertIn("requests", release_security_audit.FORBIDDEN_NET_IMPORTS)
        with self.assertRaises(release_security_audit.ReleaseAuditError):
            release_security_audit._check_safe_path(Path("/dev/null"), "out")

        # security_center_status
        self.assertGreater(security_center_status.MAX_CONFIG_BYTES, 0)
        self.assertGreaterEqual(
            security_center_status.MAX_RECENT_LIMIT,
            security_center_status.DEFAULT_RECENT_LIMIT,
        )
        redacted = security_center_status.redact_explanation_text("contact user@example.com now")
        self.assertNotIn("user@example.com", redacted)
        self.assertIn("<redacted-email>", redacted)

    def test_wcos_defs_and_wcos_update_install_fail_closed_cli(self) -> None:
        self.assertEqual(wcos_defs.DEFAULT_KEYS, "/usr/lib/wcos/security/keys")
        self.assertEqual(wcos_update_install.DOWNLOAD_DIR, "/var/lib/wcos-update-check")

        bad_defs = subprocess.run(
            [sys.executable, str(PROTO_DIR / "wcos_defs.py"), "verify", "/nonexistent/wcos-defs-bundle"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(bad_defs.returncode, 0)

        noop_inst = subprocess.run(
            [sys.executable, str(PROTO_DIR / "wcos_update_install.py"), "--download-dir", "/nonexistent/wcos-upd"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(noop_inst.returncode, 0)

        bad_inst = subprocess.run(
            [sys.executable, str(PROTO_DIR / "wcos_update_install.py"), "--unknown-flag"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(bad_inst.returncode, 2)

    def test_spdx_py_compile_zero_secrets_urls_and_zero_network_ast(self) -> None:
        self_path = Path(__file__).resolve()
        for p in (*TARGET_FILES, self_path):
            self.assertTrue(p.is_file(), f"missing {p}")
            txt = p.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", txt[:120], f"missing SPDX in {p.name}")
            py_compile.compile(str(p), doraise=True)
            self.assertEqual(sla.scan_text_for_secrets(p.name, txt), [], f"secret hit in {p.name}")

            tree = ast.parse(txt, filename=str(p))
            found_net: list[str] = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.split(".")[0] in FORBIDDEN_NET_IMPORTS:
                            found_net.append(alias.name)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    if node.module.split(".")[0] in FORBIDDEN_NET_IMPORTS:
                        found_net.append(node.module)
                elif p != self_path and isinstance(node, ast.Constant) and isinstance(node.value, str):
                    low = node.value.lower()
                    for scheme in ("http://", "https://", "ftp://"):
                        self.assertNotIn(scheme, low, f"URL scheme {scheme} in {p.name}")
            self.assertEqual(found_net, [], f"forbidden network imports in {p.name}: {found_net}")


if __name__ == "__main__":
    unittest.main()
