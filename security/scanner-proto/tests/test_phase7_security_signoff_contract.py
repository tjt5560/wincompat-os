#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract test enforcing final Phase 7 cross-team security sign-off invariants."""

from __future__ import annotations

import ast
import os
import re
import sys
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
PROTO_DIR = TESTS_DIR.parent
REPO_ROOT = PROTO_DIR.parents[1]

if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

import secret_leak_audit as sla  # noqa: E402

SIGNOFF_DOC = REPO_ROOT / "docs" / "security" / "PHASE7_SECURITY_SIGNOFF.md"
UDEV_RULES = REPO_ROOT / "kernel" / "systemd-image" / "udev" / "70-wcos-gaming-hid.rules"

AUDITED_PYTHON_BACKENDS = [
    REPO_ROOT / "compat" / "apps" / "setup_manifest.py",
    REPO_ROOT / "compat" / "apps" / "controller_launch.py",
    REPO_ROOT / "kernel" / "systemd-image" / "wcos_live_persistence.py",
    REPO_ROOT / "kernel" / "systemd-image" / "wcos_display_caps.py",
]

AUDITED_SHELL_WAVE6_RS = [
    (
        REPO_ROOT / "shell" / "native" / "src" / "phone_link_ui.rs",
        ("telemetry_enabled", "cloud_relay_enabled", "TLSv1.3", "symlink_metadata", "is_lan_only_bind_address"),
    ),
    (
        REPO_ROOT / "shell" / "native" / "src" / "setup_migration.rs",
        ("telemetry_enabled", "contains_binaries", "symlink_metadata"),
    ),
    (
        REPO_ROOT / "shell" / "native" / "src" / "controller_launcher.rs",
        ("telemetry_enabled", "scanner_enforced", "/usr/bin/wcos-open"),
    ),
    (
        REPO_ROOT / "shell" / "native" / "src" / "folder_search_tags.rs",
        ("symlink_metadata", "MAX_SEARCH_RESULTS"),
    ),
    (
        REPO_ROOT / "shell" / "native" / "src" / "snippets_cheatsheet.rs",
        ("MAX_SNIPPETS",),
    ),
]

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


class Phase7SecuritySignoffContractTests(unittest.TestCase):
    def test_audited_compat_and_kernel_backends_enforce_offline_symlink_atomic_and_zero_telemetry(self) -> None:
        for path in AUDITED_PYTHON_BACKENDS:
            self.assertTrue(path.is_file(), f"missing audited backend: {path}")
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:300], f"missing SPDX in {path}")
            self.assertEqual(sla.scan_text_for_secrets(path.name, src), [])
            self.assertTrue(
                '"telemetry_enabled": False' in src or "'telemetry_enabled': False" in src,
                f"missing telemetry_enabled=False in {path}",
            )
            self.assertTrue("is_symlink" in src or "O_NOFOLLOW" in src, f"missing symlink refusal in {path}")
            self.assertIn("os.replace", src, f"missing atomic os.replace in {path}")
            self.assertTrue(any(m in src for m in ("0o600", "0o640", "0o700")), f"missing restrictive mode in {path}")

            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS, f"net import in {path}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS, f"net import in {path}")

    def test_audited_shell_wave6_rust_modules_enforce_zero_unsafe_zero_net_and_guards(self) -> None:
        for path, required_guards in AUDITED_SHELL_WAVE6_RS:
            self.assertTrue(path.is_file(), f"missing audited Shell Wave 6 file: {path}")
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:200], f"missing SPDX in {path}")
            self.assertNotIn("unsafe {", src, f"unsafe block forbidden in {path}")
            self.assertNotIn("unsafe fn", src, f"unsafe fn forbidden in {path}")
            self.assertNotIn("std::net", src, f"std::net forbidden in {path}")
            self.assertNotIn('Command::new("sh")', src, f"sh invocation forbidden in {path}")
            for guard in required_guards:
                self.assertIn(guard, src, f"missing security guard {guard!r} in {path}")

    def test_p7_36_gaming_hid_udev_rules_enforce_least_privilege(self) -> None:
        self.assertTrue(UDEV_RULES.is_file(), f"missing {UDEV_RULES}")
        raw = UDEV_RULES.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", raw[:200])
        active_lines = [ln.strip() for ln in raw.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        self.assertGreaterEqual(len(active_lines), 10)
        for ln in active_lines:
            self.assertIn('MODE="0660"', ln, f"rule must use MODE=0660: {ln}")
            self.assertIn('TAG+="uaccess"', ln, f"rule must use TAG+=uaccess: {ln}")
            self.assertNotIn('MODE="0666"', ln, f"world-writable mode forbidden: {ln}")
            self.assertNotIn("RUN+=", ln, f"command execution in udev rule forbidden: {ln}")
            self.assertNotIn("uinput", ln, f"/dev/uinput must not be exposed: {ln}")

    def test_signoff_doc_links_and_self_hygiene(self) -> None:
        self.assertTrue(SIGNOFF_DOC.is_file())
        txt = SIGNOFF_DOC.read_text(encoding="utf-8")
        self.assertEqual(sla.scan_text_for_secrets(SIGNOFF_DOC.name, txt), [])
        for marker in (
            "SIGNED OFF (PASS) — FINAL PHASE 7 CLOSEOUT",
            "compat/apps/setup_manifest.py",
            "compat/apps/controller_launch.py",
            "kernel/systemd-image/wcos_live_persistence.py",
            "kernel/systemd-image/wcos_display_caps.py",
            "kernel/systemd-image/udev/70-wcos-gaming-hid.rules",
            "shell/native/src/quick_look.rs",
            "shell/native/src/privacy_tray.rs",
            "shell/native/src/phone_link_ui.rs",
            "shell/native/src/setup_migration.rs",
            "shell/native/src/controller_launcher.rs",
            "shell/native/src/folder_search_tags.rs",
            "shell/native/src/snippets_cheatsheet.rs",
            "security/scanner-proto/phone_link.py",
        ):
            self.assertIn(marker, txt, f"missing signoff entry: {marker}")
        for target in re.findall(r"\[[^\]]+\]\(([^)#]+)\)", txt):
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            resolved = (SIGNOFF_DOC.parent / target).resolve()
            self.assertTrue(resolved.exists() and str(resolved).startswith(str(REPO_ROOT)), f"broken link {target!r}")

        me = Path(__file__).resolve()
        my_src = me.read_text(encoding="utf-8")
        self.assertTrue(my_src.startswith("#!/usr/bin/env python3\n"))
        self.assertIn("SPDX-License-Identifier: MPL-2.0", my_src[:300])
        self.assertTrue(os.access(me, os.X_OK))


if __name__ == "__main__":
    unittest.main()
