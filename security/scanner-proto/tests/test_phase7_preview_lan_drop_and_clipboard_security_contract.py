#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for P7-04 clipboard security sign-off, P7-07 previewer sandbox, and P7-32 LAN Nearby Drop."""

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

SPEC_PATH = REPO_ROOT / "docs" / "security" / "PHASE7_PREVIEW_AND_LAN_DROP_SECURITY_SPEC.md"
CLIPBOARD_RS = REPO_ROOT / "shell" / "native" / "src" / "clipboard.rs"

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


class Phase7PreviewLanDropAndClipboardSecurityContractTests(unittest.TestCase):
    def test_p7_04_clipboard_rs_secret_skipping_and_zero_unsafe_invariants(self) -> None:
        self.assertTrue(CLIPBOARD_RS.is_file(), f"missing {CLIPBOARD_RS}")
        src = CLIPBOARD_RS.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:200])
        self.assertNotIn("unsafe {", src)
        self.assertNotIn("std::net", src)
        # Verify bounded limits & session-only default
        for marker in (
            "MAX_CLIPBOARD_ENTRIES",
            "MAX_PINS",
            "MAX_ENTRY_BYTES",
            "RetentionPolicy::Session",
            "has_secret_mime_hint",
            "looks_like_private_key_block",
            "SkippedSecret",
            "skipped_secret_count",
            "passwordmanagerhint",
            "x-keepass",
            "x-bitwarden",
            "x-1password",
            "PRIVATE KEY-----",
            'RetentionPolicy::from_setting_value("forever"), None',
        ):
            self.assertIn(marker, src, f"missing P7-04 security invariant {marker!r} in clipboard.rs")

    def test_phase7_preview_and_lan_drop_spec_invariants_and_links(self) -> None:
        self.assertTrue(SPEC_PATH.is_file(), f"missing {SPEC_PATH}")
        txt = SPEC_PATH.read_text(encoding="utf-8")
        self.assertEqual(sla.scan_text_for_secrets(SPEC_PATH.name, txt), [])
        for marker in (
            "P7-04",
            "SIGNED OFF",
            "P7-07",
            "wcos-previewer-sandbox-v1",
            "--unshare-net",
            "O_NOFOLLOW",
            "NoNewPrivileges=yes",
            "P7-32",
            "wcos-nearby-drop-v1",
            "enabled: false",
            "10-minute",
            "TLS 1.3",
            "wcos_scan",
            "telemetry_enabled: false",
        ):
            self.assertIn(marker, txt, f"missing spec requirement {marker!r}")

        for target in re.findall(r"\[[^\]]+\]\(([^)#]+)\)", txt):
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            resolved = (SPEC_PATH.parent / target).resolve()
            self.assertTrue(
                resolved.exists() and str(resolved).startswith(str(REPO_ROOT)),
                f"broken relative link {target!r} in {SPEC_PATH}",
            )

    def test_self_spdx_zero_network_ast_and_secret_hygiene(self) -> None:
        path = Path(__file__).resolve()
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
