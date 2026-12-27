#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for guest_desktop_status and security docs parity.

Covers:
  - security/scanner-proto/guest_desktop_status/desktop_status_guest_test.py
  - security/scanner-proto/guest_desktop_status/guest_desktop_status.py
  - security/scanner-proto/guest_desktop_status/wcos-desktop-status-test.service
  - docs/security/DESKTOP_STATUS_TEST_CASES.md
  - docs/security/PRECOMPILED_RULES_DESIGN.md
  - docs/security/PHASE6_RELEASE_SECURITY_CHECKLIST.md
"""

from __future__ import annotations

import ast
import configparser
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

GUEST_DIR = PROTO_DIR / "guest_desktop_status"
DOCS_SEC_DIR = REPO_ROOT / "docs" / "security"

HOST_HARNESS = GUEST_DIR / "desktop_status_guest_test.py"
GUEST_RUNNER = GUEST_DIR / "guest_desktop_status.py"
UNIT_FILE = GUEST_DIR / "wcos-desktop-status-test.service"

DOC_TEST_CASES = DOCS_SEC_DIR / "DESKTOP_STATUS_TEST_CASES.md"
DOC_PRECOMPILED = DOCS_SEC_DIR / "PRECOMPILED_RULES_DESIGN.md"
DOC_CHECKLIST = DOCS_SEC_DIR / "PHASE6_RELEASE_SECURITY_CHECKLIST.md"

CASE_IDS = ("A7", "A8", "L7", "L11", "L16")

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


class GuestDesktopStatusAndSecurityDocsContractTests(unittest.TestCase):
    def test_systemd_unit_and_guest_runner_parity(self) -> None:
        for p in (HOST_HARNESS, GUEST_RUNNER):
            self.assertTrue(p.is_file(), f"missing {p}")
            self.assertTrue(os.access(p, os.X_OK), f"not executable: {p}")
            first = p.read_text(encoding="utf-8").splitlines()[0]
            self.assertIn("python3", first, f"missing python3 shebang in {p}")

        self.assertTrue(UNIT_FILE.is_file(), f"missing {UNIT_FILE}")
        cp = configparser.ConfigParser(interpolation=None, strict=False)
        cp.read_string(UNIT_FILE.read_text(encoding="utf-8"))

        self.assertTrue(cp.has_section("Unit"))
        self.assertTrue(cp.has_section("Service"))
        self.assertTrue(cp.has_section("Install"))

        desc = cp.get("Unit", "Description")
        for cid in CASE_IDS:
            self.assertIn(cid, desc, f"missing case {cid} in unit Description")
        self.assertIn("--extra-units", desc)
        self.assertIn("dbus.service", cp.get("Unit", "After"))
        self.assertEqual(cp.get("Unit", "Before"), "wcos-selftest.service")

        self.assertEqual(cp.get("Service", "Type"), "oneshot")
        self.assertEqual(cp.get("Service", "Environment"), "PYTHONUNBUFFERED=1")
        self.assertEqual(
            cp.get("Service", "ExecStart"),
            "/usr/bin/python3 -u -I -B /usr/local/sbin/wcos-desktop-status-guest",
        )
        self.assertEqual(cp.get("Service", "StandardOutput"), "journal+console")
        self.assertEqual(cp.get("Service", "StandardError"), "journal+console")
        self.assertEqual(cp.get("Service", "TimeoutStartSec"), "240")
        self.assertEqual(cp.get("Install", "WantedBy"), "multi-user.target")

        host_txt = HOST_HARNESS.read_text(encoding="utf-8")
        guest_txt = GUEST_RUNNER.read_text(encoding="utf-8")
        self.assertIn("wcos-desktop-status-guest", host_txt)
        self.assertIn("wcos-desktop-status-test.service", host_txt)
        for cid in CASE_IDS:
            self.assertIn(cid, host_txt, f"missing {cid} in {HOST_HARNESS.name}")
            self.assertIn(cid, guest_txt, f"missing {cid} in {GUEST_RUNNER.name}")

    def test_dbus_alignment_across_guest_status_and_docs(self) -> None:
        guest_txt = GUEST_RUNNER.read_text(encoding="utf-8")
        dbus_conf = (PROTO_DIR / "dbus" / "org.wcos.Security1.conf").read_text(encoding="utf-8")
        self.assertIn("org.wcos.Security1", guest_txt)
        self.assertIn("/org/wcos/Security1", guest_txt)
        self.assertIn("org.wcos.Security1", dbus_conf)

        cases_txt = DOC_TEST_CASES.read_text(encoding="utf-8")
        for cid in CASE_IDS:
            self.assertIn(cid, cases_txt, f"missing {cid} in {DOC_TEST_CASES.name}")
        self.assertIn("org.wcos.Security1.Error.AccessDenied", cases_txt)

        pre_txt = DOC_PRECOMPILED.read_text(encoding="utf-8")
        self.assertIn("includes=False", pre_txt)
        self.assertIn("offline", pre_txt.lower())

        chk_txt = DOC_CHECKLIST.read_text(encoding="utf-8")
        self.assertIn("fail-closed", chk_txt.lower())
        self.assertIn("zero network", chk_txt.lower())

    def test_local_relative_markdown_links_resolve(self) -> None:
        link_re = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
        for doc in (DOC_TEST_CASES, DOC_PRECOMPILED, DOC_CHECKLIST):
            txt = doc.read_text(encoding="utf-8")
            for raw_target in link_re.findall(txt):
                target = raw_target.strip().split("#", 1)[0]
                if not target or re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", target):
                    continue
                resolved = (doc.parent / target).resolve()
                self.assertTrue(
                    resolved.is_relative_to(REPO_ROOT),
                    f"link escapes repo in {doc.name}: {raw_target}",
                )
                self.assertTrue(
                    resolved.exists(),
                    f"broken relative link in {doc.name}: {raw_target} -> {resolved}",
                )

    def test_zero_secrets_and_zero_urls_across_all_covered_files(self) -> None:
        all_files = (
            HOST_HARNESS,
            GUEST_RUNNER,
            UNIT_FILE,
            DOC_TEST_CASES,
            DOC_PRECOMPILED,
            DOC_CHECKLIST,
        )
        # These exact regular-expression fragments recognize local file URIs so that
        # private paths are redacted. Every other URL remains forbidden.
        scrubber_patterns = {
            HOST_HARNESS: ('_PII_PATH_RE', '    r"|(?:(?<=file://localhost)|(?<![A-Za-z0-9_.-]))/root(?:[/\\\\][^/\\s\'\\"`:;,\\)\\]]*)?(?![A-Za-z0-9_-])",\n'),
            GUEST_RUNNER: ('_ROOT_PATH_RE', '    r"(^|[^A-Za-z0-9_.-]|file://localhost)(/root)(?:[/\\\\][^/\\s\'\\"`:;,)]*)?(?![A-Za-z0-9_-])",\n'),
        }
        for p in all_files:
            txt = p.read_text(encoding="utf-8")
            self.assertEqual(sla.scan_text_for_secrets(p.name, txt), [], f"secret hit in {p}")
            url_txt = txt
            if p in scrubber_patterns:
                name, allowed_line = scrubber_patterns[p]
                self.assertEqual(txt.count(allowed_line), 1, f"scrubber pattern changed in {p}")
                assignments = [
                    node for node in ast.parse(txt).body
                    if isinstance(node, ast.Assign)
                    and any(isinstance(t, ast.Name) and t.id == name for t in node.targets)
                ]
                self.assertEqual(len(assignments), 1)
                line_no = txt[:txt.index(allowed_line)].count("\n") + 1
                self.assertLessEqual(assignments[0].lineno, line_no)
                self.assertLessEqual(line_no, assignments[0].end_lineno)
                url_txt = txt.replace(allowed_line, "", 1)
            for scheme in ("http://", "https://", "ftp://", "file://"):
                self.assertNotIn(scheme, url_txt.lower(), f"URL scheme {scheme} in {p}")

    def test_spdx_headers_and_python_ast_zero_network(self) -> None:
        self_path = Path(__file__).resolve()
        for p in (UNIT_FILE, self_path):
            head = p.read_text(encoding="utf-8")[:160]
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 SPDX in {p}")
        for p in (HOST_HARNESS, GUEST_RUNNER):
            head = p.read_text(encoding="utf-8")[:160]
            self.assertTrue(
                "SPDX-License-Identifier: MIT" in head or "SPDX-License-Identifier: MPL-2.0" in head,
                f"missing SPDX header in {p}",
            )

        for py_path in (HOST_HARNESS, GUEST_RUNNER, self_path):
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            found: list[str] = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.split(".")[0] in FORBIDDEN_NET_IMPORTS:
                            found.append(alias.name)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    if node.module.split(".")[0] in FORBIDDEN_NET_IMPORTS:
                        found.append(node.module)
            self.assertEqual(found, [], f"forbidden network imports in {py_path.name}: {found}")


if __name__ == "__main__":
    unittest.main()
