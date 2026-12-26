#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline parity contract for shell/session docs, app-data-problem.txt, and Wayland protocol XMLs."""

from __future__ import annotations

import re
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SESSION_DIR = REPO_ROOT / "shell/session"
SESSION_README = SESSION_DIR / "README.md"
APP_DATA_TXT = SESSION_DIR / "app-data-problem.txt"
PROTOCOLS_DIR = REPO_ROOT / "shell/spike/toplevels/protocols"
ALLOWLIST_MD = REPO_ROOT / "docs/LICENSE_ALLOWLIST.md"

EXPECTED_PROTOCOLS = {
    "ext-foreign-toplevel-list-v1.xml": "ext_foreign_toplevel_list_v1",
    "wlr-foreign-toplevel-management-unstable-v1.xml": "wlr_foreign_toplevel_management_unstable_v1",
}


class SessionReadmeAppDataAndProtocolXmlParityTest(unittest.TestCase):
    """Lock SPDX, privacy, and upstream Wayland protocol XML allowlist alignment."""

    def test_session_readme_spdx_links_references_and_privacy(self) -> None:
        text = SESSION_README.read_text(encoding="utf-8")
        lines = text.splitlines()
        self.assertGreaterEqual(len(lines), 2)
        self.assertTrue(lines[0].startswith("# "), "shell/session/README.md must start with # heading")
        self.assertEqual(
            lines[1].strip(),
            "<!-- SPDX-License-Identifier: MPL-2.0 -->",
            "shell/session/README.md must carry line-2 MPL-2.0 SPDX",
        )

        for match in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", text):
            target = match.group(1).strip()
            if target.startswith(("http://", "https://", "#", "mailto:")):
                continue
            rel_target = target.split("#", 1)[0]
            if not rel_target:
                continue
            resolved = (SESSION_README.parent / rel_target).resolve()
            self.assertTrue(resolved.exists(), f"Broken relative markdown link: {target}")

        for rel in (
            "shell/session/wcos-desktop-session",
            "shell/session/labwc/rc.xml",
            "shell/session/labwc/menu.xml",
            "shell/session/applications/wcos-explorer.desktop",
            "shell/session/tests/test_session.py",
        ):
            self.assertTrue((REPO_ROOT / rel).exists(), f"Missing referenced artifact: {rel}")

        forbidden_home = "/" + "home" + "/"
        forbidden_users = "/" + "Users" + "/"
        forbidden_win_users = "C:" + "\\" + "Users" + "\\"
        self.assertNotIn(forbidden_home, text)
        self.assertNotIn(forbidden_users, text)
        self.assertNotIn(forbidden_win_users, text)

    def test_app_data_problem_text_clean_ascii_and_zero_pii(self) -> None:
        raw = APP_DATA_TXT.read_bytes()
        text = raw.decode("ascii")
        lines = text.splitlines()
        self.assertLessEqual(len(lines), 24)
        self.assertLessEqual(max(len(line) for line in lines), 76)
        self.assertTrue(all(ch == "\n" or ch.isprintable() for ch in text))
        self.assertIn("What to do:", text)
        self.assertIn("WCOS-DATA: ERROR", text)

        forbidden_home = "/" + "home" + "/"
        forbidden_users = "/" + "Users" + "/"
        forbidden_win_users = "C:" + "\\" + "Users" + "\\"
        self.assertNotIn(forbidden_home, text)
        self.assertNotIn(forbidden_users, text)
        self.assertNotIn(forbidden_win_users, text)
        self.assertNotIn("http://", text)
        self.assertNotIn("https://", text)
        self.assertIsNone(re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text))
        self.assertIsNone(re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text))

    def test_wayland_protocol_xmls_upstream_notices_and_allowlist_alignment(self) -> None:
        xml_files = sorted(PROTOCOLS_DIR.glob("*.xml"))
        self.assertEqual(
            {p.name for p in xml_files},
            set(EXPECTED_PROTOCOLS.keys()),
            "Unexpected set of protocol XML files",
        )

        allowlist_text = ALLOWLIST_MD.read_text(encoding="utf-8")
        allowed_match = re.search(r"- \*\*Allowed:\*\*\s*(.+)", allowlist_text)
        self.assertIsNotNone(allowed_match, "LICENSE_ALLOWLIST.md missing Allowed policy line")
        allowed_line = allowed_match.group(1)
        self.assertIn("MIT", allowed_line, "MIT must be listed in LICENSE_ALLOWLIST.md Allowed policy")

        forbidden_home = "/" + "home" + "/"
        forbidden_users = "/" + "Users" + "/"

        for xml_path in xml_files:
            text = xml_path.read_text(encoding="utf-8")
            self.assertNotIn(
                "SPDX-License-Identifier: MPL-2.0",
                text,
                f"Upstream protocol XML must not be relicensed as MPL-2.0: {xml_path.name}",
            )
            self.assertNotIn(forbidden_home, text)
            self.assertNotIn(forbidden_users, text)

            root = ET.fromstring(text)
            self.assertEqual(root.tag, "protocol")
            self.assertEqual(root.attrib.get("name"), EXPECTED_PROTOCOLS[xml_path.name])

            copyright_el = root.find("copyright")
            self.assertIsNotNone(copyright_el, f"{xml_path.name} missing <copyright> element")
            notice = copyright_el.text or ""
            self.assertIn("Copyright", notice)
            self.assertIn("Permission to use, copy, modify, distribute, and sell", notice)
            self.assertIn("without fee", notice)

        self.assertEqual(
            (REPO_ROOT / "shell/native/src/json.rs").read_bytes(),
            (REPO_ROOT / "security/rust-verifier/src/json.rs").read_bytes(),
            "json.rs files must remain byte-identical",
        )
        suite_text = (REPO_ROOT / "testing/smoke/suite.toml").read_text(encoding="utf-8")
        self.assertNotIn("PYTHONPATH=", suite_text)


if __name__ == "__main__":
    unittest.main()
