#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Phase 6 parity test for shell/native/{README.md,THIRD_PARTY_NOTICES.md},
shell/session/README.md, and shell/spike/{README.md,RESULTS.md,TOPLEVELS.md}
against shell/native/Cargo.toml, shell/native/src/*.rs, shell/session/, and shell/spike/.

Zero network access, no QEMU, <1 s.
"""

from __future__ import annotations

import ast
import hashlib
import os
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SHELL_DIR = REPO_ROOT / "shell"
SHELL_NATIVE = SHELL_DIR / "native"
SHELL_SRC = SHELL_NATIVE / "src"
SHELL_SESSION = SHELL_DIR / "session"
SHELL_SPIKE = SHELL_DIR / "spike"

DOC_NATIVE_README = SHELL_NATIVE / "README.md"
DOC_NOTICES = SHELL_NATIVE / "THIRD_PARTY_NOTICES.md"
DOC_SESSION_README = SHELL_SESSION / "README.md"
DOC_SPIKE_README = SHELL_SPIKE / "README.md"
DOC_SPIKE_RESULTS = SHELL_SPIKE / "RESULTS.md"
DOC_SPIKE_TOPLEVELS = SHELL_SPIKE / "TOPLEVELS.md"

NETWORK_MODULES = frozenset(
    {
        "aiohttp",
        "ftplib",
        "http",
        "httpx",
        "requests",
        "smtplib",
        "socket",
        "ssl",
        "urllib",
    }
)

MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


class TestShellReadmesNoticesAndSpikeParity(unittest.TestCase):
    def test_shell_native_readme_and_src_parity(self) -> None:
        self.assertTrue(DOC_NATIVE_README.is_file(), "missing shell/native/README.md")
        readme = DOC_NATIVE_README.read_text(encoding="utf-8")

        # Every file listed in the README table must exist under shell/native/.
        table_files = re.findall(r"^\|\s*((?:src|tests)/[^\s|]+)\s*\|", readme, re.MULTILINE)
        self.assertGreaterEqual(len(table_files), 12, "expected src/tests table in shell/native/README.md")
        for rel in table_files:
            self.assertTrue(
                (SHELL_NATIVE / rel).is_file(),
                f"shell/native/README.md references missing file: {rel}",
            )

        cargo = (SHELL_NATIVE / "Cargo.toml").read_text(encoding="utf-8")
        for expected in (
            'name = "wcos-shell"',
            'rust-version = "1.85"',
            'license = "MPL-2.0"',
            "publish = false",
        ):
            self.assertIn(expected, cargo, f"Cargo.toml missing: {expected}")

        main_rs = (SHELL_SRC / "main.rs").read_text(encoding="utf-8")
        ready_rs = (SHELL_SRC / "ready.rs").read_text(encoding="utf-8")
        combined = main_rs + "\n" + ready_rs
        for token in (
            "WCOS-SHELL-READY",
            "WCOS-SHELL-START-OPEN",
            "WCOS-SHELL-CLOSE-ITEM",
            "WCOS-SHELL-THEME",
            "--toggle-start",
            "WCOS_SHELL_EDGE",
            "WCOS_SHELL_TIME",
        ):
            self.assertIn(token, combined, f"documented token missing from main.rs/ready.rs: {token}")

        address_rs = (SHELL_SRC / "address.rs").read_text(encoding="utf-8")
        for token in ("WINEPREFIX", "dosdevices", "drive_c"):
            self.assertIn(token, address_rs, f"documented address-bar token missing in address.rs: {token}")

    def test_third_party_notices_and_cargo_lock_parity(self) -> None:
        self.assertTrue(DOC_NOTICES.is_file(), "missing shell/native/THIRD_PARTY_NOTICES.md")
        notices = DOC_NOTICES.read_text(encoding="utf-8")

        for expected in (
            "docs/LICENSE_ALLOWLIST.md",
            "## futures-channel 0.3.34: BSD-2-Clause file",
            "## gtk4-layer-shell 0.7.1 and gtk4-layer-shell-sys 0.5.2: MIT",
            "## gl 0.14.0, gl_generator 0.14.0 and khronos_api 3.1.0: Apache-2.0",
        ):
            self.assertIn(expected, notices, f"THIRD_PARTY_NOTICES.md missing: {expected}")

        cargo = (SHELL_NATIVE / "Cargo.toml").read_text(encoding="utf-8")
        self.assertIn('gtk4-layer-shell = "=0.7.1"', cargo)

        lock_path = SHELL_NATIVE / "Cargo.lock"
        self.assertTrue(lock_path.is_file(), "missing shell/native/Cargo.lock")
        lock = lock_path.read_text(encoding="utf-8")
        for name, ver in (
            ("futures-channel", "0.3.34"),
            ("gtk4-layer-shell", "0.7.1"),
            ("gtk4-layer-shell-sys", "0.5.2"),
        ):
            self.assertRegex(
                lock,
                rf'name = "{re.escape(name)}"\s+version = "{re.escape(ver)}"',
                f"Cargo.lock missing {name} {ver} documented in THIRD_PARTY_NOTICES.md",
            )

    def test_shell_session_readme_and_files_parity(self) -> None:
        self.assertTrue(DOC_SESSION_README.is_file(), "missing shell/session/README.md")
        readme = DOC_SESSION_README.read_text(encoding="utf-8")
        for expected in (
            "wcos-desktop-session",
            "labwc/rc.xml",
            "labwc/menu.xml",
            "applications/wcos-explorer.desktop",
            "tests/test_session.py",
            "wcos-shell --toggle-start",
            "/usr/bin/wcos-explorer",
        ):
            self.assertIn(expected, readme, f"shell/session/README.md missing: {expected}")

        session_script = SHELL_SESSION / "wcos-desktop-session"
        self.assertTrue(session_script.is_file(), "missing shell/session/wcos-desktop-session")
        self.assertTrue(
            bool(os.stat(session_script).st_mode & 0o111),
            "wcos-desktop-session must be executable",
        )
        script_text = session_script.read_text(encoding="utf-8")
        for expected in (
            "SPDX-License-Identifier: MPL-2.0",
            "/usr/libexec/wcos/wcos-shell",
            "/usr/libexec/wcos/wcos-app-display",
            "MAX_CRASHES=3",
            "WINDOW=60",
            "unset DISPLAY XAUTHORITY",
            "sleep 1",
        ):
            self.assertIn(expected, script_text, f"wcos-desktop-session missing: {expected}")

        rc_xml = (SHELL_SESSION / "labwc" / "rc.xml").read_text(encoding="utf-8")
        self.assertTrue((SHELL_SESSION / "labwc" / "menu.xml").is_file())
        self.assertIn('env -u DISPLAY /usr/libexec/wcos/wcos-shell --toggle-start', rc_xml)
        self.assertIn('env -u DISPLAY /usr/bin/wcos-explorer', rc_xml)
        # Keyboard section must not enable labwc's built-in <default/> keybinds.
        kb_match = re.search(r"<keyboard>(.*?)</keyboard>", rc_xml, re.DOTALL)
        self.assertIsNotNone(kb_match, "<keyboard> section missing in labwc/rc.xml")
        kb_no_comments = re.sub(r"<!--.*?-->", "", kb_match.group(1), flags=re.DOTALL)
        self.assertNotIn("<default/>", kb_no_comments, "labwc/rc.xml keyboard must not include <default/>")

        desktop_entry = (SHELL_SESSION / "applications" / "wcos-explorer.desktop").read_text(encoding="utf-8")
        for expected in (
            "Type=Application",
            "Exec=/usr/bin/wcos-explorer %f",
            "Terminal=false",
        ):
            self.assertIn(expected, desktop_entry, f"wcos-explorer.desktop missing: {expected}")

        self.assertTrue((SHELL_SESSION / "tests" / "test_session.py").is_file())

    def test_spike_readmes_results_and_toplevels_parity(self) -> None:
        for doc in (DOC_SPIKE_README, DOC_SPIKE_RESULTS, DOC_SPIKE_TOPLEVELS, SHELL_SPIKE / "RUBRIC.md"):
            self.assertTrue(doc.is_file(), f"missing spike doc: {doc}")

        for subdir in ("gtk", "qt", "toplevels", "harness", "tests"):
            self.assertTrue((SHELL_SPIKE / subdir).is_dir(), f"missing spike dir: {subdir}")
        self.assertTrue((SHELL_SPIKE / "tests" / "test_spike_harness.py").is_file())
        self.assertTrue((SHELL_SPIKE / "tests" / "test_toplevels.py").is_file())

        results = DOC_SPIKE_RESULTS.read_text(encoding="utf-8")
        for expected in (
            "**Status: FINISHED.**",
            "final-20261222",
            "Recommendation from the scores: **GTK 4**",
            "iced fails gate G4",
            "**accepted** ADR-0003 with GTK 4",
        ):
            self.assertIn(expected, results, f"shell/spike/RESULTS.md missing: {expected}")

        # Verify protocol XML files and their exact SHA-256 digests recorded in TOPLEVELS.md.
        toplevels_doc = DOC_SPIKE_TOPLEVELS.read_text(encoding="utf-8")
        proto_dir = SHELL_SPIKE / "toplevels" / "protocols"
        xml_rows = re.findall(r"^\|\s*([^\s|]+\.xml)\s*\|[^|]+\|[^|]+\|\s*([0-9a-f]{64})\s*\|", toplevels_doc, re.MULTILINE)
        self.assertEqual(len(xml_rows), 2, "expected 2 pinned protocol XML rows in TOPLEVELS.md")
        for filename, expected_sha in xml_rows:
            xml_path = proto_dir / filename
            self.assertTrue(xml_path.is_file(), f"missing protocol XML: {xml_path}")
            actual_sha = hashlib.sha256(xml_path.read_bytes()).hexdigest()
            self.assertEqual(
                actual_sha,
                expected_sha,
                f"SHA-256 mismatch for {filename}: expected {expected_sha}, got {actual_sha}",
            )

        # Verify shell/native/Cargo.toml matches TOPLEVELS.md's Rust route.
        cargo = (SHELL_NATIVE / "Cargo.toml").read_text(encoding="utf-8")
        for expected in (
            'gdk4-wayland = { version = "=0.10.3", features = ["wayland_crate"] }',
            'wayland-client = "=0.31.15"',
            'wayland-protocols-wlr = { version = "=0.3.12", features = ["client"] }',
        ):
            self.assertIn(expected, cargo, f"Cargo.toml missing TOPLEVELS.md Rust dep: {expected}")

    def test_markdown_links_and_zero_network_static_checks(self) -> None:
        docs = (
            DOC_NATIVE_README,
            DOC_NOTICES,
            DOC_SESSION_README,
            DOC_SPIKE_README,
            DOC_SPIKE_RESULTS,
            DOC_SPIKE_TOPLEVELS,
        )
        for doc in docs:
            text = doc.read_text(encoding="utf-8")
            for target in MD_LINK_RE.findall(text):
                if target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                rel_path = target.split("#", 1)[0]
                if not rel_path:
                    continue
                resolved = (doc.parent / rel_path).resolve()
                self.assertTrue(
                    resolved.exists(),
                    f"broken relative link {target!r} in {doc.relative_to(REPO_ROOT)}",
                )

        # AST check: zero network module imports in this test.
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=__file__)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    self.assertNotIn(top, NETWORK_MODULES, f"network import forbidden: {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".", 1)[0]
                self.assertNotIn(top, NETWORK_MODULES, f"network import forbidden: {node.module}")

        # Session launcher performs zero network commands.
        session_text = (SHELL_SESSION / "wcos-desktop-session").read_text(encoding="utf-8")
        for forbidden_cmd in ("curl ", "wget ", "nc ", "ssh "):
            self.assertNotIn(forbidden_cmd, session_text, f"network command forbidden in wcos-desktop-session: {forbidden_cmd!r}")


if __name__ == "__main__":
    unittest.main()
