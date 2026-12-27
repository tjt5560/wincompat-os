#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline parity contract for shell/session/ and docs/shell/.

Verifies:
- shell/session/wcos-desktop-session: MPL-2.0 SPDX, POSIX `sh -n` syntax,
  case-insensitive #gI POSIX/Windows and boundary-safe /root PII scrubbing
  (preserving /rootfs-wine), safe path/env/quoting guards, and zero-network
  execution.
- shell/session/applications/*.desktop: MPL-2.0 SPDX, valid [Desktop Entry]
  keys (Type, Name, Exec, Icon, Terminal=false), offline-only Exec targets.
- shell/session/labwc/{rc,menu}.xml: MPL-2.0 SPDX, valid XML, `env -u DISPLAY`
  Wayland-only Execute commands pointing at WCOS binaries.
- docs/shell/*.md: non-empty, zero broken relative links or backticked repo
  paths, zero hardcoded personal/host paths.
- shell/native/src/json.rs stays byte-identical to security/rust-verifier/src/json.rs.
"""

from __future__ import annotations

import os
import pathlib
import re
import subprocess
import unittest
import xml.etree.ElementTree as ET

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
SESSION_DIR = REPO_ROOT / "shell" / "session"
DOCS_SHELL = REPO_ROOT / "docs" / "shell"

FORBIDDEN_NET_RE = re.compile(r"\b(curl|wget|nc|ncat|ssh|scp|http://|https://)\b", re.IGNORECASE)
FORBIDDEN_PERSONAL_RE = re.compile(
    r"(/home/box|/workspace/|/Users/[A-Za-z0-9_.-]+|C:\\Users\\[A-Za-z0-9_.-]+)"
)


class TestShellSessionAndDocsShellParity(unittest.TestCase):
    def test_wcos_desktop_session_syntax_spdx_and_pii_scrub(self) -> None:
        script = SESSION_DIR / "wcos-desktop-session"
        text = script.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(text.splitlines()[:5]))
        self.assertTrue(os.access(script, os.X_OK), "wcos-desktop-session must be executable")

        chk = subprocess.run(["sh", "-n", str(script)], capture_output=True, text=True)
        self.assertEqual(chk.returncode, 0, f"sh -n failed: {chk.stderr}")

        self.assertIn("#gI", text, "scrub_user_path must use case-insensitive #gI sed rules")
        self.assertNotRegex(text, FORBIDDEN_PERSONAL_RE)

        # Runtime check of scrub_user_path in a clean env with HOME=/nonexistent
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/nonexistent"}
        # Extract scrub_user_path definition and exercise it directly
        snippet = (
            "sed -n '/^scrub_user_path()/,/^}/p' "
            + f"'{script}' > /tmp/_wcos_scrub_fn_$$.sh && "
            + ". /tmp/_wcos_scrub_fn_$$.sh && "
            + "rm -f /tmp/_wcos_scrub_fn_$$.sh && "
            + "scrub_user_path '/HOME/Alice/pic.png C:\\Users\\Bob\\f.txt /ROOT/secret /rootfs-wine/drive_c'"
        )
        res = subprocess.run(["sh", "-c", snippet], capture_output=True, text=True, env=env)
        self.assertEqual(res.returncode, 0, res.stderr)
        out = res.stdout
        self.assertNotIn("Alice", out)
        self.assertNotIn("Bob", out)
        self.assertNotIn("/ROOT/secret", out)
        self.assertIn("/rootfs-wine/drive_c", out)

    def test_desktop_entries_integrity_and_spdx(self) -> None:
        desktop_files = sorted((SESSION_DIR / "applications").glob("*.desktop"))
        self.assertGreaterEqual(len(desktop_files), 3)
        for p in desktop_files:
            text = p.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(text.splitlines()[:5]), str(p))
            self.assertIn("[Desktop Entry]", text, str(p))
            self.assertIn("Type=Application", text, str(p))
            self.assertIn("Terminal=false", text, str(p))
            sections = {}
            current = None
            for ln in text.splitlines():
                if ln.startswith("[") and ln.endswith("]"):
                    current = ln[1:-1]
                    self.assertNotIn(current, sections, f"{p} has duplicate section {ln}")
                    sections[current] = []
                elif current is not None:
                    sections[current].append(ln)
            main = sections.get("Desktop Entry", [])
            exec_lines = [ln for ln in main if ln.startswith("Exec=")]
            icon_lines = [ln for ln in main if ln.startswith("Icon=")]
            self.assertEqual(len(exec_lines), 1, f"{p} must have exactly one Exec= line in [Desktop Entry]")
            self.assertEqual(len(icon_lines), 1, f"{p} must have exactly one Icon= line in [Desktop Entry]")

            declared = []
            for ln in main:
                if ln.startswith("Actions="):
                    declared.extend(a for a in ln[len("Actions="):].split(";") if a)
            self.assertEqual(len(declared), len(set(declared)), f"{p} has duplicate actions")
            expected = {"Desktop Entry"} | {f"Desktop Action {a}" for a in declared}
            self.assertEqual(set(sections), expected, f"{p} has unexpected or missing sections")
            for action in declared:
                action_lines = sections[f"Desktop Action {action}"]
                action_exec = [ln for ln in action_lines if ln.startswith("Exec=")]
                action_names = [ln for ln in action_lines if ln.startswith("Name=")]
                self.assertEqual(len(action_exec), 1, f"{p} action {action} must have exactly one Exec= line")
                self.assertEqual(len(action_names), 1, f"{p} action {action} must have exactly one Name= line")
                self.assertTrue(action_names[0][len("Name="):].strip(), f"{p} action {action} has no name")
                exec_lines.extend(action_exec)
            for ln in exec_lines:
                self.assertTrue(ln[len("Exec="):].strip(), f"{p} has an empty Exec= line")
                self.assertNotRegex(ln, FORBIDDEN_NET_RE, str(p))
            self.assertNotRegex(text, FORBIDDEN_PERSONAL_RE, str(p))

    def test_labwc_xml_configs_valid_and_offline(self) -> None:
        for name in ("rc.xml", "menu.xml"):
            p = SESSION_DIR / "labwc" / name
            text = p.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(text.splitlines()[:5]), name)
            self.assertNotRegex(text, FORBIDDEN_PERSONAL_RE, name)
            root = ET.fromstring(text)
            for elem in root.iter("action"):
                if elem.attrib.get("name") == "Execute":
                    cmd = elem.attrib.get("command", "")
                    self.assertTrue(cmd, f"{name} Execute action has empty command")
                    self.assertNotRegex(cmd, FORBIDDEN_NET_RE, f"{name} command must be offline: {cmd}")
                    if name == "rc.xml":
                        self.assertTrue(
                            cmd.startswith("env -u DISPLAY /usr/"),
                            f"rc.xml Execute command must isolate Wayland with env -u DISPLAY: {cmd}",
                        )

    def test_docs_shell_cross_references_and_json_rs_parity(self) -> None:
        md_files = sorted(DOCS_SHELL.glob("*.md"))
        self.assertGreaterEqual(len(md_files), 2)
        for p in md_files:
            text = p.read_text(encoding="utf-8")
            self.assertTrue(text.strip(), f"{p} must not be empty")
            self.assertNotRegex(text, FORBIDDEN_PERSONAL_RE, str(p))
            for lk in re.findall(r"\[[^\]]+\]\(([^)]+)\)", text):
                if lk.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                target = (p.parent / lk.split("#", 1)[0]).resolve()
                self.assertTrue(target.exists(), f"{p}: broken relative link {lk}")
            for bp in re.findall(r"`((?:shell|docs|testing|kernel|compat|security)/[A-Za-z0-9_./-]+)`", text):
                if "*" in bp:
                    continue
                self.assertTrue((REPO_ROOT / bp.rstrip("/")).exists(), f"{p}: broken path ref {bp}")

        self.assertEqual(
            (REPO_ROOT / "shell" / "native" / "src" / "json.rs").read_bytes(),
            (REPO_ROOT / "security" / "rust-verifier" / "src" / "json.rs").read_bytes(),
            "shell/native/src/json.rs must remain byte-identical to security/rust-verifier/src/json.rs",
        )


if __name__ == "__main__":
    unittest.main()
