#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline parity & hygiene contract for shell/spike/, shell/mockup/, and docs/design/."""

from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import sys
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

UPSTREAM_PROTOCOL_XMLS = {
    "shell/spike/toplevels/protocols/ext-foreign-toplevel-list-v1.xml",
    "shell/spike/toplevels/protocols/wlr-foreign-toplevel-management-unstable-v1.xml",
}
NON_COMMENT_TEXT_FILES = {
    "shell/spike/harness/manual_scores.json",
}
BINARY_EXTS = {".png", ".jpg", ".jpeg"}
FORBIDDEN_NET_MODULES = {
    "urllib",
    "urllib3",
    "requests",
    "httpx",
    "aiohttp",
    "socket",
    "ftplib",
    "smtplib",
    "poplib",
    "imaplib",
    "telnetlib",
    "xmlrpc",
}
FORBIDDEN_C_NET_HEADERS = (
    "<sys/socket.h>",
    "<netdb.h>",
    "<arpa/inet.h>",
    "<netinet/",
    "<curl/",
)
FORBIDDEN_WEB_CALLS = ("fetch(", "XMLHttpRequest", "WebSocket")


def _tracked_in_scope() -> list[tuple[str, str]]:
    out = subprocess.check_output(
        ["git", "ls-files", "-s", "shell/spike", "shell/mockup", "docs/design"],
        cwd=REPO_ROOT,
        text=True,
    )
    items: list[tuple[str, str]] = []
    for line in out.splitlines():
        if not line.strip():
            continue
        meta, rel = line.split("\t", 1)
        if "/target/" in f"/{rel}/":
            continue
        mode = meta.split()[0]
        items.append((mode, rel))
    return items


class ShellSpikeMockupAndDesignParityContractTest(unittest.TestCase):
    """Lock SPDX, modes, syntax, assets, and offline hygiene for spike, mockup, and design."""

    def test_spdx_shebang_modes_and_markdown_links(self) -> None:
        items = _tracked_in_scope()
        self.assertGreaterEqual(len(items), 37)

        for mode, rel in items:
            path = REPO_ROOT / rel
            ext = path.suffix.lower()
            if ext in BINARY_EXTS:
                continue

            text = path.read_text(encoding="utf-8")
            lines = text.splitlines()
            head = "\n".join(lines[:12])

            if rel in UPSTREAM_PROTOCOL_XMLS:
                self.assertIn("Copyright", text, f"{rel} missing upstream copyright notice")
            elif rel not in NON_COMMENT_TEXT_FILES:
                self.assertIn(
                    "SPDX-License-Identifier: MPL-2.0",
                    head,
                    f"{rel} missing MPL-2.0 SPDX header",
                )

            has_shebang = bool(lines and lines[0].startswith("#!"))
            if has_shebang:
                self.assertEqual(mode, "100755", f"{rel} has shebang but git mode is {mode}")
                self.assertTrue(os.access(path, os.X_OK), f"{rel} is not executable on disk")
            else:
                self.assertNotEqual(mode, "100755", f"{rel} is 100755 without a shebang")

            if ext == ".md":
                for match in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", text):
                    target = match.group(1).strip()
                    if target.startswith(("http://", "https://", "#", "mailto:")):
                        continue
                    rel_target = target.split("#", 1)[0]
                    if not rel_target:
                        continue
                    resolved = (path.parent / rel_target).resolve()
                    self.assertTrue(
                        resolved.exists(),
                        f"{rel} has broken relative markdown link: {target}",
                    )

    def test_syntax_assets_and_zero_outbound_network_or_host_leaks(self) -> None:
        items = _tracked_in_scope()
        py_files: list[str] = []
        forbidden_home = "/" + "home" + "/" + "box"
        forbidden_users = "/" + "Users" + "/"

        for _, rel in items:
            path = REPO_ROOT / rel
            ext = path.suffix.lower()

            if ext == ".png":
                raw = path.read_bytes()
                self.assertTrue(raw.startswith(b"\x89PNG\r\n\x1a\n"), f"invalid PNG: {rel}")
                w = int.from_bytes(raw[16:20], "big")
                h = int.from_bytes(raw[20:24], "big")
                self.assertEqual((w, h), (1366, 768), f"unexpected baseline PNG size: {rel}")
                continue

            if ext in {".jpg", ".jpeg"}:
                raw = path.read_bytes()
                self.assertTrue(raw.startswith(b"\xff\xd8"), f"invalid JPEG: {rel}")
                self.assertNotIn(b"Exif\x00\x00", raw, f"EXIF metadata in {rel}")
                self.assertNotIn(b"http://ns.adobe.com/xap/", raw, f"XMP metadata in {rel}")
                continue

            text = path.read_text(encoding="utf-8")

            if ext == ".json":
                parsed = json.loads(text)
                self.assertIsInstance(parsed, dict, f"{rel} must parse to a JSON object")
            elif ext in {".xml", ".qrc"}:
                ET.fromstring(text)
            elif ext == ".py":
                py_files.append(str(path))
                tree = ast.parse(text, filename=rel)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            top = alias.name.split(".")[0]
                            self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"{rel} imports {alias.name}")
                            if top == "http":
                                self.assertEqual(
                                    rel,
                                    "shell/mockup/screenshot.py",
                                    f"unexpected http import in {rel}",
                                )
                                self.assertEqual(alias.name, "http.server")
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        top = node.module.split(".")[0]
                        self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"{rel} imports from {node.module}")
                        self.assertNotEqual(top, "http", f"unexpected http from-import in {rel}")
                if rel == "shell/mockup/screenshot.py":
                    self.assertIn('("127.0.0.1", 0)', text)
            elif ext in {".c", ".cpp", ".h"}:
                for hdr in FORBIDDEN_C_NET_HEADERS:
                    self.assertNotIn(hdr, text, f"{rel} includes network header {hdr}")
            elif ext in {".js", ".html", ".css", ".qml"}:
                for call in FORBIDDEN_WEB_CALLS:
                    self.assertNotIn(call, text, f"{rel} contains forbidden web call {call}")

            self.assertNotIn(forbidden_home, text, f"{rel} leaks host workspace path")
            self.assertNotIn(forbidden_users, text, f"{rel} leaks macOS user path")

        self.assertGreaterEqual(len(py_files), 6)
        proc = subprocess.run(
            [sys.executable, "-W", "error::SyntaxWarning", "-m", "py_compile", *py_files],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"py_compile failed: {proc.stderr}")

    def test_shell_quiet_json_rs_and_suite_pythonpath_hygiene(self) -> None:
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        env["HOME"] = "/nonexistent"
        proc = subprocess.run(
            [sys.executable, "testing/smoke/shell_quiet.py", "--scan-only"],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"shell_quiet failed: {proc.stdout}\n{proc.stderr}")
        self.assertIn("SHELL-QUIET-TEXT: PASS", proc.stdout)

        shell_json = (REPO_ROOT / "shell/native/src/json.rs").read_bytes()
        sec_json = (REPO_ROOT / "security/rust-verifier/src/json.rs").read_bytes()
        self.assertEqual(shell_json, sec_json, "json.rs files diverged")

        suite_text = (REPO_ROOT / "testing/smoke/suite.toml").read_text(encoding="utf-8")
        self.assertNotIn("PYTHONPATH=", suite_text)


if __name__ == "__main__":
    unittest.main()
