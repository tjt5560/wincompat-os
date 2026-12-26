#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline parity contract for shell/native/build.rs, shell docs, and shell/session assets."""

from __future__ import annotations

import configparser
import os
import re
import shutil
import subprocess
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

BUILD_RS = "shell/native/build.rs"
MD_DOCS = (
    "shell/native/README.md",
    "shell/native/THIRD_PARTY_NOTICES.md",
    "shell/M1_SPEC.md",
)
SESSION_SCRIPT = "shell/session/wcos-desktop-session"
DESKTOP_FILES = (
    "shell/session/applications/org.wcos.Explorer.desktop",
    "shell/session/applications/org.wcos.SystemCheck.desktop",
    "shell/session/applications/wcos-explorer.desktop",
)
LABWC_XMLS = (
    "shell/session/labwc/menu.xml",
    "shell/session/labwc/rc.xml",
)

ALL_TARGETS = (BUILD_RS, *MD_DOCS, SESSION_SCRIPT, *DESKTOP_FILES, *LABWC_XMLS)
FORBIDDEN_BUILD_RS_TOKENS = ("std::env", "std::fs", "std::process", "std::net", "unsafe", "reqwest", "curl")
FORBIDDEN_SESSION_NET_RE = re.compile(r"\b(curl|wget|nc|ncat|ssh|scp|http://|https://)\b")


class BuildRsDocsAndSessionLabwcApplicationsParityTest(unittest.TestCase):
    """Lock SPDX, modes, build.rs/shell/XML/.desktop validity, and zero-network/PII invariants."""

    def test_spdx_modes_and_zero_host_paths(self) -> None:
        raw_ls = subprocess.check_output(
            ["git", "ls-files", "-s", *ALL_TARGETS],
            cwd=REPO_ROOT,
            text=True,
        )
        modes = {}
        for line in raw_ls.splitlines():
            meta, rel = line.split("\t", 1)
            modes[rel] = meta.split()[0]

        self.assertEqual(set(modes.keys()), set(ALL_TARGETS))

        forbidden_home = re.compile(r"/" + r"home/[A-Za-z0-9._-]+")
        forbidden_users = re.compile(r"/" + r"Users/[A-Za-z0-9._-]+")
        forbidden_win = re.compile(r"C:" + r"\\Users\\(?!me\b)[A-Za-z][A-Za-z0-9._-]*")

        for rel in ALL_TARGETS:
            path = REPO_ROOT / rel
            text = path.read_text(encoding="utf-8")
            lines = text.splitlines()
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(lines[:5]), f"{rel} missing SPDX")

            if rel == SESSION_SCRIPT:
                self.assertTrue(lines and lines[0].startswith("#!"), f"{rel} missing shebang")
                self.assertEqual(modes[rel], "100755", f"{rel} must be 100755")
                self.assertTrue(os.access(path, os.X_OK), f"{rel} not executable on disk")
            else:
                self.assertEqual(modes[rel], "100644", f"{rel} must be 100644")

            if rel in MD_DOCS:
                self.assertTrue(
                    any(line.startswith("# ") for line in lines[:5]),
                    f"{rel} must have a top-level Markdown heading in the first 5 lines",
                )

            for pat in (forbidden_home, forbidden_users, forbidden_win):
                self.assertIsNone(pat.search(text), f"{rel} leaks host/personal path")

    def test_build_rs_hygiene_and_session_script_syntax(self) -> None:
        build_rs_path = REPO_ROOT / BUILD_RS
        build_rs_text = build_rs_path.read_text(encoding="utf-8")
        self.assertIn("cargo:rustc-link-lib=dylib=gtk4-layer-shell", build_rs_text)
        for tok in FORBIDDEN_BUILD_RS_TOKENS:
            self.assertNotIn(tok, build_rs_text, f"{BUILD_RS} contains forbidden token {tok}")

        rustfmt = shutil.which("rustfmt")
        if rustfmt:
            fmt = subprocess.run(
                [rustfmt, "--edition", "2021", "--check", str(build_rs_path)],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(fmt.returncode, 0, f"rustfmt --check failed: {fmt.stdout}\n{fmt.stderr}")

        session_path = REPO_ROOT / SESSION_SCRIPT
        session_text = session_path.read_text(encoding="utf-8")
        self.assertIsNone(FORBIDDEN_SESSION_NET_RE.search(session_text), "session script must stay offline")
        for shell_bin in ("sh", "bash"):
            chk = subprocess.run(
                [shell_bin, "-n", str(session_path)],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(chk.returncode, 0, f"{shell_bin} -n failed: {chk.stderr}")

    def test_desktop_entries_labwc_xml_and_json_rs_parity(self) -> None:
        for rel in DESKTOP_FILES:
            text = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertIsNone(FORBIDDEN_SESSION_NET_RE.search(text), f"{rel} must not contain network URLs/tools")
            parser = configparser.ConfigParser(interpolation=None)
            parser.read_string(text)
            self.assertIn("Desktop Entry", parser, f"{rel} missing [Desktop Entry]")
            entry = parser["Desktop Entry"]
            self.assertEqual(entry.get("Type"), "Application", f"{rel} must be Type=Application")
            self.assertTrue(entry.get("Name", "").strip(), f"{rel} missing Name")
            self.assertTrue(entry.get("Exec", "").strip(), f"{rel} missing Exec")

        for rel in LABWC_XMLS:
            text = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertIsNone(FORBIDDEN_SESSION_NET_RE.search(text), f"{rel} must not contain network URLs/tools")
            root = ET.fromstring(text)
            self.assertTrue(root.tag, f"{rel} parsed empty root")

        self.assertEqual(
            (REPO_ROOT / "shell/native/src/json.rs").read_bytes(),
            (REPO_ROOT / "security/rust-verifier/src/json.rs").read_bytes(),
            "json.rs files diverged",
        )
        suite_text = (REPO_ROOT / "testing/smoke/suite.toml").read_text(encoding="utf-8")
        self.assertNotIn("PYTHONPATH=", suite_text)


if __name__ == "__main__":
    unittest.main()
