#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for wcos-app-display.tmpfiles.conf and kernel shell test harnesses.

Covers:
  - kernel/systemd-image/desktop/wcos-app-display.tmpfiles.conf
    (DN-0003 non-root wcos-user:wcos-app ownership, setgid 2710, zero world perms, /run path)
  - kernel/boot/tests/test-*.sh (6 harnesses)
  - kernel/preview/tests/test_package_vm_preview.sh
  - kernel/minipc/tests/test-run-wcos.sh
  - kernel/systemd-image/tests/test_nonroot_prebuilt.sh
    (bash -n / sh -n syntax, SPDX MPL-2.0, strict shell flags, fail-closed verdicts,
     mktemp cleanup traps, and zero-network invariants).
"""

from __future__ import annotations

import ast
import re
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
TMPFILES_CONF = REPO_ROOT / "kernel" / "systemd-image" / "desktop" / "wcos-app-display.tmpfiles.conf"
BOOT_TESTS_DIR = REPO_ROOT / "kernel" / "boot" / "tests"
EXTRA_HARNESSES = [
    REPO_ROOT / "kernel" / "preview" / "tests" / "test_package_vm_preview.sh",
    REPO_ROOT / "kernel" / "minipc" / "tests" / "test-run-wcos.sh",
    REPO_ROOT / "kernel" / "systemd-image" / "tests" / "test_nonroot_prebuilt.sh",
]

FORBIDDEN_NET_MODULES = {
    "aiohttp",
    "ftplib",
    "http",
    "httplib",
    "httpx",
    "imaplib",
    "poplib",
    "requests",
    "smtplib",
    "socket",
    "ssl",
    "telnetlib",
    "urllib",
    "urllib3",
    "xmlrpc",
}


class TestDisplayTmpfilesAndShellHarnessesContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.boot_harnesses = sorted(BOOT_TESTS_DIR.glob("test-*.sh"))
        cls.all_harnesses = cls.boot_harnesses + EXTRA_HARNESSES

    def test_display_tmpfiles_nonroot_and_mode_invariants(self) -> None:
        """Verify wcos-app-display.tmpfiles.conf enforces DN-0003 non-root 2710 /run directory."""
        text = TMPFILES_CONF.read_text(encoding="utf-8")
        self.assertIn("DN-0003", text)
        entries = [
            ln.strip()
            for ln in text.splitlines()
            if ln.strip() and not ln.lstrip().startswith("#")
        ]
        self.assertEqual(len(entries), 1, f"Expected 1 tmpfiles directive, got: {entries}")
        parts = entries[0].split()
        self.assertEqual(len(parts), 6, f"Unexpected tmpfiles entry format: {parts}")
        kind, path, mode_str, user, group, age = parts
        self.assertEqual(kind, "d")
        self.assertEqual(path, "/run/wcos-app-display")
        self.assertTrue(path.startswith("/run/") and ".." not in path)
        self.assertEqual(user, "wcos-user")
        self.assertEqual(group, "wcos-app")
        self.assertNotEqual(user, "root")
        self.assertNotEqual(group, "root")
        self.assertEqual(age, "-")

        self.assertRegex(mode_str, r"^[0-7]{4}$")
        mode = int(mode_str, 8)
        self.assertEqual(mode, 0o2710)
        self.assertNotEqual(mode & 0o2000, 0, "Directory must be setgid so socket inherits wcos-app")
        self.assertEqual((mode >> 6) & 7, 0o7, "Owner wcos-user must have rwx")
        self.assertEqual((mode >> 3) & 7, 0o1, "Group wcos-app must have traverse-only (--x)")
        self.assertEqual(mode & 0o7, 0, "World permissions must be 0 (no world-writable/readable/exec)")

    def test_all_shell_harnesses_syntax_spdx_and_strict_flags(self) -> None:
        """Verify all 9 shell test harnesses pass bash -n/sh -n, carry MPL-2.0, and set strict flags."""
        self.assertGreaterEqual(len(self.boot_harnesses), 6)
        self.assertEqual(len(self.all_harnesses), len(self.boot_harnesses) + 3)

        for script in self.all_harnesses:
            self.assertTrue(script.is_file(), f"Missing harness: {script}")
            text = script.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text, f"Missing SPDX in {script.name}")
            first_line = text.splitlines()[0].strip()
            if "bash" in first_line:
                cmd = ["bash", "-n", str(script)]
                self.assertRegex(text, r"(?m)^set -[eu]*uo pipefail$", f"Missing pipefail in {script.name}")
            else:
                cmd = ["sh", "-n", str(script)]
                self.assertRegex(text, r"(?m)^set -[eu]*u$", f"Missing set -u in {script.name}")
            res = subprocess.run(cmd, capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, f"{' '.join(cmd)} failed: {res.stderr}")

    def test_shell_harnesses_fail_closed_verdicts_and_temp_cleanup(self) -> None:
        """Verify every harness fails closed on errors and cleans up any mktemp directory on EXIT."""
        fail_closed_re = re.compile(
            r'\[\s*"\$(?:fail|failn|F|FAIL)"\s*-eq\s*0\s*\]|exit\s+1\b|\bexit\s+"\$?(?:fail|F|rc)"'
        )
        for script in self.all_harnesses:
            text = script.read_text(encoding="utf-8")
            self.assertRegex(
                text,
                fail_closed_re,
                f"No fail-closed exit verdict found in {script.name}",
            )
            if "mktemp -d" in text:
                self.assertRegex(
                    text,
                    r"trap\s+.*EXIT",
                    f"Harness {script.name} uses mktemp -d without an EXIT cleanup trap",
                )

    def test_shell_harnesses_zero_network_invariants(self) -> None:
        """Verify zero network tools or outbound URLs appear in non-comment lines of all 9 harnesses."""
        cmd_re = re.compile(r"\b(?:curl|wget|ncat|ssh|scp|apt-get)\b")
        url_re = re.compile(r"https?://[^\s\x27\x22\)]+")
        allowed_advisory = "https://github.com/systemd/systemd/security/advisories/$ghsa"
        for script in self.all_harnesses:
            code = "\n".join(
                ln for ln in script.read_text(encoding="utf-8").splitlines()
                if not ln.lstrip().startswith("#")
            )
            match = cmd_re.search(code)
            self.assertIsNone(match, f"Unexpected network tool in {script.name}: {match}")
            urls = url_re.findall(code)
            if script.name == "test_package_vm_preview.sh":
                unexpected = [u for u in urls if u != allowed_advisory]
            else:
                unexpected = urls
            self.assertEqual(unexpected, [], f"Unexpected URLs in {script.name}: {unexpected}")

    def test_zero_network_ast_on_this_module(self) -> None:
        """Static AST check confirming this test module imports no network libraries."""
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=__file__)
        found: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top in FORBIDDEN_NET_MODULES:
                        found.add(top)
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                if top in FORBIDDEN_NET_MODULES:
                    found.add(top)
        self.assertEqual(found, set(), f"Forbidden network imports found: {sorted(found)}")


if __name__ == "__main__":
    unittest.main()
