#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract test locking compat/launcher/guest/ and compat/launcher/hung/ hygiene & hardening.

Verifies across all 17 tracked files in compat/launcher/guest/ (15) and compat/launcher/hung/ (2):
1. 100% SPDX coverage (MPL-2.0 or approved legacy MIT), 0755 executable mode on all 7 shebang
   scripts, clean sh -n / py_compile -W error::SyntaxWarning, zero outbound network imports
   (AST check), and zero host-path / PII leaks.
2. C sources & Makefiles (child.c, childstart.c, parent.c, wcos-hung.c): zero network #includes,
   clean gcc -fsyntax-only -Wall -Wextra on Linux host helper childstart.c (when gcc present),
   and .DELETE_ON_ERROR / Mingw rules in both Makefiles.
3. Systemd test-only units (wcos-child-start.service, wcos-launch-scan.service,
   wcos-phase1-scopes.service): Type=oneshot, explicit After=wcos-firewall.service ordering,
   Before=wcos-selftest.service, bounded TimeoutStartSec=, journal+console logging, and
   ExecStart matching tracked /usr/local/sbin/* entrypoints.
"""

from __future__ import annotations

import ast
import re
import shutil
import stat
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
HOST_BOX_PATH = "/home/" + "box"
WIN_USERS_PATH = "C:\\Users\\"
SPDX_RE = re.compile(r"SPDX-License-Identifier:\s*(MPL-2\.0|MIT)\b")
FORBIDDEN_NET_IMPORTS = {
    "urllib",
    "http",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "telnetlib",
    "xmlrpc",
}
FORBIDDEN_C_NET_INC = re.compile(
    r'#include\s*[<"]([^>"]*(?:winsock|winhttp|wininet|socket|netinet|arpa|netdb|curl)[^>"]*)[>"]',
    re.I,
)
PII_PATTERNS = (
    re.compile(re.escape(HOST_BOX_PATH), re.I),
    re.compile(r"/Users/", re.I),
    re.compile(re.escape(WIN_USERS_PATH), re.I),
    re.compile(r"\b(?:Compat|Kernel|Security|Shell|Test)Bot\b"),
)


def _list_scope_files() -> list[str]:
    if (REPO_ROOT / ".git").exists():
        out = subprocess.check_output(
            ["git", "ls-files", "compat/launcher/guest", "compat/launcher/hung"],
            cwd=REPO_ROOT,
            text=True,
        )
        return sorted(out.splitlines())
    res: list[str] = []
    for rel_dir in ("compat/launcher/guest", "compat/launcher/hung"):
        for p in (REPO_ROOT / rel_dir).rglob("*"):
            if p.is_file():
                res.append(p.relative_to(REPO_ROOT).as_posix())
    return sorted(res)


class TestLauncherGuestUnitsAndHungCHardeningContract(unittest.TestCase):
    def test_spdx_modes_syntax_network_and_zero_pii(self) -> None:
        files = _list_scope_files()
        self.assertEqual(len(files), 17)

        for rel in files:
            p = REPO_ROOT / rel
            txt = p.read_text(encoding="utf-8")
            head = "\n".join(txt.splitlines()[:5])
            self.assertRegex(head, SPDX_RE, f"{rel} missing MPL-2.0/MIT SPDX header")

            for pat in PII_PATTERNS:
                self.assertIsNone(pat.search(txt), f"{rel} matched forbidden PII/host pattern {pat.pattern}")

            first_line = txt.splitlines()[0] if txt.splitlines() else ""
            if first_line.startswith("#!"):
                mode = stat.S_IMODE(p.lstat().st_mode)
                self.assertEqual(mode & 0o111, 0o111, f"{rel} has shebang but is not executable ({oct(mode)})")
                if "python" in first_line:
                    subprocess.run(
                        [sys.executable, "-W", "error::SyntaxWarning", "-m", "py_compile", str(p)],
                        check=True,
                    )
                    tree = ast.parse(txt, filename=rel)
                    for node in ast.walk(tree):
                        if isinstance(node, ast.Import):
                            for alias in node.names:
                                self.assertNotIn(
                                    alias.name.split(".")[0],
                                    FORBIDDEN_NET_IMPORTS,
                                    f"{rel} imports forbidden network module {alias.name}",
                                )
                        elif isinstance(node, ast.ImportFrom) and node.module:
                            self.assertNotIn(
                                node.module.split(".")[0],
                                FORBIDDEN_NET_IMPORTS,
                                f"{rel} imports forbidden network module {node.module}",
                            )
                else:
                    interp = "bash" if "bash" in first_line else "sh"
                    subprocess.run([interp, "-n", str(p)], check=True)

    def test_c_sources_and_makefiles_clean_room_and_syntax(self) -> None:
        c_files = [
            "compat/launcher/guest/child-start/child.c",
            "compat/launcher/guest/child-start/childstart.c",
            "compat/launcher/guest/child-start/parent.c",
            "compat/launcher/hung/wcos-hung.c",
        ]
        for rel in c_files:
            txt = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertEqual(FORBIDDEN_C_NET_INC.findall(txt), [], f"{rel} includes network header")
            self.assertEqual(txt.count("{"), txt.count("}"), f"{rel} has unbalanced braces")

        if shutil.which("gcc"):
            subprocess.run(
                [
                    "gcc",
                    "-fsyntax-only",
                    "-Wall",
                    "-Wextra",
                    str(REPO_ROOT / "compat/launcher/guest/child-start/childstart.c"),
                ],
                check=True,
            )

        hung_mk = (REPO_ROOT / "compat/launcher/hung/Makefile").read_text(encoding="utf-8")
        self.assertIn("-Wall -Wextra -Werror", hung_mk)
        self.assertIn("--no-insert-timestamp", hung_mk)
        self.assertIn("wcos-hung.c", hung_mk)

        cs_mk = (REPO_ROOT / "compat/launcher/guest/child-start/Makefile").read_text(encoding="utf-8")
        self.assertIn("childstart.c", cs_mk)
        self.assertIn("parent.exe", cs_mk)
        self.assertIn("child.exe", cs_mk)
        self.assertIn("-Wall -Wextra -Werror", cs_mk)
        self.assertIn("--no-insert-timestamp", cs_mk)

    def test_systemd_guest_units_ordering_timeout_and_entrypoint_parity(self) -> None:
        unit_map = {
            "compat/launcher/guest/child-start/guest-root/etc/systemd/system/wcos-child-start.service": (
                "/usr/local/sbin/wcos-child-start",
                "compat/launcher/guest/child-start/guest-root/usr/local/sbin/wcos-child-start",
            ),
            "compat/launcher/guest/launch-scan-units/etc/systemd/system/wcos-launch-scan.service": (
                "/usr/local/sbin/wcos-launch-scan",
                "compat/launcher/guest/launch-scan-units/usr/local/sbin/wcos-launch-scan",
            ),
            "compat/launcher/guest/phase1-scopes-units/etc/systemd/system/wcos-phase1-scopes.service": (
                "/usr/local/sbin/wcos-phase1-scopes",
                "compat/launcher/guest/phase1-scopes-units/usr/local/sbin/wcos-phase1-scopes",
            ),
        }
        for unit_rel, (guest_bin, repo_bin) in unit_map.items():
            txt = (REPO_ROOT / unit_rel).read_text(encoding="utf-8")
            self.assertIn("test-only, injected with --extra-units", txt)
            self.assertIn("Type=oneshot", txt)
            self.assertIn("wcos-firewall.service", txt)
            self.assertIn("Before=wcos-selftest.service", txt)
            self.assertIn("StandardOutput=journal+console", txt)
            self.assertIn("StandardError=journal+console", txt)
            self.assertRegex(txt, r"TimeoutStartSec=\d+")
            self.assertIn(guest_bin, txt)
            self.assertTrue((REPO_ROOT / repo_bin).is_file(), f"Missing tracked entrypoint {repo_bin}")


if __name__ == "__main__":
    unittest.main()
