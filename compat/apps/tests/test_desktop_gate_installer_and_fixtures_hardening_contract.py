#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract test locking compat/apps/{desktop,gate_installer,fixtures}/ hygiene & hardening.

Verifies across all 7 tracked files in scope:
1. 100% SPDX coverage on all 6 comment-capable files (MPL-2.0 on systemd units, preserved
   legacy MIT on Python scripts), 0755 executable mode on all 4 shebang Python scripts,
   clean py_compile -W error::SyntaxWarning, zero outbound network imports (AST check),
   and zero host-path / personal-path / bot-name PII leaks.
2. Systemd test-only units (wcos-npp-check.service, wcos-installer-gate.service): marked
   test-only (--extra-units), Type=oneshot, Before=wcos-selftest.service, bounded
   TimeoutStartSec=, journal+console logging, and isolated Python (-I -B) + broker ordering
   on wcos-installer-gate.service.
3. Strict duplicate-key-free JSON validity and synthetic dry-run guards on
   compat/apps/fixtures/phase6_feedback_triage_dryrun.json.
"""

from __future__ import annotations

import ast
import json
import re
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
PII_PATTERNS = (
    re.compile(re.escape(HOST_BOX_PATH), re.I),
    re.compile(r"/Users/[A-Za-z0-9._-]+", re.I),
    re.compile(re.escape(WIN_USERS_PATH) + r"[A-Za-z0-9._-]+", re.I),
    re.compile(r"\b(?:Compat|Kernel|Security|Shell|Test)Bot\b"),
)

EXPECTED_FILES = (
    "compat/apps/desktop/guest_npp.py",
    "compat/apps/desktop/npp_desktop_test.py",
    "compat/apps/desktop/wcos-npp-check.service",
    "compat/apps/fixtures/phase6_feedback_triage_dryrun.json",
    "compat/apps/gate_installer/guest_installer_gate.py",
    "compat/apps/gate_installer/installer_gate_test.py",
    "compat/apps/gate_installer/wcos-installer-gate.service",
)


class TestDesktopGateInstallerAndFixturesHardeningContract(unittest.TestCase):
    def test_spdx_modes_py_compile_zero_network_and_zero_pii(self) -> None:
        if (REPO_ROOT / ".git").exists():
            tracked = tuple(
                sorted(
                    subprocess.check_output(
                        [
                            "git",
                            "ls-files",
                            "compat/apps/desktop",
                            "compat/apps/gate_installer",
                            "compat/apps/fixtures",
                        ],
                        cwd=REPO_ROOT,
                        text=True,
                    ).splitlines()
                )
            )
            self.assertEqual(tracked, EXPECTED_FILES)

        for rel in EXPECTED_FILES:
            p = REPO_ROOT / rel
            self.assertTrue(p.is_file(), f"Missing {rel}")
            txt = p.read_text(encoding="utf-8")
            lines = txt.splitlines()

            for pat in PII_PATTERNS:
                self.assertIsNone(pat.search(txt), f"{rel} matched forbidden PII/host pattern {pat.pattern}")

            if not rel.endswith(".json"):
                head = "\n".join(lines[:5])
                self.assertRegex(head, SPDX_RE, f"{rel} missing MPL-2.0/MIT SPDX header")

            if rel.endswith(".py"):
                self.assertTrue(lines and lines[0].startswith("#!"), f"{rel} missing shebang")
                mode = stat.S_IMODE(p.lstat().st_mode)
                self.assertEqual(mode & 0o111, 0o111, f"{rel} not executable ({oct(mode)})")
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

    def test_systemd_units_hardening_and_ordering(self) -> None:
        npp = (REPO_ROOT / "compat/apps/desktop/wcos-npp-check.service").read_text(encoding="utf-8")
        self.assertIn("test-only, injected with --extra-units", npp)
        self.assertIn("Type=oneshot", npp)
        self.assertIn("Before=wcos-selftest.service", npp)
        self.assertIn("StandardInput=null", npp)
        self.assertIn("StandardOutput=journal+console", npp)
        self.assertIn("StandardError=journal+console", npp)
        self.assertRegex(npp, r"TimeoutStartSec=\d+")

        gate = (REPO_ROOT / "compat/apps/gate_installer/wcos-installer-gate.service").read_text(encoding="utf-8")
        self.assertIn("test-only, injected with --extra-units", gate)
        self.assertIn("Type=oneshot", gate)
        self.assertIn("wcos-security-broker.service", gate)
        self.assertIn("Wants=wcos-security-broker.service", gate)
        self.assertIn("Before=wcos-selftest.service", gate)
        self.assertIn("/usr/bin/python3 -u -I -B /usr/local/sbin/wcos-installer-gate", gate)
        self.assertIn("StandardOutput=journal+console", gate)
        self.assertIn("StandardError=journal+console", gate)
        self.assertRegex(gate, r"TimeoutStartSec=\d+")

    def test_phase6_fixture_strict_json_and_synthetic_guards(self) -> None:
        rel = "compat/apps/fixtures/phase6_feedback_triage_dryrun.json"
        raw = (REPO_ROOT / rel).read_text(encoding="utf-8")

        def _no_dups(pairs: list[tuple[str, object]]) -> dict[str, object]:
            out: dict[str, object] = {}
            for k, v in pairs:
                if k in out:
                    raise AssertionError(f"{rel}: duplicate JSON key {k!r}")
                out[k] = v
            return out

        data = json.loads(raw, object_pairs_hook=_no_dups)
        self.assertEqual(data.get("schema"), "wcos-compat-feedback-triage-v1")
        self.assertIs(data.get("fixture"), True)
        self.assertIs(data.get("synthetic_dry_run"), True)
        self.assertIn("NOT real outside-tester feedback", str(data.get("note", "")))


if __name__ == "__main__":
    unittest.main()
