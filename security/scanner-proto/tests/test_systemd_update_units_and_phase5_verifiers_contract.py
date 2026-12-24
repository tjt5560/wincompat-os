#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for systemd update units and Phase 5 verifiers.

Covers:
  - security/scanner-proto/systemd/wcos-open-gate.service
  - security/scanner-proto/systemd/wcos-security-broker.service
  - security/scanner-proto/systemd/wcos-update-check.path
  - security/scanner-proto/systemd/wcos-update-check.service
  - security/scanner-proto/systemd/wcos-update-check.timer
  - security/scanner-proto/systemd/wcos-update-check.tmpfiles.conf
  - security/scanner-proto/systemd/wcos-update-install.path
  - security/scanner-proto/systemd/wcos-update-install.service
  - security/scanner-proto/installer_security_gate.py
  - security/scanner-proto/installer_image_verify.py
  - security/scanner-proto/phase5_security_verify.py
"""

from __future__ import annotations

import ast
import configparser
import re
import subprocess
import sys
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
PROTO_DIR = TESTS_DIR.parent
SYSTEMD_DIR = PROTO_DIR / "systemd"

if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

import secret_leak_audit as sla  # noqa: E402

SERVICE_UNITS = (
    SYSTEMD_DIR / "wcos-open-gate.service",
    SYSTEMD_DIR / "wcos-security-broker.service",
    SYSTEMD_DIR / "wcos-update-check.service",
    SYSTEMD_DIR / "wcos-update-install.service",
)
PATH_UNITS = (
    SYSTEMD_DIR / "wcos-update-check.path",
    SYSTEMD_DIR / "wcos-update-install.path",
)
TIMER_UNIT = SYSTEMD_DIR / "wcos-update-check.timer"
TMPFILES_CONF = SYSTEMD_DIR / "wcos-update-check.tmpfiles.conf"

VERIFIERS = (
    PROTO_DIR / "installer_security_gate.py",
    PROTO_DIR / "installer_image_verify.py",
    PROTO_DIR / "phase5_security_verify.py",
)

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


def _parse_unit(path: Path) -> configparser.ConfigParser:
    cp = configparser.ConfigParser(interpolation=None, strict=False)
    cp.read_string(path.read_text(encoding="utf-8"))
    return cp


class SystemdUpdateUnitsAndPhase5VerifiersContractTests(unittest.TestCase):
    def test_systemd_service_units_parse_and_hardening(self) -> None:
        for unit in SERVICE_UNITS:
            self.assertTrue(unit.is_file(), f"missing {unit}")
            txt = unit.read_text(encoding="utf-8")
            cp = _parse_unit(unit)
            self.assertTrue(cp.has_section("Unit"), f"missing [Unit] in {unit.name}")
            self.assertTrue(cp.has_section("Service"), f"missing [Service] in {unit.name}")
            self.assertTrue(cp.has_option("Service", "ExecStart"), f"missing ExecStart in {unit.name}")
            self.assertEqual(
                cp.get("Service", "NoNewPrivileges"),
                "yes",
                f"NoNewPrivileges!=yes in {unit.name}",
            )
            for req in ("ProtectSystem=", "ProtectHome=", "RestrictAddressFamilies="):
                self.assertIn(req, txt, f"missing {req} in {unit.name}")

        broker_cp = _parse_unit(SYSTEMD_DIR / "wcos-security-broker.service")
        self.assertIn("wcos_dbus", broker_cp.get("Service", "ExecStart"))
        gate_cp = _parse_unit(SYSTEMD_DIR / "wcos-open-gate.service")
        self.assertIn("wcos_open_gate", gate_cp.get("Service", "ExecStart"))

    def test_path_timer_and_tmpfiles_units_well_formed(self) -> None:
        for punit in PATH_UNITS:
            self.assertTrue(punit.is_file(), f"missing {punit}")
            cp = _parse_unit(punit)
            self.assertTrue(cp.has_section("Unit"))
            self.assertTrue(cp.has_section("Path"))
            self.assertTrue(cp.has_section("Install"))
            self.assertGreater(len(cp.options("Path")), 0)

        self.assertTrue(TIMER_UNIT.is_file())
        tcp = _parse_unit(TIMER_UNIT)
        self.assertTrue(tcp.has_section("Unit"))
        self.assertTrue(tcp.has_section("Timer"))
        self.assertTrue(tcp.has_section("Install"))
        self.assertGreater(len(tcp.options("Timer")), 0)

        self.assertTrue(TMPFILES_CONF.is_file())
        lines = [
            ln.strip()
            for ln in TMPFILES_CONF.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertGreater(len(lines), 0)
        for ln in lines:
            parts = ln.split()
            self.assertGreaterEqual(len(parts), 3, f"malformed tmpfiles line: {ln}")
            self.assertRegex(parts[0], r"^[dfzZL]\+?$", f"unexpected tmpfiles type: {ln}")
            self.assertTrue(parts[1].startswith("/"), f"non-absolute tmpfiles path: {ln}")
            self.assertRegex(parts[2], r"^(?:-|0?[0-7]{3,4})$", f"bad tmpfiles mode: {ln}")

    def test_phase5_verifiers_cli_help_and_fail_closed(self) -> None:
        help_expects = {
            PROTO_DIR / "installer_security_gate.py": ("validate-policy", "verify-handoff"),
            PROTO_DIR / "installer_image_verify.py": ("verify", "check-privacy"),
            PROTO_DIR / "phase5_security_verify.py": ("verify", "self-check", "verify-iso"),
        }
        for script, tokens in help_expects.items():
            self.assertTrue(script.is_file(), f"missing {script}")
            r = subprocess.run(
                [sys.executable, "-B", str(script), "--help"],
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            self.assertEqual(r.returncode, 0, f"--help failed for {script.name}: {r.stderr}")
            for tok in tokens:
                self.assertIn(tok, r.stdout, f"missing {tok!r} in {script.name} --help")

            r_bad = subprocess.run(
                [sys.executable, "-B", str(script), "--definitely-invalid-flag"],
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            self.assertNotEqual(r_bad.returncode, 0, f"{script.name} accepted invalid flag")

    def test_zero_secrets_and_urls_across_units_and_verifiers(self) -> None:
        all_units = (*SERVICE_UNITS, *PATH_UNITS, TIMER_UNIT, TMPFILES_CONF)
        for p in (*all_units, *VERIFIERS):
            txt = p.read_text(encoding="utf-8")
            self.assertEqual(sla.scan_text_for_secrets(p.name, txt), [], f"secret hit in {p}")
        for u in all_units:
            low = u.read_text(encoding="utf-8").lower()
            for scheme in ("http://", "https://", "ftp://"):
                self.assertNotIn(scheme, low, f"URL scheme {scheme} in {u.name}")

    def test_spdx_headers_and_zero_network_ast(self) -> None:
        self_path = Path(__file__).resolve()
        self.assertIn(
            "SPDX-License-Identifier: MPL-2.0",
            self_path.read_text(encoding="utf-8")[:120],
        )
        for p in (*SERVICE_UNITS, *VERIFIERS):
            self.assertIn(
                "SPDX-License-Identifier:",
                p.read_text(encoding="utf-8")[:160],
                f"missing SPDX in {p.name}",
            )

        for py_path in (*VERIFIERS, self_path):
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
