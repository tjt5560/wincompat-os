#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for guest_phase4_exits, guest_update_check, and rules.

Covers:
  - security/scanner-proto/guest_phase4_exits/*
  - security/scanner-proto/guest_update_check/*
  - security/scanner-proto/rules/hashes.json
  - security/scanner-proto/rules/wcos-test.yar
"""

from __future__ import annotations

import ast
import configparser
import json
import os
import re
import sys
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
PROTO_DIR = TESTS_DIR.parent

if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

import secret_leak_audit as sla  # noqa: E402

P4_DIR = PROTO_DIR / "guest_phase4_exits"
UPD_DIR = PROTO_DIR / "guest_update_check"
RULES_DIR = PROTO_DIR / "rules"

UNIT_SPECS = (
    (
        P4_DIR / "wcos-phase4-exit3-test.service",
        P4_DIR / "phase4_exit3_guest_test.py",
        P4_DIR / "guest_phase4_exit3.py",
        "/usr/local/sbin/wcos-phase4-exit3-guest",
    ),
    (
        P4_DIR / "wcos-phase4-exits-test.service",
        P4_DIR / "phase4_exits_guest_test.py",
        P4_DIR / "guest_phase4_exits.py",
        "/usr/local/sbin/wcos-phase4-exits-guest",
    ),
    (
        UPD_DIR / "wcos-update-privacy-test.service",
        UPD_DIR / "update_privacy_test.py",
        UPD_DIR / "guest_update_privacy.py",
        "/usr/local/sbin/wcos-update-privacy-guest",
    ),
)

HASHES_JSON = RULES_DIR / "hashes.json"
WCOS_TEST_YAR = RULES_DIR / "wcos-test.yar"

EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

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


class GuestPhase4UpdatePrivacyAndRulesContractTests(unittest.TestCase):
    def test_guest_systemd_units_ordering_and_execstart_parity(self) -> None:
        for unit, driver, guest, sbin_path in UNIT_SPECS:
            self.assertTrue(unit.is_file(), f"missing {unit}")
            for py in (driver, guest):
                self.assertTrue(py.is_file(), f"missing {py}")
                self.assertTrue(os.access(py, os.X_OK), f"not executable: {py}")
                self.assertIn("python3", py.read_text(encoding="utf-8").splitlines()[0])

            cp = configparser.ConfigParser(interpolation=None, strict=False)
            cp.read_string(unit.read_text(encoding="utf-8"))
            self.assertTrue(cp.has_section("Unit"))
            self.assertTrue(cp.has_section("Service"))
            self.assertTrue(cp.has_section("Install"))

            self.assertIn("--extra-units", cp.get("Unit", "Description"))
            self.assertIn("dbus.service", cp.get("Unit", "After"))
            self.assertIn("wcos-boot-check.service", cp.get("Unit", "After"))
            self.assertEqual(cp.get("Unit", "Before"), "wcos-selftest.service")

            self.assertEqual(cp.get("Service", "Type"), "oneshot")
            exec_start = cp.get("Service", "ExecStart")
            self.assertTrue(
                exec_start.startswith(f"/usr/bin/python3 -I -B {sbin_path}"),
                f"unexpected ExecStart in {unit.name}: {exec_start}",
            )
            self.assertEqual(cp.get("Service", "StandardOutput"), "journal+console")
            self.assertEqual(cp.get("Service", "StandardError"), "journal+console")
            self.assertEqual(cp.get("Install", "WantedBy"), "multi-user.target")

            drv_txt = driver.read_text(encoding="utf-8")
            self.assertIn(unit.name, drv_txt)
            self.assertIn(Path(sbin_path).name, drv_txt)

    def test_hashes_json_schema_and_eicar_only(self) -> None:
        data = json.loads(HASHES_JSON.read_text(encoding="utf-8"))
        self.assertEqual(data.get("format"), "wcos-hash-list-v1")
        sha_map = data.get("sha256")
        self.assertIsInstance(sha_map, dict)
        self.assertEqual(len(sha_map), 1)
        for digest, label in sha_map.items():
            self.assertRegex(digest, r"^[0-9a-f]{64}$")
            self.assertIn("EICAR", label)
        self.assertIn(EICAR_SHA256, sha_map)

    def test_wcos_test_yar_hex_only_and_zero_raw_eicar(self) -> None:
        txt = WCOS_TEST_YAR.read_text(encoding="utf-8")
        self.assertIn("// SPDX-License-Identifier: MPL-2.0", txt[:120])
        rules = re.findall(r"^rule\s+([A-Za-z0-9_]+)", txt, re.M)
        self.assertEqual(rules, ["WCOS_EICAR_Test_File", "WCOS_Synthetic_Test_Marker"])
        self.assertEqual(txt.count('severity = "test"'), 2)
        # Never commit raw ASCII EICAR string in the repo; must stay hex-encoded
        self.assertNotIn("EICAR-STANDARD-ANTIVIRUS-TEST-FILE", txt)
        self.assertNotRegex(txt, r"(?m)^\s*include\s+")

    def test_zero_secrets_pii_and_urls_across_all_eleven_files(self) -> None:
        all_files = [HASHES_JSON, WCOS_TEST_YAR]
        for unit, driver, guest, _ in UNIT_SPECS:
            all_files.extend((unit, driver, guest))

        for p in all_files:
            txt = p.read_text(encoding="utf-8")
            self.assertEqual(sla.scan_text_for_secrets(p.name, txt), [], f"secret hit in {p}")

        for p in (
            HASHES_JSON,
            WCOS_TEST_YAR,
            P4_DIR / "wcos-phase4-exit3-test.service",
            P4_DIR / "wcos-phase4-exits-test.service",
            UPD_DIR / "wcos-update-privacy-test.service",
            P4_DIR / "guest_phase4_exit3.py",
            P4_DIR / "guest_phase4_exits.py",
            P4_DIR / "phase4_exit3_guest_test.py",
            P4_DIR / "phase4_exits_guest_test.py",
        ):
            low = p.read_text(encoding="utf-8").lower()
            for scheme in ("http://", "https://", "ftp://"):
                self.assertNotIn(scheme, low, f"URL scheme {scheme} in {p.name}")

        # guest_update_privacy.py runs a local loopback TLS fixture server only
        gup = (UPD_DIR / "guest_update_privacy.py").read_text(encoding="utf-8")
        self.assertIn("127.0.0.1", gup)

    def test_spdx_headers_py_compile_and_zero_network_ast(self) -> None:
        self_path = Path(__file__).resolve()
        self.assertIn(
            "SPDX-License-Identifier: MPL-2.0",
            self_path.read_text(encoding="utf-8")[:120],
        )

        offline_py = [self_path]
        for unit, driver, guest, _ in UNIT_SPECS:
            for p in (unit, driver, guest):
                self.assertIn(
                    "SPDX-License-Identifier:",
                    p.read_text(encoding="utf-8")[:160],
                    f"missing SPDX in {p.name}",
                )
            offline_py.append(driver)
            if guest.name != "guest_update_privacy.py":
                offline_py.append(guest)

        for py_path in offline_py:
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

        # guest_update_privacy.py may only import socket/ssl for its loopback fixture server
        gup_path = UPD_DIR / "guest_update_privacy.py"
        gup_tree = ast.parse(gup_path.read_text(encoding="utf-8"), filename=str(gup_path))
        gup_net: set[str] = set()
        for node in ast.walk(gup_tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top in FORBIDDEN_NET_IMPORTS:
                        gup_net.add(top)
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                if top in FORBIDDEN_NET_IMPORTS:
                    gup_net.add(top)
        self.assertTrue(
            gup_net <= {"socket", "ssl"},
            f"unexpected network imports in guest_update_privacy.py: {sorted(gup_net)}",
        )


if __name__ == "__main__":
    unittest.main()
