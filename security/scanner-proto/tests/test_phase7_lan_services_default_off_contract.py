#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract check enforcing offline-first, zero-telemetry, LAN-only default-off posture for P7-32 & P7-41."""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
PROTO_DIR = TESTS_DIR.parent

if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

import nearby_drop as nd  # noqa: E402
import phone_link as pl  # noqa: E402
import secret_leak_audit as sla  # noqa: E402

NEARBY_MOD = PROTO_DIR / "nearby_drop.py"
PHONE_MOD = PROTO_DIR / "phone_link.py"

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

REJECTED_ADDRESSES = (
    "0.0.0.0",
    "::",
    "127.0.0.1",
    "::1",
    "1.1.1.1",
    "8.8.8.8",
    "224.0.0.1",
    "255.255.255.255",
    "2001:4860:4860::8888",
    "example.com",
    "",
)

ALLOWED_LAN_ADDRESSES = (
    "10.0.0.5",
    "172.16.0.10",
    "192.168.1.25",
    "169.254.10.20",
    "fd12:3456:789a::1",
    "fe80::1",
)


class Phase7LanServicesDefaultOffContractTests(unittest.TestCase):
    def test_cli_fresh_status_is_default_off_zero_telemetry_and_no_bind(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-lan-contract-") as td:
            base = Path(td)
            for mod, expected_schema in (
                (NEARBY_MOD, "wcos-nearby-drop-v1"),
                (PHONE_MOD, "wcos-phone-link-v1"),
            ):
                st_file = base / f"{mod.stem}.json"
                r = subprocess.run(
                    [sys.executable, str(mod), "--state", str(st_file), "status"],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(r.returncode, 0, f"{mod.name} status failed: {r.stderr}")
                doc = json.loads(r.stdout)
                self.assertEqual(doc["schema"], expected_schema)
                self.assertFalse(doc["enabled"], f"{mod.name} must default to enabled=False")
                self.assertFalse(doc["telemetry_enabled"], f"{mod.name} must set telemetry_enabled=False")
                self.assertIsNone(doc["bind_address"])
                self.assertIsNone(doc["port"])
                self.assertEqual(doc["tls_min_version"], "TLSv1.3")
                self.assertFalse(st_file.exists(), f"{mod.name} read-only status must not write state")
                if mod == PHONE_MOD:
                    self.assertFalse(doc["cloud_relay_enabled"])

    def test_lan_only_address_matrix_and_cli_rejection_of_non_lan(self) -> None:
        for ip in ALLOWED_LAN_ADDRESSES:
            self.assertTrue(nd.is_lan_only_address(ip), f"nearby_drop must allow LAN {ip}")
            self.assertTrue(pl.is_lan_only_address(ip), f"phone_link must allow LAN {ip}")

        for ip in REJECTED_ADDRESSES:
            self.assertFalse(nd.is_lan_only_address(ip), f"nearby_drop must reject {ip!r}")
            self.assertFalse(pl.is_lan_only_address(ip), f"phone_link must reject {ip!r}")

        with tempfile.TemporaryDirectory(prefix="wcos-lan-cli-reject-") as td:
            base = Path(td)
            for mod in (NEARBY_MOD, PHONE_MOD):
                st_file = base / f"{mod.stem}.json"
                for bad_ip in ("0.0.0.0", "::", "8.8.8.8", "127.0.0.1"):
                    r = subprocess.run(
                        [sys.executable, str(mod), "--state", str(st_file), "enable", "--bind", bad_ip],
                        capture_output=True,
                        text=True,
                    )
                    self.assertNotEqual(r.returncode, 0, f"{mod.name} must reject --bind {bad_ip}")
                    self.assertFalse(st_file.exists(), f"{mod.name} must not persist state after rejecting {bad_ip}")

    def test_zero_network_ast_spdx_and_secret_hygiene(self) -> None:
        for path in (NEARBY_MOD, PHONE_MOD, Path(__file__).resolve()):
            src = path.read_text(encoding="utf-8")
            self.assertTrue(src.startswith("#!/usr/bin/env python3\n"))
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:300])
            self.assertTrue(os.access(path, os.X_OK))
            self.assertEqual(sla.scan_text_for_secrets(path.name, src), [])
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)


if __name__ == "__main__":
    unittest.main()
