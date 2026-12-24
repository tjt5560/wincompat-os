#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for core scanner modules & wcos_open_gate.

Covers:
  - security/scanner-proto/amsi_stub.py
  - security/scanner-proto/archive_scan.py
  - security/scanner-proto/behavioural_cli.py
  - security/scanner-proto/behavioural_rules.py
  - security/scanner-proto/event_consumer.py
  - security/scanner-proto/quarantine.py
  - security/scanner-proto/sandbox.py
  - security/scanner-proto/wcos_open_gate.py
"""

from __future__ import annotations

import ast
import os
import py_compile
import subprocess
import sys
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
PROTO_DIR = TESTS_DIR.parent

if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

import amsi_stub  # noqa: E402
import archive_scan  # noqa: E402
import behavioural_cli  # noqa: E402
import behavioural_rules  # noqa: E402
import event_consumer  # noqa: E402
import quarantine  # noqa: E402
import sandbox  # noqa: E402
import secret_leak_audit as sla  # noqa: E402
import wcos_open_gate  # noqa: E402

TARGET_FILES = (
    PROTO_DIR / "amsi_stub.py",
    PROTO_DIR / "archive_scan.py",
    PROTO_DIR / "behavioural_cli.py",
    PROTO_DIR / "behavioural_rules.py",
    PROTO_DIR / "event_consumer.py",
    PROTO_DIR / "quarantine.py",
    PROTO_DIR / "sandbox.py",
    PROTO_DIR / "wcos_open_gate.py",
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


class CoreScannerModulesAndOpenGateContractTests(unittest.TestCase):
    def test_amsi_archive_quarantine_and_sandbox_fail_closed_invariants(self) -> None:
        # amsi_stub
        self.assertEqual(amsi_stub.AMSI_RESULT_CLEAN, 0)
        self.assertEqual(amsi_stub.AMSI_RESULT_DETECTED, 32768)
        self.assertGreater(amsi_stub.MAX_AMSI_BUFFER_BYTES, 0)
        self.assertTrue(amsi_stub.amsi_result_is_malware(amsi_stub.AMSI_RESULT_DETECTED))
        self.assertFalse(amsi_stub.amsi_result_is_malware(amsi_stub.AMSI_RESULT_CLEAN))

        # archive_scan
        lim = archive_scan.Limits()
        self.assertGreater(lim.max_depth, 0)
        self.assertGreater(lim.max_members, 0)
        self.assertGreater(lim.max_total_expanded, 0)
        self.assertEqual(archive_scan.detect_format(b"PK\x03\x04test"), "zip")
        self.assertEqual(archive_scan.detect_format(b"7z\xbc\xaf\x27\x1c"), "7z")
        self.assertEqual(archive_scan.detect_format(b"MSCF\x00\x00"), "cab")
        self.assertIsNone(archive_scan.detect_format(b"plain text"))

        # quarantine
        self.assertGreater(quarantine.MAX_META_BYTES, 0)
        self.assertGreater(quarantine.MAX_STORE_BYTES, 0)
        self.assertGreater(quarantine.KEEP_FREE, 0)
        sample = b"wcos-quarantine-roundtrip"
        self.assertEqual(quarantine._scramble(quarantine._scramble(sample)), sample)

        # sandbox (seccomp kill-process, TIOCSTI/TIOCLINUX excluded from ALLOWED_IOCTLS)
        self.assertNotIn(sandbox.TIOCSTI, sandbox.ALLOWED_IOCTLS)
        self.assertNotIn(sandbox.TIOCLINUX, sandbox.ALLOWED_IOCTLS)
        bpf = sandbox.build_filter()
        self.assertIsInstance(bpf, (bytes, bytearray))
        self.assertGreater(len(bpf), 0)

    def test_behavioural_and_event_consumer_fail_closed_invariants(self) -> None:
        self.assertTrue(os.access(PROTO_DIR / "behavioural_cli.py", os.X_OK))
        self.assertGreater(behavioural_cli.MAX_LINE_BYTES, 0)
        self.assertGreater(behavioural_rules.MAX_PATH_LEN, 0)
        self.assertEqual(event_consumer.SCHEMA_V1, "wcos.security.event.v1")

        # Strict JSON & schema rejection
        with self.assertRaises(ValueError):
            behavioural_cli.parse_event_line('{"unknown_key": 1}', 1)
        with self.assertRaises(ValueError):
            behavioural_cli.parse_event_line('{"pid": NaN}', 1)
        with self.assertRaises(ValueError):
            event_consumer.parse_producer_record({"schema": "wrong.v0"})

        proc = subprocess.run(
            [sys.executable, str(PROTO_DIR / "behavioural_cli.py"), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("replay", proc.stdout)
        self.assertIn("alerts", proc.stdout)

    def test_wcos_open_gate_dn0005_off_by_default_and_unix_socket_only(self) -> None:
        og_path = PROTO_DIR / "wcos_open_gate.py"
        self.assertTrue(os.access(og_path, os.X_OK))
        cfg = wcos_open_gate.GateConfig()
        self.assertFalse(cfg.enabled, "DN-0005 gate must stay OFF by default")

        txt = og_path.read_text(encoding="utf-8")
        self.assertIn("AF_UNIX", txt)
        self.assertNotIn("AF_INET", txt)
        self.assertNotIn("AF_INET6", txt)

        help_proc = subprocess.run(
            [sys.executable, str(og_path), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(help_proc.returncode, 0, help_proc.stderr)
        self.assertIn("run", help_proc.stdout)

    def test_spdx_headers_py_compile_and_zero_network_ast(self) -> None:
        self_path = Path(__file__).resolve()
        self.assertIn("SPDX-License-Identifier: MPL-2.0", self_path.read_text(encoding="utf-8")[:120])

        for p in (*TARGET_FILES, self_path):
            self.assertTrue(p.is_file(), f"missing {p}")
            txt = p.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", txt[:120], f"missing SPDX in {p.name}")
            py_compile.compile(str(p), doraise=True)

            tree = ast.parse(txt, filename=str(p))
            found: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        if top in FORBIDDEN_NET_IMPORTS:
                            found.add(top)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    if top in FORBIDDEN_NET_IMPORTS:
                        found.add(top)

            if p.name == "wcos_open_gate.py":
                self.assertTrue(found <= {"socket"}, f"unexpected network imports in {p.name}: {sorted(found)}")
            else:
                self.assertEqual(found, set(), f"forbidden network imports in {p.name}: {sorted(found)}")

    def test_zero_secrets_pii_and_executable_urls_across_all_eight_modules(self) -> None:
        for p in TARGET_FILES:
            txt = p.read_text(encoding="utf-8")
            self.assertEqual(sla.scan_text_for_secrets(p.name, txt), [], f"secret hit in {p.name}")

            # Ensure zero URL strings inside executable AST string constants (comments may cite format specs)
            tree = ast.parse(txt, filename=str(p))
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    low = node.value.lower()
                    for scheme in ("http://", "https://", "ftp://"):
                        self.assertNotIn(scheme, low, f"URL scheme {scheme} in string literal of {p.name}")


if __name__ == "__main__":
    unittest.main()
