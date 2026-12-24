#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Phase 6 parity test verifying security/M2_M4_ROADMAP.md,
security/scanner-proto/README.md, security/scanner-proto/VERDICT_FORMAT.md,
security/scanner-proto/guest/README.md, and docs/research/security-references.md
against security/scanner-proto/ and security/rust-verifier/.

Zero network, no QEMU, <1 s.
"""

from __future__ import annotations

import ast
import inspect
import re
import stat
import sys
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
PROTO_DIR = REPO_ROOT / "security" / "scanner-proto"
RUST_DIR = REPO_ROOT / "security" / "rust-verifier"

if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

import archive_scan  # noqa: E402
import wcos_broker  # noqa: E402
import wcos_dbus  # noqa: E402
import wcos_scan  # noqa: E402

ROADMAP_DOC = REPO_ROOT / "security" / "M2_M4_ROADMAP.md"
PROTO_README = PROTO_DIR / "README.md"
VERDICT_DOC = PROTO_DIR / "VERDICT_FORMAT.md"
GUEST_README = PROTO_DIR / "guest" / "README.md"
REFS_DOC = REPO_ROOT / "docs" / "research" / "security-references.md"
ALL_DOCS = [ROADMAP_DOC, PROTO_README, VERDICT_DOC, GUEST_README, REFS_DOC]

FORBIDDEN_NET_MODULES = frozenset(
    {"urllib", "http", "requests", "httpx", "aiohttp", "ftplib", "smtplib"}
)
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


class SecurityDocsAndVerdictFormatParityTests(unittest.TestCase):
    def test_verdict_format_limits_verdicts_and_exit_codes_parity(self) -> None:
        doc = VERDICT_DOC.read_text(encoding="utf-8")
        for token in (
            '"schema_version": 1',
            "limit_depth",
            "limit_members",
            "limit_expanded",
            "limit_member",
            "limit_ratio",
            "limit_time",
            "limit_memory",
            "engine_crash",
            "engine_timeout",
            "engine_protocol",
            "engine_error",
            "file_changed",
            "exclusion_error",
            "cache_error",
            "QUARANTINE FAILED",
        ):
            self.assertIn(token, doc, f"Missing {token!r} in VERDICT_FORMAT.md")

        lim = archive_scan.Limits()
        self.assertEqual(lim.max_depth, 3)
        self.assertEqual(lim.max_members, 10000)
        self.assertEqual(lim.max_total_expanded, 256 << 20)
        self.assertEqual(lim.max_member_size, 64 << 20)
        self.assertEqual(lim.max_ratio, 200)
        self.assertEqual(lim.ratio_floor, 8 << 20)
        self.assertEqual(lim.max_seconds, 60.0)
        self.assertEqual(lim.max_dict_size, 64 << 20)
        self.assertEqual(lim.max_header_bytes, 16 << 20)

        self.assertEqual(wcos_broker.VERDICTS, {"clean", "malicious", "unscannable", "skipped", "error"})
        self.assertEqual(
            wcos_broker.NOT_INSPECTED,
            ("nsis", "inno", "msi", "upx", "tar", "rar", "iso", "gzip", "xz", "zstd"),
        )
        for fmt in wcos_broker.NOT_INSPECTED:
            self.assertIn(f"`{fmt}`", doc)

        self.assertEqual(
            set(wcos_dbus.REQUIRED_KEYS.keys()),
            {"verdict", "sha256", "detections", "defs_version", "reason_code"},
        )

        # Exit code precedence: 2 > 1 > 3 > 0 (fail-closed).
        self.assertEqual(wcos_scan.exit_code([{"verdict": "clean"}]), 0)
        self.assertEqual(wcos_scan.exit_code([{"verdict": "skipped"}]), 0)
        self.assertEqual(wcos_scan.exit_code([{"verdict": "unscannable"}]), 3)
        self.assertEqual(wcos_scan.exit_code([{"verdict": "malicious"}, {"verdict": "unscannable"}]), 1)
        self.assertEqual(wcos_scan.exit_code([{"verdict": "malicious"}, {"verdict": "error"}]), 2)
        self.assertEqual(wcos_scan.exit_code([{"verdict": "malicious", "quarantine_error": "ENOSPC"}]), 2)

    def test_scanner_proto_readme_inventory_and_eicar_policy_parity(self) -> None:
        doc = PROTO_README.read_text(encoding="utf-8")
        expected_files = [
            "wcos_scan.py",
            "archive_scan.py",
            "wcos_broker.py",
            "engine_worker.py",
            "ipc.py",
            "sandbox.py",
            "wcos_dbus.py",
            "quarantine.py",
            "definitions.py",
            "wcos_defs.py",
            "wcos_update_check.py",
            "VERDICT_FORMAT.md",
            "rules/wcos-test.yar",
            "rules/hashes.json",
            "dbus/org.wcos.Security1.conf",
            "dbus/org.wcos.Security1.service",
            "dbus/broker.example.json",
            "systemd/wcos-security-broker.service",
            "tests/smoke.sh",
            "tests/test_archive.py",
            "tests/test_broker.py",
            "tests/test_broker_unit.py",
            "tests/test_dbus_broker.py",
            "tests/test_definitions.py",
            "tests/test_rust_verifier_backend.py",
            "tests/test_seccomp_filter.py",
            "tests/test_quarantine_hardening.py",
            "tests/test_fault_injection.py",
            "tests/measure_engine_load.py",
            "tests/test_engine_load.py",
        ]
        for rel in expected_files:
            self.assertIn(rel, doc, f"Missing {rel!r} in scanner-proto/README.md")
            self.assertTrue((PROTO_DIR / rel).is_file(), f"Documented file missing: {rel}")

        act_text = (PROTO_DIR / "dbus" / "org.wcos.Security1.service").read_text(encoding="utf-8")
        self.assertIn("SystemdService=wcos-security-broker.service", act_text)

        cargo = tomllib.loads((RUST_DIR / "Cargo.toml").read_text(encoding="utf-8"))
        self.assertEqual(cargo["package"]["name"], "wcos-verify")
        self.assertEqual(cargo["package"]["license"], "MPL-2.0")

        eicar_prefix = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!"
        for tracked in (
            PROTO_DIR / "rules" / "wcos-test.yar",
            PROTO_DIR / "guest" / "sec3-units" / "usr" / "local" / "sbin" / "wcos-sec3",
        ):
            self.assertNotIn(eicar_prefix, tracked.read_text(encoding="utf-8"), f"Raw EICAR in {tracked}")

    def test_guest_readme_payloads_modes_and_unit_parity(self) -> None:
        doc = GUEST_README.read_text(encoding="utf-8")
        for token in (
            "WCOS-SEC:",
            "broker-restart",
            "broker-app-id",
            "broker-not-ready",
            "RestartSec=500ms",
            "ProtectControlGroups=yes",
            "WCOS_BROKER_TEST_ENGINE_DELAY_MS",
            "WCOS_BROKER_TEST_READY_WAIT_MS",
            "2000 ms under KVM",
            "8000 ms",
            "WCOS-SELFCHECK:",
            "tests/test_guest_payload.py",
        ):
            self.assertIn(token, doc, f"Missing {token!r} in guest/README.md")

        expected_modes = [
            (PROTO_DIR / "guest/sec3-units/etc/systemd/system/wcos-sec3.service", 0o644),
            (PROTO_DIR / "guest/sec3-units/usr/local/sbin/wcos-sec3", 0o755),
            (PROTO_DIR / "guest/selfcheck-units/etc/systemd/system/wcos-selfcheck-time.service", 0o644),
            (PROTO_DIR / "guest/selfcheck-units/usr/local/sbin/wcos-selfcheck-time", 0o755),
        ]
        for path, mode in expected_modes:
            self.assertTrue(path.is_file(), f"Missing guest payload file: {path}")
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), mode, f"Wrong mode on {path.name}")

        self.assertTrue((PROTO_DIR / "tests" / "test_guest_payload.py").is_file())

        unit_text = (PROTO_DIR / "systemd" / "wcos-security-broker.service").read_text(encoding="utf-8")
        self.assertIn("Restart=on-failure", unit_text)
        self.assertIn("RestartSec=500ms", unit_text)
        self.assertIn("ProtectControlGroups=yes", unit_text)

        dbus_src = (PROTO_DIR / "wcos_dbus.py").read_text(encoding="utf-8")
        self.assertIn("WCOS_BROKER_TEST_ENGINE_DELAY_MS", dbus_src)
        self.assertIn("WCOS_BROKER_TEST_READY_WAIT_MS", dbus_src)
        self.assertIn("def lookup_app_id", dbus_src)
        self.assertEqual(wcos_dbus.SELF_CHECK_TIMEOUT, 2.0)

    def test_m2_m4_roadmap_and_security_references_parity(self) -> None:
        roadmap = ROADMAP_DOC.read_text(encoding="utf-8")
        for token in (
            "FAN_OPEN_PERM",
            "FAN_CLOSE_WRITE",
            "BPF-LSM",
            "Fail-closed",
            "AMSI-compatible",
            "D-Bus",
            "telemetry toggle ships **off**",
            "stateless anonymous GETs",
        ):
            self.assertIn(token, roadmap, f"Missing {token!r} in M2_M4_ROADMAP.md")

        self.assertIs(inspect.signature(wcos_broker.Engine.__init__).parameters["strict"].default, True)
        for cap in ("amsi-scan-memfd", "amsi-scan-buffer", "behavioural-rules-v1"):
            self.assertIn(cap, wcos_dbus.BASE_CAPS)

        refs = REFS_DOC.read_text(encoding="utf-8")
        for token in (
            "PR_SET_NO_NEW_PRIVS",
            "TIOCSTI",
            "BSD-3-Clause",
            "compiled rules",
            "ClamAV",
            "deferred",
            "section 13",
        ):
            self.assertIn(token, refs, f"Missing {token!r} in security-references.md")

        sb_src = (PROTO_DIR / "sandbox.py").read_text(encoding="utf-8")
        for tok in ("PR_SET_NO_NEW_PRIVS", "TIOCSTI", "TIOCLINUX"):
            self.assertIn(tok, sb_src)
        self.assertTrue((PROTO_DIR / "precompiled_rules.py").is_file())
        self.assertEqual(wcos_broker.ENGINES, {"yara", "sha256"})

    def test_docs_relative_links_and_zero_network_imports(self) -> None:
        for doc in ALL_DOCS:
            text = doc.read_text(encoding="utf-8")
            for raw_target in MD_LINK_RE.findall(text):
                if raw_target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                rel = raw_target.split("#", 1)[0].strip()
                if not rel:
                    continue
                resolved = (doc.parent / rel).resolve()
                self.assertTrue(
                    resolved.exists(),
                    f"Broken relative link {raw_target!r} in {doc.relative_to(REPO_ROOT)}",
                )

        checked_py = [
            Path(__file__).resolve(),
            PROTO_DIR / "archive_scan.py",
            PROTO_DIR / "sandbox.py",
            PROTO_DIR / "quarantine.py",
            PROTO_DIR / "wcos_scan.py",
            PROTO_DIR / "wcos_broker.py",
            PROTO_DIR / "wcos_dbus.py",
        ]
        for py_file in checked_py:
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"Network import {alias.name} in {py_file.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".", 1)[0]
                    self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"Network import {node.module} in {py_file.name}")


if __name__ == "__main__":
    unittest.main()
