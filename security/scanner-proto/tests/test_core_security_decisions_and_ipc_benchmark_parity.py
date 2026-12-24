#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Phase 6 parity test for core security decisions (D-0001..D-0004,
D-0007), ENGINE_BROKER_IPC.md, and ENGINE_LOAD_BENCHMARK.md against live
security/scanner-proto/ and security/rust-verifier/ code.

Zero network, no QEMU, <1 s.
"""

from __future__ import annotations

import ast
import inspect
import re
import sys
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
PROTO_DIR = REPO_ROOT / "security" / "scanner-proto"
FW_DIR = REPO_ROOT / "security" / "firewall"
RUST_DIR = REPO_ROOT / "security" / "rust-verifier"

for p in (str(PROTO_DIR), str(FW_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import definitions  # noqa: E402
import fw_policy  # noqa: E402
import ipc  # noqa: E402
import wcos_broker  # noqa: E402
import wcos_dbus  # noqa: E402
import wcos_scan  # noqa: E402

DECISION_DOCS = [
    REPO_ROOT / "docs" / "decisions" / "D-0001-scanner-fail-mode.md",
    REPO_ROOT / "docs" / "decisions" / "D-0002-security-ipc-dbus.md",
    REPO_ROOT / "docs" / "decisions" / "D-0003-scanning-engine.md",
    REPO_ROOT / "docs" / "decisions" / "D-0004-firewall-defaults.md",
    REPO_ROOT / "docs" / "decisions" / "D-0007-malware-lab.md",
]
IPC_DOC = REPO_ROOT / "docs" / "security" / "ENGINE_BROKER_IPC.md"
BENCH_DOC = REPO_ROOT / "docs" / "security" / "ENGINE_LOAD_BENCHMARK.md"
ALL_DOCS = DECISION_DOCS + [IPC_DOC, BENCH_DOC]

FORBIDDEN_NET_MODULES = frozenset(
    {"urllib", "http", "requests", "httpx", "aiohttp", "ftplib", "smtplib"}
)
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


class CoreSecurityDecisionsAndIpcBenchmarkParityTests(unittest.TestCase):
    def test_core_security_decisions_d0001_to_d0004_and_d0007_parity(self) -> None:
        for doc in DECISION_DOCS:
            text = doc.read_text(encoding="utf-8")
            self.assertIn("- owner: tjt5560", text, f"Missing owner in {doc.name}")
            self.assertIn("- status: accepted", text, f"Not accepted: {doc.name}")

        # D-0001: Scanner fail mode is closed.
        d1 = DECISION_DOCS[0].read_text(encoding="utf-8")
        self.assertIn("**Closed**", d1)
        sig = inspect.signature(wcos_broker.Engine.__init__)
        self.assertIs(sig.parameters["strict"].default, True)
        self.assertTrue({"error", "unscannable", "malicious", "clean"}.issubset(wcos_broker.VERDICTS))
        with self.assertRaises(ipc.IpcError):
            wcos_broker.validate_result({"verdict": "maybe", "sha256": "0" * 64}, "sample")
        with self.assertRaises(ipc.IpcError):
            wcos_broker.validate_result({"verdict": "clean", "sha256": "not-hex"}, "sample")

        # D-0002: Security IPC is D-Bus.
        d2 = DECISION_DOCS[1].read_text(encoding="utf-8")
        self.assertIn("**D-Bus**", d2)
        self.assertEqual(wcos_dbus.NAME, "org.wcos.Security1")
        self.assertEqual(wcos_dbus.PATH, "/org/wcos/Security1")
        self.assertEqual(wcos_dbus.IFACE, "org.wcos.Security1")
        self.assertEqual(wcos_dbus.VERSION, 1)
        for err in ("AccessDenied", "EngineUnavailable", "Timeout", "NotReady"):
            self.assertIn(err, wcos_dbus.ERRORS)
        unit_text = (PROTO_DIR / "systemd" / "wcos-security-broker.service").read_text(encoding="utf-8")
        self.assertIn("Type=dbus", unit_text)
        self.assertIn("BusName=org.wcos.Security1", unit_text)

        # D-0003: YARA + SHA-256, ClamAV deferred.
        d3 = DECISION_DOCS[2].read_text(encoding="utf-8")
        self.assertIn("**YARA**", d3)
        self.assertIn("SHA-256", d3)
        self.assertIn("ClamAV", d3)
        self.assertEqual(wcos_broker.ENGINES, {"yara", "sha256"})
        self.assertTrue(str(wcos_scan.DEFAULT_RULES).endswith(".yar"))
        self.assertTrue(str(wcos_scan.DEFAULT_HASHES).endswith("hashes.json"))
        for py_file in sorted(PROTO_DIR.glob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn("clam", alias.name.lower(), f"Unexpected ClamAV import in {py_file.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn("clam", node.module.lower(), f"Unexpected ClamAV import in {py_file.name}")

        # D-0004: Firewall defaults: deny inbound, allow outbound, quiet when healthy.
        d4 = DECISION_DOCS[3].read_text(encoding="utf-8")
        self.assertIn("Deny inbound by default, allow outbound", d4)
        self.assertIn("quiet when healthy", d4)
        default_toml = tomllib.loads((FW_DIR / "examples" / "default-allow.toml").read_text(encoding="utf-8"))
        self.assertEqual(default_toml["unlisted_apps"], "allow")
        self.assertEqual(default_toml["outbound"]["default"], "allow")
        self.assertEqual(default_toml["outbound"]["deny_mode"], fw_policy.DEFAULT_DENY_MODE)
        fw_src = (FW_DIR / "wcos_fw.py").read_text(encoding="utf-8")
        self.assertIn("policy drop", fw_src)

        # D-0007: EICAR generated at test time, synthetic samples, no raw EICAR committed.
        d7 = DECISION_DOCS[4].read_text(encoding="utf-8")
        self.assertIn("EICAR", d7)
        self.assertIn("synthetic", d7)
        eicar_prefix = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!"
        for check_path in (
            PROTO_DIR / "rules" / "wcos-test.yar",
            PROTO_DIR / "tests" / "measure_engine_load.py",
        ):
            self.assertNotIn(eicar_prefix, check_path.read_text(encoding="utf-8"), f"Raw EICAR in {check_path}")

    def test_engine_broker_ipc_doc_and_protocol_parity(self) -> None:
        doc = IPC_DOC.read_text(encoding="utf-8")
        for token in (
            "wcos_broker.py",
            "engine_worker.py",
            "ipc.py",
            "sandbox.py",
            "validate_result",
            "1 MiB",
            "SCM_RIGHTS",
            "SO_PEERCRED",
            "PYTHONDONTWRITEBYTECODE",
            "rlimits",
            "no_new_privs",
            "seccomp",
            "Slice=system.slice",
            "test_broker_unit.py",
        ):
            self.assertIn(token, doc, f"Missing {token!r} in ENGINE_BROKER_IPC.md")

        self.assertEqual(ipc.PROTO, 1)
        self.assertEqual(ipc.MAX_MSG, 1 << 20)
        self.assertEqual(ipc.MAX_FDS, 1)
        self.assertEqual(wcos_broker.REQUIRED_SANDBOX, ("rlimits", "no_new_privs", "seccomp"))

        sig = inspect.signature(wcos_broker.Engine.__init__)
        self.assertEqual(sig.parameters["startup_timeout"].default, 60.0)
        self.assertEqual(sig.parameters["timeout"].default, 90.0)
        self.assertEqual(sig.parameters["max_requests"].default, 500)
        self.assertEqual(sig.parameters["max_file_mb"].default, 256)

        broker_src = (PROTO_DIR / "wcos_broker.py").read_text(encoding="utf-8")
        self.assertIn('"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"', broker_src)

        dbus_src = (PROTO_DIR / "wcos_dbus.py").read_text(encoding="utf-8")
        self.assertIn("self.ready_wait = 20.0", dbus_src)

        unit_text = (PROTO_DIR / "systemd" / "wcos-security-broker.service").read_text(encoding="utf-8")
        self.assertIn("Slice=system.slice", unit_text)
        self.assertIn("Restart=", unit_text)
        self.assertTrue((PROTO_DIR / "tests" / "test_broker_unit.py").is_file())

    def test_engine_load_benchmark_doc_and_limits_parity(self) -> None:
        doc = BENCH_DOC.read_text(encoding="utf-8")
        for token in (
            "measure_engine_load.py",
            "20261222",
            "24 MiB",
            "MAX_HASH_LIST_BYTES",
            "ready_wait",
            "startup_timeout",
            "tests/test_engine_load.py",
            "| 2 | 1 |",
            "| 1,000 | 10,000 |",
            "| 5,000 | 50,000 |",
            "| 10,000 | 100,000 |",
            "| 20,000 | 180,000 |",
            "| 50,000 | 180,000 |",
        ):
            self.assertIn(token, doc, f"Missing {token!r} in ENGINE_LOAD_BENCHMARK.md")

        self.assertEqual(wcos_scan.MAX_HASH_LIST_BYTES, 24 * 1024 * 1024)
        self.assertEqual(inspect.signature(wcos_broker.Engine.__init__).parameters["startup_timeout"].default, 60.0)
        self.assertIn("self.ready_wait = 20.0", (PROTO_DIR / "wcos_dbus.py").read_text(encoding="utf-8"))

        bench_src = (PROTO_DIR / "tests" / "measure_engine_load.py").read_text(encoding="utf-8")
        self.assertIn("SEED = 20261222", bench_src)
        self.assertIn(
            'DEFAULT_SIZES = "0:0,1000:10000,5000:50000,10000:100000,20000:180000,50000:180000"',
            bench_src,
        )
        self.assertTrue((PROTO_DIR / "tests" / "test_engine_load.py").is_file())

    def test_rust_verifier_and_python_definitions_parity(self) -> None:
        cargo = tomllib.loads((RUST_DIR / "Cargo.toml").read_text(encoding="utf-8"))
        self.assertEqual(cargo["package"]["name"], "wcos-verify")
        self.assertEqual(cargo["package"]["license"], "MPL-2.0")
        self.assertIs(cargo["package"]["publish"], False)
        self.assertIs(cargo["profile"]["release"]["overflow-checks"], True)
        deps = set(cargo["dependencies"].keys())
        self.assertEqual(deps, {"ed25519-dalek", "sha2", "libc"})
        for forbidden in ("serde", "serde_json", "base64", "reqwest", "hyper", "tokio"):
            self.assertNotIn(forbidden, deps)

        manifest_rs = (RUST_DIR / "src" / "manifest.rs").read_text(encoding="utf-8")
        expected_rust_consts = [
            f"pub const FORMAT: i64 = {definitions.FORMAT};",
            f"pub const ENGINE_API: i64 = {definitions.ENGINE_API};",
            'pub const DOMAIN: &[u8] = b"WCOS-DEFS-MANIFEST-v1\\0";',
            f'pub const SIG_MAGIC: &str = "{definitions.SIG_MAGIC}";',
            "pub const MAX_MANIFEST: usize = 1 << 20;",
            f"pub const MAX_SIG: usize = {definitions.MAX_SIG};",
            f"pub const MAX_KEYFILE: usize = {definitions.MAX_KEYFILE};",
            f"pub const MAX_FILES: usize = {definitions.MAX_FILES};",
            "pub const MAX_FILE_SIZE: u64 = 64 << 20;",
            "pub const MAX_TOTAL: u64 = 256 << 20;",
            "pub const MAX_VALIDITY: i64 = 120 * 86400;",
            f"pub const CLOCK_SKEW: i64 = {definitions.CLOCK_SKEW};",
            "pub const MAX_SEQUENCE: i64 = 1 << 53;",
        ]
        for line in expected_rust_consts:
            self.assertIn(line, manifest_rs, f"Rust/Python definitions mismatch: {line}")

        self.assertEqual(definitions.DOMAIN, b"WCOS-DEFS-MANIFEST-v1\x00")
        self.assertEqual(definitions.MAX_MANIFEST, 1 << 20)
        self.assertEqual(definitions.MAX_FILE_SIZE, 64 << 20)
        self.assertEqual(definitions.MAX_TOTAL, 256 << 20)
        self.assertEqual(definitions.MAX_VALIDITY, 120 * 86400)
        self.assertEqual(definitions.MAX_SEQUENCE, 1 << 53)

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
            PROTO_DIR / "ipc.py",
            PROTO_DIR / "wcos_broker.py",
            PROTO_DIR / "engine_worker.py",
            PROTO_DIR / "wcos_dbus.py",
            PROTO_DIR / "wcos_scan.py",
            PROTO_DIR / "tests" / "measure_engine_load.py",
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
