#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Parity tests for WCOS security contracts and the M2 event-producer schema.

Host-only, zero network. Verifies 1:1 parity across:
  - ``docs/contracts/security-broker.md`` <-> ``wcos_dbus.py``, ``wcos_broker.py``,
    and ``security/scanner-proto/dbus/org.wcos.Security1.conf``
  - ``docs/contracts/verifier-cli.md`` <-> ``security/rust-verifier/src/{main,error,keys}.rs``
  - ``docs/security/EVENT_PRODUCER_CONTRACT.md`` <-> ``event_consumer.py``
  - ``docs/security/ENGINE_BROKER_IPC.md`` <-> ``ipc.py``, ``wcos_broker.py``,
    and ``engine_worker.py``
  - Static AST zero-network-import invariants.
"""

from __future__ import annotations

import ast
import inspect
import json
import re
import sys
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
PROTO_DIR = TESTS_DIR.parent
REPO_ROOT = PROTO_DIR.parent.parent

if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

import event_consumer as ec  # noqa: E402
import ipc  # noqa: E402
import wcos_broker as wb  # noqa: E402
import wcos_dbus as wd  # noqa: E402

BROKER_CONTRACT_DOC = REPO_ROOT / "docs" / "contracts" / "security-broker.md"
VERIFIER_CONTRACT_DOC = REPO_ROOT / "docs" / "contracts" / "verifier-cli.md"
EVENT_PRODUCER_DOC = REPO_ROOT / "docs" / "security" / "EVENT_PRODUCER_CONTRACT.md"
ENGINE_IPC_DOC = REPO_ROOT / "docs" / "security" / "ENGINE_BROKER_IPC.md"
DBUS_POLICY_CONF = PROTO_DIR / "dbus" / "org.wcos.Security1.conf"

RUST_MAIN_RS = REPO_ROOT / "security" / "rust-verifier" / "src" / "main.rs"
RUST_ERROR_RS = REPO_ROOT / "security" / "rust-verifier" / "src" / "error.rs"
RUST_KEYS_RS = REPO_ROOT / "security" / "rust-verifier" / "src" / "keys.rs"

FORBIDDEN_NET_MODULES = frozenset(
    {
        "socket",
        "ssl",
        "http",
        "urllib",
        "ftplib",
        "smtplib",
        "poplib",
        "imaplib",
        "telnetlib",
        "xmlrpc",
        "requests",
        "httpx",
        "aiohttp",
        "websocket",
        "websockets",
        "paramiko",
    }
)


class ContractsAndEventProducerParityTests(unittest.TestCase):
    """Cross-check contract docs against live broker, verifier, IPC, and event-consumer code."""

    def test_security_broker_contract_dbus_methods_verdicts_and_bounds(self) -> None:
        doc = BROKER_CONTRACT_DOC.read_text(encoding="utf-8")

        # Address & version parity.
        self.assertEqual(wd.NAME, "org.wcos.Security1")
        self.assertEqual(wd.IFACE, "org.wcos.Security1")
        self.assertEqual(wd.PATH, "/org/wcos/Security1")
        self.assertEqual(wd.VERSION, 1)
        for token in (wd.NAME, wd.PATH, "| version | 1.2 |"):
            self.assertIn(token, doc)

        # Introspection XML methods, properties, and signals match the contract 1:1.
        root = ET.fromstring(wd.INTROSPECTION)
        iface = root.find("./interface[@name='org.wcos.Security1']")
        self.assertIsNotNone(iface)

        methods: dict[str, tuple[str, str]] = {}
        for m in iface.findall("method"):
            ins = "".join(
                a.attrib["type"] for a in m.findall("arg") if a.attrib.get("direction") == "in"
            )
            outs = "".join(
                a.attrib["type"] for a in m.findall("arg") if a.attrib.get("direction") == "out"
            )
            methods[m.attrib["name"]] = (ins, outs)

        expected_methods = {
            "Scan": ("ha{sv}", "a{sv}"),
            "ScanPath": ("sa{sv}", "a{sv}"),
            "ScanMemfd": ("ha{sv}", "a{sv}"),
            "ScanBuffer": ("aya{sv}", "a{sv}"),
            "ReportEvent": ("s", "s"),
            "GetStatus": ("", "a{sv}"),
        }
        self.assertEqual(methods, expected_methods)
        for mname, (ins, outs) in expected_methods.items():
            self.assertIn(f"| `{mname}` | `{ins}` | `{outs}` |", doc)

        props = {
            p.attrib["name"]: (p.attrib["type"], p.attrib["access"])
            for p in iface.findall("property")
        }
        self.assertEqual(
            props,
            {
                "Version": ("u", "read"),
                "Capabilities": ("as", "read"),
                "State": ("s", "read"),
            },
        )

        signals = {s.attrib["name"] for s in iface.findall("signal")}
        self.assertEqual(
            signals,
            {"Degraded", "DefinitionsChanged", "BehaviouralAlert", "StatusChanged"},
        )

        # Errors, verdicts, required keys, not_inspected formats, and status bounds.
        expected_errors = (
            "AccessDenied",
            "BadFd",
            "TooLarge",
            "EngineUnavailable",
            "Timeout",
            "Busy",
            "NotReady",
        )
        self.assertEqual(wd.ERRORS, expected_errors)
        for err in expected_errors:
            self.assertIn(f"| `{err}` |", doc)

        self.assertEqual(
            wb.VERDICTS,
            {"clean", "malicious", "unscannable", "skipped", "error"},
        )
        self.assertEqual(
            wd.REQUIRED_KEYS,
            {
                "verdict": "s",
                "sha256": "s",
                "detections": "as",
                "defs_version": "s",
                "reason_code": "s",
            },
        )
        self.assertEqual(
            wb.NOT_INSPECTED,
            ("nsis", "inno", "msi", "upx", "tar", "rar", "iso", "gzip", "xz", "zstd"),
        )
        for fmt in wb.NOT_INSPECTED:
            self.assertIn(f"`{fmt}`", doc)

        self.assertEqual(wd.MAX_STATUS_APPS, 8)
        self.assertEqual(wd.MAX_STATUS_NAMES, 8)
        self.assertEqual(wd.MAX_STATUS_NAME_LEN, 128)
        self.assertEqual(wd.RECORD_WRITE_INTERVAL, 10.0)
        self.assertEqual(wd.STATUS_SIGNAL_INTERVAL, 1.0)
        self.assertEqual(wd.SELF_CHECK_AFTER, 3)
        self.assertEqual(wd.SELF_CHECK_BACKOFF, (5.0, 10.0, 20.0, 40.0, 60.0))
        self.assertEqual(wd.SELF_CHECK_TIMEOUT, 2.0)
        self.assertEqual(wd.MAX_DBUS_AMSI_BUFFER, 1024 * 1024)

        # Bus policy restricts non-root callers strictly to Scan (wcos-app) and GetStatus (wcos-users).
        pol = ET.fromstring(DBUS_POLICY_CONF.read_text(encoding="utf-8"))
        app_policy = pol.find("./policy[@group='wcos-app']")
        users_policy = pol.find("./policy[@group='wcos-users']")
        self.assertIsNotNone(app_policy)
        self.assertIsNotNone(users_policy)
        app_members = {
            a.attrib.get("send_member")
            for a in app_policy.findall("allow")
            if a.attrib.get("send_interface") == wd.IFACE
        }
        users_members = {
            a.attrib.get("send_member")
            for a in users_policy.findall("allow")
            if a.attrib.get("send_interface") == wd.IFACE
        }
        self.assertEqual(app_members, {"Scan"})
        self.assertEqual(users_members, {"GetStatus"})

    def test_verifier_cli_contract_exit_codes_and_rejection_codes(self) -> None:
        doc = VERIFIER_CONTRACT_DOC.read_text(encoding="utf-8")
        main_rs = RUST_MAIN_RS.read_text(encoding="utf-8")
        error_rs = RUST_ERROR_RS.read_text(encoding="utf-8")
        keys_rs = RUST_KEYS_RS.read_text(encoding="utf-8")

        # Memory-safety & default trust-anchor directory parity.
        self.assertIn("#![forbid(unsafe_code)]", main_rs)
        self.assertIn('DEFAULT_KEYS_DIR: &str = "/usr/lib/wcos/security/keys"', keys_rs)
        self.assertIn("/usr/lib/wcos/security/keys", doc)

        # All documented CLI flags exist in main.rs.
        for flag in (
            "--source",
            "--keys",
            "--highest-sequence",
            "--last-time",
            "--now",
            "--version",
        ):
            self.assertIn(flag, doc)
            self.assertIn(f'"{flag}"', main_rs)

        # Exit code table (0/1/2) documented and implemented.
        self.assertIn("| 0 | verified |", doc)
        self.assertIn("| 1 | rejected |", doc)
        self.assertIn("| 2 | usage or operational error |", doc)
        self.assertIn("ExitCode::from(0)", main_rs.replace("ExitCode::SUCCESS", "ExitCode::from(0)"))
        self.assertIn("ExitCode::from(1)", main_rs)
        self.assertIn("ExitCode::from(2)", main_rs)

        # Exact 1:1 parity between documented rejection + operational codes and Rust Code::as_str.
        rust_codes = set(re.findall(r'Code::\w+\s*=>\s*"([a-z_]+)"', error_rs))
        expected_rejection_codes = {
            "bad_signature_file",
            "unknown_key",
            "bad_signature",
            "bad_manifest",
            "unsupported_engine",
            "rollback",
            "expired",
            "not_yet_valid",
            "clock",
            "file_mismatch",
            "corrupt",
        }
        self.assertEqual(rust_codes, expected_rejection_codes | {"io"})
        for code in sorted(expected_rejection_codes | {"io"}):
            self.assertIn(f"`{code}`", doc)
        self.assertIn("matches!(self, Code::Io)", error_rs)

    def test_event_producer_contract_schema_and_wine_attribution_bounds(self) -> None:
        doc = EVENT_PRODUCER_DOC.read_text(encoding="utf-8")

        self.assertEqual(ec.SCHEMA_V1, "wcos.security.event.v1")
        self.assertIn("wcos.security.event.v1", doc)
        self.assertEqual(ec.VALID_SOURCES, frozenset({"bpf_lsm", "fanotify"}))
        self.assertEqual(
            ec.VALID_PRODUCER_KINDS,
            frozenset(
                {"exec", "fork", "exit", "rename", "unlink", "connect", "write", "open_exec_perm"}
            ),
        )
        self.assertEqual(
            ec.ALLOWED_WINE_KEYS,
            frozenset({"pid", "wineserver_pid", "prefix", "pe_path"}),
        )

        # Documented bounds: 16384-byte JSONL line cap and 1024-entry WineProcessMap cap.
        sig_line = inspect.signature(ec.parse_producer_line)
        self.assertEqual(sig_line.parameters["max_line_bytes"].default, 16384)
        self.assertIn("16384", doc)
        sig_map = inspect.signature(ec.WineProcessMap.__init__)
        self.assertEqual(sig_map.parameters["max_entries"].default, 1024)
        self.assertIn("max_entries=1024", doc)

        # Fail-closed rejections: oversize line, NUL byte, NaN/Infinity, bad schema/source/kind,
        # unknown key, and mismatched wine.pid != pid.
        with self.assertRaises(ValueError):
            ec.parse_producer_line(b"{" + b" " * 16385 + b"}")
        with self.assertRaises(ValueError):
            ec.parse_producer_line(b'{"schema":"wcos.security.event.v1"}\x00')
        with self.assertRaises(ValueError):
            ec.parse_producer_line(
                b'{"schema":"wcos.security.event.v1","ts":NaN,"source":"bpf_lsm","kind":"exec","pid":10}'
            )
        for bad_obj in (
            {"schema": "wrong.v9", "ts": 1.0, "source": "bpf_lsm", "kind": "exec", "pid": 10},
            {"schema": ec.SCHEMA_V1, "ts": 1.0, "source": "netlink", "kind": "exec", "pid": 10},
            {"schema": ec.SCHEMA_V1, "ts": 1.0, "source": "bpf_lsm", "kind": "bogus", "pid": 10},
            {
                "schema": ec.SCHEMA_V1,
                "ts": 1.0,
                "source": "bpf_lsm",
                "kind": "exec",
                "pid": 10,
                "extra_untrusted": True,
            },
            {
                "schema": ec.SCHEMA_V1,
                "ts": 1.0,
                "source": "bpf_lsm",
                "kind": "exec",
                "pid": 10,
                "wine": {
                    "pid": 99,
                    "wineserver_pid": 5,
                    "prefix": "/tmp/pfx",
                    "pe_path": "C:\\app.exe",
                },
            },
        ):
            with self.assertRaises(ValueError):
                ec.parse_producer_line(json.dumps(bad_obj).encode("utf-8"))

        # Valid Wine attribution: LRU bound, fork inheritance, and immediate exit cleanup.
        wmap = ec.WineProcessMap(max_entries=2)
        info1 = ec.WineProcessInfo(
            pid=100, wineserver_pid=50, prefix="/tmp/w1", pe_path="C:\\Program Files\\App\\Tool.exe"
        )
        info2 = ec.WineProcessInfo(
            pid=101, wineserver_pid=50, prefix="/tmp/w1", pe_path="C:\\Program Files\\App\\Two.exe"
        )
        info3 = ec.WineProcessInfo(
            pid=102, wineserver_pid=50, prefix="/tmp/w1", pe_path="C:\\Program Files\\App\\Three.exe"
        )
        wmap.put(info1)
        wmap.put(info2)
        wmap.put(info3)
        self.assertIsNone(wmap.get(100))  # evicted by LRU cap=2
        self.assertIsNotNone(wmap.get(101))
        self.assertIsNotNone(wmap.get(102))

        consumer = ec.EventConsumer(max_wine_entries=8)
        exec_rec = {
            "schema": ec.SCHEMA_V1,
            "ts": 1734470400.0,
            "source": "bpf_lsm",
            "kind": "exec",
            "pid": 4201,
            "ppid": 4180,
            "uid": 1000,
            "exe": "/usr/bin/wine64",
            "wine": {
                "pid": 4201,
                "wineserver_pid": 4180,
                "prefix": "/tmp/wcos-wine",
                "pe_path": "C:\\Program Files\\7-Zip\\7z.exe",
            },
        }
        consumer.consume_record(exec_rec)
        fork_rec = {
            "schema": ec.SCHEMA_V1,
            "ts": 1734470401.0,
            "source": "bpf_lsm",
            "kind": "fork",
            "pid": 4202,
            "ppid": 4201,
            "uid": 1000,
        }
        consumer.consume_record(fork_rec)
        inherited = consumer.wine_map.get(4202)
        self.assertIsNotNone(inherited)
        self.assertEqual(inherited.prefix, "/tmp/wcos-wine")
        self.assertEqual(inherited.wineserver_pid, 4180)

        exit_rec = {
            "schema": ec.SCHEMA_V1,
            "ts": 1734470402.0,
            "source": "bpf_lsm",
            "kind": "exit",
            "pid": 4202,
        }
        consumer.consume_record(exit_rec)
        self.assertIsNone(consumer.wine_map.get(4202))

    def test_engine_broker_ipc_framing_and_sandbox_contract(self) -> None:
        doc = ENGINE_IPC_DOC.read_text(encoding="utf-8")

        # Framing & sandbox constants match ENGINE_BROKER_IPC.md.
        self.assertEqual(ipc.PROTO, 1)
        self.assertEqual(ipc.MAX_MSG, 1024 * 1024)
        self.assertEqual(ipc.MAX_FDS, 1)
        self.assertEqual(wb.REQUIRED_SANDBOX, ("rlimits", "no_new_privs", "seccomp"))
        self.assertEqual(wb.ENGINES, {"yara", "sha256"})
        self.assertIn("1 MiB", doc)
        self.assertIn("rlimits", doc)
        self.assertIn("no_new_privs", doc)
        self.assertIn("seccomp", doc)
        self.assertIn("500 requests", doc)
        self.assertIn("--test-probes", doc)

        # Worker recycle cap is 500 requests.
        sig_broker = inspect.signature(wb.Engine.__init__)
        self.assertEqual(sig_broker.parameters["max_requests"].default, 500)

        # validate_result rebuilds verdicts fail-closed: unknown verdict or bad sha256 rejected.
        good = wb.validate_result(
            {
                "verdict": "clean",
                "sha256": "0" * 64,
                "size": 12,
                "detections": [],
                "defs_version": "test-1",
            },
            "sample.bin",
        )
        self.assertEqual(good["verdict"], "clean")
        self.assertEqual(good["sha256"], "0" * 64)

        for bad_res in (
            {"verdict": "allow_all", "sha256": "0" * 64, "size": 1, "detections": []},
            {"verdict": "clean", "sha256": "not-hex", "size": 1, "detections": []},
            {"verdict": "clean", "sha256": "0" * 64, "size": 1, "detections": [{"engine": "yara", "name": "hit"}]},
            {"verdict": "malicious", "sha256": "0" * 64, "size": 1, "detections": []},
            "not-a-dict",
        ):
            with self.assertRaises(ipc.IpcError):
                wb.validate_result(bad_res, "sample.bin")

    def test_zero_network_imports_ast(self) -> None:
        # Pure-logic modules and this test file must have zero network imports.
        pure_targets = (
            Path(__file__).resolve(),
            PROTO_DIR / "event_consumer.py",
            PROTO_DIR / "behavioural_rules.py",
            PROTO_DIR / "behavioural_cli.py",
        )
        for py_path in pure_targets:
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            found: list[str] = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.split(".", 1)[0] in FORBIDDEN_NET_MODULES:
                            found.append(alias.name)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    if node.module.split(".", 1)[0] in FORBIDDEN_NET_MODULES:
                        found.append(node.module)
            self.assertEqual(found, [], f"forbidden network imports in {py_path}: {found}")

        # Local-only AF_UNIX IPC module must never reference AF_INET/AF_INET6 or HTTP clients.
        ipc_src = (PROTO_DIR / "ipc.py").read_text(encoding="utf-8")
        for forbidden in ("AF_INET", "AF_INET6", "urllib", "http.client", "requests"):
            self.assertNotIn(forbidden, ipc_src)


if __name__ == "__main__":
    unittest.main()
