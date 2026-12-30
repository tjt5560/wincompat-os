# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Cross-team host-only subprocess & offline-module hygiene contract tests.

Verifies across all tracked Python tools in kernel/systemd-image/, installer/,
compat/apps/, security/scanner-proto/, and testing/:
- Zero subprocess calls with shell=True.
- Every tracked Python tool carries an approved SPDX header (MPL-2.0 or
  pre-existing MIT), and all Phase 6/7 offline tools carry strict MPL-2.0.
- Strict AST zero-network imports on all offline tools, with an explicit,
  minimal allowlist for opt-in HTTPS update check and local AF_UNIX/QMP IPC.
"""

from __future__ import annotations

import ast
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

TOOL_PREFIXES = (
    "kernel/systemd-image/",
    "installer/",
    "compat/apps/",
    "security/scanner-proto/",
    "testing/",
)

APPROVED_SPDX = (
    "SPDX-License-Identifier: MPL-2.0",
    "SPDX-License-Identifier: MIT",
)

FORBIDDEN_NET_MODULES = frozenset(
    {"urllib", "http", "requests", "httpx", "aiohttp", "socket", "ftplib", "smtplib", "ssl", "xmlrpc"}
)

# Explicit, pinned allowlist for modules that legitimately use opt-in HTTPS or local AF_UNIX / QMP sockets.
ALLOWED_NET_IMPORTS: dict[str, frozenset[str]] = {
    "compat/apps/desktop/guest_npp.py": frozenset({"socket"}),
    "kernel/systemd-image/desktop/wcos_security_status_publisher.py": frozenset({"socket"}),
    "kernel/systemd-image/host-watch.py": frozenset({"socket"}),
    "kernel/systemd-image/stall-watch.py": frozenset({"socket"}),
    "security/scanner-proto/engine_worker.py": frozenset({"socket"}),
    "security/scanner-proto/guest_firewall_collector/verify_firewall_collector.py": frozenset({"socket"}),
    "security/scanner-proto/guest_update_check/guest_update_privacy.py": frozenset({"socket", "ssl"}),
    "security/scanner-proto/ipc.py": frozenset({"socket"}),
    "security/scanner-proto/pe_scan_service.py": frozenset({"socket"}),
    "security/scanner-proto/privacy_indicators.py": frozenset({"socket"}),
    "security/scanner-proto/wcos_broker.py": frozenset({"socket"}),
    "security/scanner-proto/wcos_dbus.py": frozenset({"socket"}),
    "security/scanner-proto/wcos_open_gate.py": frozenset({"socket"}),
    "security/scanner-proto/wcos_update_check.py": frozenset({"http", "ssl"}),
    "testing/smoke/desktop/guest_desktop.py": frozenset({"socket"}),
    "testing/smoke/desktop_screenshot.py": frozenset({"socket"}),
    "testing/smoke/network/guest_network.py": frozenset({"socket"}),
    "testing/smoke/network_quiet.py": frozenset({"socket"}),
    "testing/smoke/shell_quiet.py": frozenset({"socket"}),
    "testing/smoke/shell_scroll.py": frozenset({"socket"}),
    "testing/smoke/smoke.py": frozenset({"socket"}),
}


def _tracked_tool_py_files() -> list[str]:
    out = subprocess.check_output(["git", "-C", str(REPO_ROOT), "ls-files"], text=True, timeout=20)
    files: list[str] = []
    for rel in out.splitlines():
        if not rel.startswith(TOOL_PREFIXES) or not rel.endswith(".py"):
            continue
        p = REPO_ROOT / rel
        if not p.is_file() or p.is_symlink():
            continue
        if "tests" in p.parts or p.name.startswith("test_") or "fuzz_" in p.name:
            continue
        files.append(rel)
    return sorted(files)


class SubprocessAndOfflineModuleHygieneContractTests(unittest.TestCase):
    def test_zero_shell_true_across_cross_team_python_tools(self) -> None:
        files = _tracked_tool_py_files()
        self.assertGreater(len(files), 50)
        violations: list[str] = []
        for rel in files:
            txt = (REPO_ROOT / rel).read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(txt, filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            violations.append(f"{rel}:{node.lineno}")
        self.assertEqual(violations, [], f"Found forbidden shell=True calls: {violations}")

    def test_approved_spdx_headers_across_cross_team_python_tools(self) -> None:
        files = _tracked_tool_py_files()
        missing: list[str] = []
        for rel in files:
            head = "\n".join((REPO_ROOT / rel).read_text(encoding="utf-8", errors="replace").splitlines()[:6])
            if not any(tag in head for tag in APPROVED_SPDX):
                missing.append(rel)
        self.assertEqual(missing, [], f"Missing approved SPDX header (MPL-2.0/MIT): {missing}")

    def test_offline_tools_have_zero_unexpected_network_imports(self) -> None:
        files = _tracked_tool_py_files()
        violations: list[str] = []
        for rel in files:
            txt = (REPO_ROOT / rel).read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(txt, filename=rel)
            roots: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        roots.add(alias.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom) and node.module:
                    roots.add(node.module.split(".")[0])
            net_used = roots & FORBIDDEN_NET_MODULES
            allowed = ALLOWED_NET_IMPORTS.get(rel, frozenset())
            unexpected = sorted(net_used - allowed)
            if unexpected:
                violations.append(f"{rel}: {unexpected}")
        self.assertEqual(violations, [], f"Unexpected network imports in offline tools: {violations}")

    def test_status_publisher_socket_is_local_systemd_notification(self) -> None:
        rel = "kernel/systemd-image/desktop/wcos_security_status_publisher.py"
        tree = ast.parse((REPO_ROOT / rel).read_text(encoding="utf-8"), filename=rel)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split(".")[0] == "socket":
                        self.assertEqual((alias.name, alias.asname), ("socket", None))
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotEqual(node.module.split(".")[0], "socket")

        functions = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}
        self.assertIn("notify_ready", functions)
        notify = functions["notify_ready"]
        local_nodes = set(ast.walk(notify))
        attributes = {
            n for n in ast.walk(tree)
            if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "socket"
        }
        self.assertTrue(attributes)
        for node in attributes:
            self.assertIn(node, local_nodes, f"socket use outside notify_ready: line {node.lineno}")
        self.assertEqual(
            {n.attr for n in attributes},
            {"socket", "AF_UNIX", "SOCK_DGRAM"},
        )
        attribute_bases = {n.value for n in attributes}
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and node.id == "socket":
                self.assertIn(node, attribute_bases, f"indirect socket use: line {node.lineno}")

        calls = [
            n for n in ast.walk(notify)
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
            and isinstance(n.func.value, ast.Name) and n.func.value.id == "socket"
            and n.func.attr == "socket"
        ]
        self.assertEqual(len(calls), 1)
        self.assertEqual(
            [ast.unparse(arg) for arg in calls[0].args],
            ["socket.AF_UNIX", "socket.SOCK_DGRAM"],
        )
        self.assertEqual(calls[0].keywords, [])
        self.assertIn("os.environ.get('NOTIFY_SOCKET')", ast.unparse(notify))

    def test_firewall_collector_verifier_only_checks_socket_restrictions(self) -> None:
        rel = "security/scanner-proto/guest_firewall_collector/verify_firewall_collector.py"
        tree = ast.parse((REPO_ROOT / rel).read_text(encoding="utf-8"), filename=rel)
        functions = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}
        self.assertIn("reader_child", functions)
        reader = functions["reader_child"]
        local_nodes = set(ast.walk(reader))
        imports = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split(".")[0] == "socket":
                        imports.append(node)
                        self.assertEqual((alias.name, alias.asname), ("socket", None))
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotEqual(node.module.split(".")[0], "socket")
        self.assertEqual(len(imports), 1)
        self.assertIn(imports[0], local_nodes)

        attributes = [
            n for n in ast.walk(tree)
            if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "socket"
        ]
        for node in attributes:
            self.assertIn(node, local_nodes, f"socket use outside reader_child: line {node.lineno}")
        self.assertEqual(
            {n.attr for n in attributes},
            {"socket", "AF_INET", "AF_INET6", "AF_NETLINK", "AF_UNIX", "SOCK_STREAM", "SOCK_RAW"},
        )
        bases = {n.value for n in attributes}
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and node.id == "socket":
                self.assertIn(node, bases, f"indirect socket use: line {node.lineno}")

        # The reader isolates itself and restricts sockets before opening any.
        self.assertEqual(
            [ast.unparse(n) for n in reader.body[:4]],
            ["import runpy", "import socket", "isolate()", "restrict_sockets()"],
        )
        calls = [
            n for n in ast.walk(reader)
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
            and isinstance(n.func.value, ast.Name) and n.func.value.id == "socket"
        ]
        self.assertEqual(
            [ast.unparse(n) for n in sorted(calls, key=lambda n: n.lineno)],
            ["socket.socket(family, kind)", "socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)"],
        )
        for node in ast.walk(reader):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                self.assertNotIn(
                    node.func.attr,
                    {"connect", "connect_ex", "bind", "listen", "send", "sendto", "sendall", "sendmsg"},
                )

    def test_self_zero_network_imports(self) -> None:
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=str(Path(__file__)))
        roots: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    roots.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                roots.add(node.module.split(".")[0])
        self.assertEqual(roots & FORBIDDEN_NET_MODULES, set())


if __name__ == "__main__":
    unittest.main()
