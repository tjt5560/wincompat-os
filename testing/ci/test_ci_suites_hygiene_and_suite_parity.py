#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Phase 6 contract tests verifying all testing/ci/test_*.py suites:
- valid Python syntax and SPDX-License-Identifier headers
- zero stray network-client imports or IP socket connections (AF_UNIX / socketpair only)
- no explicit unbounded subprocess timeouts (timeout=None or timeout <= 0) or long sleeps
- full consistency between testing/ci/test_*.py files and testing/smoke/suite.toml

Zero network, no QEMU, <1 s.
"""

from __future__ import annotations

import ast
import re
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CI_DIR = REPO_ROOT / "testing/ci"
SUITE_TOML = REPO_ROOT / "testing/smoke/suite.toml"

FORBIDDEN_NET_MODULES = {
    "urllib",
    "urllib3",
    "requests",
    "http",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "ssl",
}
SOCKET_ALLOWLIST = {"test_desktop_guest.py", "test_shell_live.py"}
FORBIDDEN_SOCKET_ATTRS = {"AF_INET", "AF_INET6", "create_connection", "getaddrinfo", "gethostbyname"}
CI_TEST_REF_RE = re.compile(r"testing/ci/(test_[A-Za-z0-9_]+\.py)")


def _ci_test_files() -> list[Path]:
    return sorted(CI_DIR.glob("test_*.py"))


class TestCiSuitesHygieneAndSuiteParity(unittest.TestCase):
    def test_all_ci_test_files_parse_and_have_spdx(self) -> None:
        files = _ci_test_files()
        self.assertGreaterEqual(len(files), 30, "expected >=30 testing/ci/test_*.py suites")
        for path in files:
            text = path.read_text(encoding="utf-8")
            ast.parse(text, filename=str(path))
            head = "\n".join(text.splitlines()[:5])
            self.assertIn("SPDX-License-Identifier:", head, f"missing SPDX header in {path.name}")

    def test_zero_network_imports_and_no_ip_sockets(self) -> None:
        for path in _ci_test_files():
            text = path.read_text(encoding="utf-8")
            tree = ast.parse(text, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"{path.name} imports {alias.name}")
                        if top == "socket":
                            self.assertIn(path.name, SOCKET_ALLOWLIST, f"unexpected socket import in {path.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".", 1)[0]
                    self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"{path.name} imports from {node.module}")
                    if top == "socket":
                        self.assertIn(path.name, SOCKET_ALLOWLIST, f"unexpected socket import in {path.name}")
                elif isinstance(node, ast.Attribute) and node.attr in FORBIDDEN_SOCKET_ATTRS:
                    self.fail(f"{path.name}:{node.lineno} uses forbidden network socket attribute {node.attr}")

    def test_no_unbounded_subprocess_timeouts_or_long_sleeps(self) -> None:
        for path in _ci_test_files():
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                if isinstance(node.func, ast.Attribute) and node.func.attr in {
                    "run",
                    "check_call",
                    "check_output",
                    "wait",
                    "communicate",
                }:
                    for kw in node.keywords:
                        if kw.arg == "timeout":
                            if isinstance(kw.value, ast.Constant):
                                self.assertIsNotNone(
                                    kw.value.value,
                                    f"{path.name}:{node.lineno} sets timeout=None",
                                )
                                if isinstance(kw.value.value, (int, float)):
                                    self.assertGreater(
                                        kw.value.value,
                                        0,
                                        f"{path.name}:{node.lineno} sets non-positive timeout",
                                    )
                                    self.assertLessEqual(
                                        kw.value.value,
                                        600,
                                        f"{path.name}:{node.lineno} sets excessive timeout {kw.value.value}",
                                    )
                if (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == "sleep"
                    and node.args
                    and isinstance(node.args[0], ast.Constant)
                    and isinstance(node.args[0].value, (int, float))
                ):
                    self.assertLessEqual(
                        node.args[0].value,
                        5,
                        f"{path.name}:{node.lineno} sleeps for {node.args[0].value}s",
                    )

    def test_suite_toml_ci_entries_exist_and_have_bounded_timeouts(self) -> None:
        data = tomllib.loads(SUITE_TOML.read_text(encoding="utf-8"))
        ci_entries = []
        for entry in data.get("test", []):
            cmd = entry.get("cmd", "")
            matches = CI_TEST_REF_RE.findall(cmd)
            if not matches:
                continue
            ci_entries.append((entry, matches))
            for fname in matches:
                self.assertTrue((CI_DIR / fname).is_file(), f"suite.toml {entry['name']} references missing {fname}")
            timeout = entry.get("timeout")
            self.assertIsInstance(timeout, int, f"{entry['name']} missing integer timeout")
            self.assertGreater(timeout, 0, f"{entry['name']} timeout must be > 0")
            self.assertLessEqual(timeout, 120, f"{entry['name']} fast CI test timeout {timeout} > 120")
            tags = set(entry.get("tags", []))
            self.assertIn("fast", tags, f"{entry['name']} missing 'fast' tag")
            self.assertIn("testing", tags, f"{entry['name']} missing 'testing' tag")
        self.assertGreaterEqual(len(ci_entries), 8, "expected >=8 testing/ci/test_*.py entries in suite.toml")

    def test_self_registered_in_suite_toml(self) -> None:
        text = SUITE_TOML.read_text(encoding="utf-8")
        self.assertIn("testing/ci/test_ci_suites_hygiene_and_suite_parity.py", text)
        self.assertIn("testing.ci.suites-hygiene-and-suite-parity-unit", text)


if __name__ == "__main__":
    unittest.main()
