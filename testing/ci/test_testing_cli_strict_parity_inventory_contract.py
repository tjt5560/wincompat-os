#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only regression guard asserting 100% of tracked non-test testing/**/*.py
CLI modules enforce os.umask(0o077), SPDX headers, and zero-network AST hygiene.
"""

from __future__ import annotations

import ast
import pathlib
import subprocess
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
FORBIDDEN_NET_MODULES = frozenset(
    {
        "urllib",
        "http",
        "ftplib",
        "smtplib",
        "requests",
        "httpx",
        "aiohttp",
        "paramiko",
        "xmlrpc",
    }
)
# Pinned allowlist of testing/smoke modules that use local AF_UNIX / QMP /
# guest-isolation socket checks only (never outbound internet).
ALLOWED_LOCAL_SOCKET_MODULES = frozenset(
    {
        "testing/smoke/desktop/guest_desktop.py",
        "testing/smoke/desktop_screenshot.py",
        "testing/smoke/network/guest_network.py",
        "testing/smoke/network_quiet.py",
        "testing/smoke/shell_quiet.py",
        "testing/smoke/shell_scroll.py",
        "testing/smoke/smoke.py",
    }
)


def _tracked_nontest_testing_py() -> list[str]:
    out = subprocess.check_output(
        ["git", "ls-files", "testing/"],
        cwd=str(REPO_ROOT),
        text=True,
    ).splitlines()
    res: list[str] = []
    for rel in out:
        if not rel.endswith(".py"):
            continue
        p = pathlib.Path(rel)
        if p.name.startswith("test_") or "/tests/" in rel or rel.startswith("testing/contracts/"):
            continue
        res.append(rel)
    return sorted(res)


class TestingCliStrictParityInventoryTest(unittest.TestCase):
    def test_all_testing_cli_modules_enforce_umask_and_spdx(self) -> None:
        files = _tracked_nontest_testing_py()
        self.assertGreaterEqual(len(files), 34)
        missing_umask: list[str] = []
        missing_spdx: list[str] = []
        cli_count = 0
        for rel in files:
            src = (REPO_ROOT / rel).read_text(encoding="utf-8")
            head = "\n".join(src.splitlines()[:5])
            if "SPDX-License-Identifier:" not in head:
                missing_spdx.append(rel)
            tree = ast.parse(src, filename=rel)
            if any(isinstance(n, ast.FunctionDef) and n.name == "main" for n in tree.body):
                cli_count += 1
                if "os.umask(0o077)" not in src:
                    missing_umask.append(rel)
        self.assertGreaterEqual(cli_count, 34)
        self.assertEqual(missing_spdx, [], f"Missing SPDX headers: {missing_spdx}")
        self.assertEqual(missing_umask, [], f"Testing CLIs missing os.umask(0o077): {missing_umask}")

    def test_all_testing_nontest_modules_enforce_zero_network_ast(self) -> None:
        files = _tracked_nontest_testing_py()
        bad_net: list[tuple[str, list[str]]] = []
        bad_socket: list[str] = []
        for rel in files:
            src = (REPO_ROOT / rel).read_text(encoding="utf-8")
            tree = ast.parse(src, filename=rel)
            roots: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        roots.add(alias.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom) and node.module:
                    roots.add(node.module.split(".")[0])
            net = sorted(roots & FORBIDDEN_NET_MODULES)
            if net:
                bad_net.append((rel, net))
            if "socket" in roots and rel not in ALLOWED_LOCAL_SOCKET_MODULES:
                bad_socket.append(rel)
        self.assertEqual(bad_net, [], f"Forbidden network imports: {bad_net}")
        self.assertEqual(bad_socket, [], f"Unapproved socket imports: {bad_socket}")


if __name__ == "__main__":
    unittest.main()
