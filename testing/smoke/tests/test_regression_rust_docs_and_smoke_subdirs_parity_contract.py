#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline/bare-metal parity, SPDX, and zero-PII/telemetry contract for
testing/{regression,rust,docs}/ and testing/smoke/{corpus,desktop,network,phase1}/.
"""

import ast
import pathlib
import re
import subprocess
import tomllib
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
TARGET_DIRS = (
    "testing/regression",
    "testing/rust",
    "testing/docs",
    "testing/smoke/corpus",
    "testing/smoke/desktop",
    "testing/smoke/network",
    "testing/smoke/phase1",
)
FORBIDDEN_NET_IMPORTS = frozenset({
    "urllib",
    "urllib3",
    "requests",
    "http",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "xmlrpc",
})
ALLOWED_SOCKET_FILES = frozenset({
    "testing/smoke/desktop/guest_desktop.py",
    "testing/smoke/network/guest_network.py",
})
FORBIDDEN_PATH_PATTERNS = (
    re.compile("/" + "workspace" + "/" + "scratch" + "/"),
    re.compile("C:" + "\\\\" + "Users" + "\\\\" + "(?!wcos-app" + "\\\\" + ")", re.IGNORECASE),
    re.compile("C:" + "\\\\" + "WCOS" + "-VM", re.IGNORECASE),
    re.compile("WCOS" + "-Stage"),
)


def _iter_target_files():
    out = []
    for rel_dir in TARGET_DIRS:
        base = REPO / rel_dir
        for p in sorted(base.iterdir()):
            if p.is_file():
                out.append(p)
    return out


class TestRegressionRustDocsAndSmokeSubdirsParityContract(unittest.TestCase):
    def test_spdx_headers_complete(self):
        missing = []
        for p in _iter_target_files():
            txt = p.read_text(encoding="utf-8")
            first = txt.splitlines()[0] if txt.splitlines() else ""
            is_sh = p.suffix == ".sh" or first.startswith("#!/bin/sh") or first.startswith("#!/usr/bin/env bash")
            if p.suffix in {".py", ".toml", ".service", ".conf", ".rs"} or is_sh:
                head = "\n".join(txt.splitlines()[:8])
                if "SPDX-License-Identifier:" not in head:
                    missing.append(p.relative_to(REPO).as_posix())
        self.assertEqual(missing, [], f"Missing SPDX headers: {missing}")

    def test_python_and_shell_offline_hygiene(self):
        for p in _iter_target_files():
            rel = p.relative_to(REPO).as_posix()
            txt = p.read_text(encoding="utf-8")
            first = txt.splitlines()[0] if txt.splitlines() else ""
            if p.suffix == ".py":
                tree = ast.parse(txt, filename=rel)
                for node in ast.walk(tree):
                    mods = []
                    if isinstance(node, ast.Import):
                        mods = [a.name.split(".")[0] for a in node.names]
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        mods = [node.module.split(".")[0]]
                    for m in mods:
                        self.assertNotIn(m, FORBIDDEN_NET_IMPORTS, f"Forbidden network import {m} in {rel}")
                        if m == "socket":
                            self.assertIn(rel, ALLOWED_SOCKET_FILES, f"Unexpected socket import in {rel}")
                if rel == "testing/smoke/desktop/guest_desktop.py":
                    self.assertNotIn("AF_INET", txt)
                if rel == "testing/smoke/network/guest_network.py":
                    self.assertIn("updates.wcos-test.invalid", txt)
                    self.assertIn('HOST, MARK_PORT, MARK = "10.0.2.2"', txt)
            elif p.suffix == ".sh" or first.startswith("#!/bin/sh"):
                proc = subprocess.run(["sh", "-n", str(p)], capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, f"sh -n failed for {rel}: {proc.stderr}")

    def test_zero_personal_or_host_paths(self):
        hits = []
        for p in _iter_target_files():
            rel = p.relative_to(REPO).as_posix()
            txt = p.read_text(encoding="utf-8")
            for pat in FORBIDDEN_PATH_PATTERNS:
                if pat.search(txt):
                    hits.append((rel, pat.pattern))
        self.assertEqual(hits, [], f"Forbidden host/personal paths found: {hits}")

    def test_rust_deny_toml_and_systemd_units_parity(self):
        deny_path = REPO / "testing/rust/deny.toml"
        data = tomllib.loads(deny_path.read_text(encoding="utf-8"))
        allow = data.get("licenses", {}).get("allow", [])
        self.assertTrue(len(allow) >= 5, "deny.toml [licenses].allow must be populated")
        self.assertIn("MIT", allow)
        self.assertIn("Apache-2.0", allow)

        services = [p for p in _iter_target_files() if p.suffix == ".service"]
        self.assertEqual(len(services), 6)
        for svc in services:
            txt = svc.read_text(encoding="utf-8")
            rel = svc.relative_to(REPO).as_posix()
            self.assertIn("[Unit]", txt, rel)
            self.assertIn("[Service]", txt, rel)
            self.assertIn("Description=", txt, rel)
            self.assertIn("test-only", txt, rel)


if __name__ == "__main__":
    unittest.main()
