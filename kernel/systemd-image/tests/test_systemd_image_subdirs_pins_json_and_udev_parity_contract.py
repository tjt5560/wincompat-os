#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline parity & SPDX contract for kernel/systemd-image subdirs, .gitignore, pins JSON, and udev rules."""

from __future__ import annotations

import ast
import json
import os
import py_compile
import re
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SI_DIR = REPO_ROOT / "kernel/systemd-image"
FORBIDDEN_PY_NET = frozenset({
    "urllib",
    "urllib3",
    "requests",
    "httpx",
    "aiohttp",
    "http",
    "ftplib",
    "smtplib",
    "socket",
})
HOST_BOX_RE = re.compile(r"/home/" + r"box\b")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
REV_RE = re.compile(r"^[0-9a-f]{7,40}$")


def _tracked_files() -> list[str]:
    res = subprocess.run(
        [
            "git",
            "ls-files",
            "kernel/systemd-image/.gitignore",
            "kernel/systemd-image/desktop/",
            "kernel/systemd-image/guest/",
            "kernel/systemd-image/udev/",
            "kernel/systemd-image/wine/",
            "kernel/systemd-image/open-hook-compare/",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    return [f for f in res.stdout.splitlines() if f]


STATUS_PUBLISHER = "kernel/systemd-image/desktop/wcos_security_status_publisher.py"


def _check_local_notifications(tree: ast.Module) -> None:
    """Restrict the status publisher's socket use to local Unix datagram notifications."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] == "socket":
                    assert (alias.name, alias.asname) == ("socket", None), "aliased socket import"
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module.split(".")[0] != "socket", "direct socket import"

    functions = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "notify_ready"]
    assert len(functions) == 1, "expected one notify_ready function"
    notify = functions[0]
    local_nodes = set(ast.walk(notify))
    attributes = {
        n for n in ast.walk(tree)
        if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "socket"
    }
    assert attributes, "missing local notification socket"
    for node in attributes:
        assert node in local_nodes, f"socket use outside notify_ready: line {node.lineno}"
    assert {n.attr for n in attributes} == {"socket", "AF_UNIX", "SOCK_DGRAM"}, "non-local socket use"
    bases = {n.value for n in attributes}
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id == "socket":
            assert node in bases, f"indirect socket use: line {node.lineno}"
    calls = [
        n for n in ast.walk(notify)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
        and isinstance(n.func.value, ast.Name) and n.func.value.id == "socket"
        and n.func.attr == "socket"
    ]
    assert len(calls) == 1, "expected one notification socket"
    assert [ast.unparse(arg) for arg in calls[0].args] == ["socket.AF_UNIX", "socket.SOCK_DGRAM"], (
        "notification socket must be a Unix datagram socket"
    )
    assert not calls[0].keywords, "unexpected notification socket arguments"
    assert "os.environ.get('NOTIFY_SOCKET')" in ast.unparse(notify), "missing systemd notification address"


def _check_network_imports(rel: str, tree: ast.Module) -> None:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                root = a.name.split(".", 1)[0]
                if root == "socket" and rel == STATUS_PUBLISHER:
                    _check_local_notifications(tree)
                    continue
                assert root not in FORBIDDEN_PY_NET, f"{rel}: forbidden network import {a.name}"
        elif isinstance(node, ast.ImportFrom) and node.module:
            root = node.module.split(".", 1)[0]
            assert root not in FORBIDDEN_PY_NET, f"{rel}: forbidden network import {node.module}"


class TestSystemdImageSubdirsPinsJsonAndUdevParityContract(unittest.TestCase):
    def test_all_tracked_files_spdx_modes_syntax_and_zero_net_or_host_path(self) -> None:
        files = _tracked_files()
        self.assertGreaterEqual(len(files), 49)

        for rel in files:
            p = REPO_ROOT / rel
            txt = p.read_text(encoding="utf-8", errors="replace")
            self.assertIsNone(HOST_BOX_RE.search(txt), f"{rel}: leaked host path")
            if not rel.endswith(".json"):
                self.assertIn("SPDX-License-Identifier:", txt[:250], f"{rel}: missing SPDX")
            if txt.startswith("#!"):
                self.assertTrue(os.access(p, os.X_OK), f"{rel}: shebang file must be 0755")

            if rel.endswith(".py"):
                py_compile.compile(str(p), doraise=True)
                tree = ast.parse(txt, filename=rel)
                _check_network_imports(rel, tree)
            elif rel.endswith(".sh") or (
                txt.startswith("#!") and ("/sh" in txt.splitlines()[0] or "bash" in txt.splitlines()[0])
            ):
                shell_bin = "bash" if "bash" in txt.splitlines()[0] else "sh"
                r = subprocess.run([shell_bin, "-n", str(p)], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, f"{rel}: {shell_bin} -n failed: {r.stderr}")

    def test_status_publisher_allows_only_local_notifications(self) -> None:
        source = (REPO_ROOT / STATUS_PUBLISHER).read_text(encoding="utf-8")
        _check_network_imports(STATUS_PUBLISHER, ast.parse(source))

    def test_network_sockets_are_still_rejected(self) -> None:
        source = (REPO_ROOT / STATUS_PUBLISHER).read_text(encoding="utf-8")
        variants = {
            "ipv4": source.replace("socket.AF_UNIX", "socket.AF_INET"),
            "ipv6": source.replace("socket.AF_UNIX", "socket.AF_INET6"),
            "stream": source.replace("socket.SOCK_DGRAM", "socket.SOCK_STREAM"),
            "extra socket": source + "\nsocket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
            "extra local socket": source + "\nsocket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)\n",
            "connection": source + "\nsocket.create_connection(('example.invalid', 80))\n",
            "indirect": source + "\nfactory = socket\n",
            "alias": source.replace("import socket", "import socket as net"),
            "from import": source + "\nfrom socket import socket\n",
            "http": source + "\nimport urllib.request\n",
        }
        for name, variant in variants.items():
            with self.subTest(name=name):
                self.assertNotEqual(variant, source)
                with self.assertRaises(AssertionError):
                    _check_network_imports(STATUS_PUBLISHER, ast.parse(variant))
        for rel in (
            "kernel/systemd-image/desktop/other.py",
            "kernel/systemd-image/guest/other.py",
            "kernel/systemd-image/guest/wcos_security_status_publisher.py",
        ):
            with self.subTest(rel=rel):
                with self.assertRaises(AssertionError):
                    _check_network_imports(rel, ast.parse(source))

    def test_shell_handoff_pins_json_schema_and_pin_parity(self) -> None:
        pins_path = SI_DIR / "desktop/shell-handoff.pins.json"
        data = json.loads(pins_path.read_text(encoding="utf-8"))
        self.assertEqual(data.get("schema_version"), 1)
        shell_rev = data.get("shell_rev", "")
        self.assertRegex(shell_rev, REV_RE)

        for key in ("wcos-shell", "wcos-explorer"):
            entry = data.get(key)
            self.assertIsInstance(entry, dict, f"missing {key} pin entry")
            fname = entry.get("filename", "")
            self.assertTrue(fname.startswith(f"{key}-"), f"{key}: unexpected filename {fname}")
            self.assertRegex(entry.get("sha256", ""), SHA256_RE, f"{key}: invalid sha256")
            size_bytes = entry.get("size_bytes")
            self.assertIsInstance(size_bytes, int)
            self.assertGreater(size_bytes, 0)

        self.assertTrue(
            data["wcos-shell"]["filename"].endswith(f"-{shell_rev}"),
            "wcos-shell filename must match shell_rev",
        )

        self.assertIn("shell-handoff.pins.json", (SI_DIR / "build-image.sh").read_text(encoding="utf-8"))
        self.assertIn("shell-handoff.pins.json", (SI_DIR / "build_manifest.py").read_text(encoding="utf-8"))

    def test_udev_gaming_hid_rules_least_privilege_hygiene(self) -> None:
        rules_path = SI_DIR / "udev/70-wcos-gaming-hid.rules"
        txt = rules_path.read_text(encoding="utf-8")
        self.assertIn("# SPDX-License-Identifier: MPL-2.0", txt[:200])
        active_rules = [
            ln.strip()
            for ln in txt.splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertGreaterEqual(len(active_rules), 10)
        for rule in active_rules:
            self.assertIn('MODE="0660"', rule, f"rule missing MODE=0660: {rule}")
            self.assertIn('TAG+="uaccess"', rule, f"rule missing TAG+=uaccess: {rule}")
            self.assertNotIn("0666", rule, f"world-writable rule forbidden: {rule}")
            self.assertNotIn("RUN+", rule, f"RUN+= shell hook forbidden: {rule}")
            self.assertNotIn("uinput", rule, f"/dev/uinput must not be opened in udev rules: {rule}")


if __name__ == "__main__":
    unittest.main()
