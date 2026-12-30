#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Strict-parity contract for the host-only receipts preflights and release checks.

Covers:
- security/scanner-proto/archive_receipts_preflight.py
- security/scanner-proto/broker_receipts_preflight.py
- security/scanner-proto/scanner_receipts_preflight.py
- security/scanner-proto/receipts_default_preflight.py
- security/scanner-proto/event_receipts_status_check.py
- security/scanner-proto/firmware_license_audit.py
- security/scanner-proto/security_center_install_check.py

Checks the SPDX header, executable mode, os.umask(0o077) as the first statement of main(),
no network imports, and offline host behaviour: --help, fail-closed results for missing or
invalid staged roots, a read-only run that leaves the inspected root unchanged, the synthetic
event-to-receipts end-to-end check, and the install check's 0640 status output.
Host-only, zero network, zero QEMU.
"""
from __future__ import annotations

import ast
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
PROTO = Path(__file__).resolve().parents[1]
ROOT_TOOLS = (
    "archive_receipts_preflight.py",
    "broker_receipts_preflight.py",
    "scanner_receipts_preflight.py",
    "receipts_default_preflight.py",
    "firmware_license_audit.py",
)
OTHER_TOOLS = (
    "event_receipts_status_check.py",
    "security_center_install_check.py",
)
ALL_TOOLS = ROOT_TOOLS + OTHER_TOOLS
NETWORK_TOP_MODULES = frozenset(
    {"urllib", "http", "requests", "socket", "ftplib", "smtplib", "ssl", "aiohttp", "httpx"}
)


def run(name: str, *args: str) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env.update({"HOME": "/nonexistent", "PYTHONDONTWRITEBYTECODE": "1"})
    return subprocess.run(
        [sys.executable, "-B", "-W", "error::ResourceWarning", str(PROTO / name), *args],
        capture_output=True, text=True, timeout=300, check=False, env=env)


def main_starts_with_umask(tree: ast.Module) -> bool:
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "main" and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Call):
                call = first.value
                return (isinstance(call.func, ast.Attribute) and call.func.attr == "umask"
                        and isinstance(call.func.value, ast.Name) and call.func.value.id == "os"
                        and len(call.args) == 1 and isinstance(call.args[0], ast.Constant)
                        and call.args[0].value == 0o077)
    return False


def snapshot(root: Path) -> list[tuple[str, int, int]]:
    out = []
    for base, dirs, files in os.walk(root):
        for name in sorted(dirs + files):
            p = Path(base) / name
            st = os.lstat(p)
            out.append((str(p.relative_to(root)), st.st_mode, st.st_size))
    return sorted(out)


class ReceiptsPreflightsAndReleaseChecksStrictParityTest(unittest.TestCase):
    def test_spdx_executable_and_main_umask_first(self) -> None:
        for name in ALL_TOOLS:
            with self.subTest(module=name):
                path = PROTO / name
                lines = path.read_text(encoding="utf-8").splitlines()
                self.assertEqual(lines[0], "#!/usr/bin/env python3")
                self.assertEqual(lines[1], "# SPDX-License-Identifier: MPL-2.0")
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o755)
                self.assertTrue(main_starts_with_umask(ast.parse("\n".join(lines))),
                                f"{name}: main() does not start with os.umask(0o077)")

    def test_no_network_imports(self) -> None:
        for name in ALL_TOOLS:
            with self.subTest(module=name):
                found: set[str] = set()
                for node in ast.walk(ast.parse((PROTO / name).read_text(encoding="utf-8"))):
                    if isinstance(node, ast.Import):
                        found.update(alias.name.split(".")[0] for alias in node.names)
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        found.add(node.module.split(".")[0])
                self.assertEqual(found & NETWORK_TOP_MODULES, set(), f"{name}: network import")

    def test_help_exits_zero(self) -> None:
        for name in ALL_TOOLS:
            with self.subTest(module=name):
                res = run(name, "--help")
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertIn("usage:", res.stdout)

    def test_root_tools_fail_closed_on_missing_or_invalid_root(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-preflight-parity-") as td:
            missing = str(Path(td) / "missing")
            for name in ROOT_TOOLS:
                for arg in (missing, ""):
                    with self.subTest(module=name, arg=arg):
                        res = run(name, arg)
                        self.assertNotIn("Traceback", res.stderr)
                        self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
                        doc = json.loads(res.stdout)
                        self.assertEqual(doc["result"], "error")
                        self.assertIn("invalid_root", json.dumps(doc))

    def test_root_tools_report_json_and_leave_empty_root_unchanged(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-preflight-parity-") as td:
            root = Path(td) / "root"
            root.mkdir()
            (root / "usr").mkdir()
            before = snapshot(root)
            for name in ROOT_TOOLS:
                with self.subTest(module=name):
                    res = run(name, str(root))
                    self.assertNotIn("Traceback", res.stderr)
                    self.assertIn(res.returncode, (0, 1), res.stdout + res.stderr)
                    doc = json.loads(res.stdout)
                    self.assertIs(doc["host_only"], True)
                    self.assertIn(doc["result"], ("pass", "fail", "needs_review"))
                    self.assertEqual(snapshot(root), before, f"{name}: inspected root changed")

    def test_scanner_preflight_passes_empty_root_with_receipts_off(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-preflight-parity-") as td:
            res = run("scanner_receipts_preflight.py", td)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            doc = json.loads(res.stdout)
            self.assertEqual(doc["result"], "pass")
            self.assertIs(doc["receipts_enabled"], False)

    def test_event_receipts_status_check_passes_and_rejects_unknown_option(self) -> None:
        res = run("event_receipts_status_check.py")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        doc = json.loads(res.stdout)
        self.assertEqual(doc["result"], "pass")
        self.assertIs(doc["host_only"], True)
        self.assertTrue(doc["checks"] and all(v is True for v in doc["checks"].values()), doc)
        self.assertEqual(run("event_receipts_status_check.py", "--bogus").returncode, 2)

    def test_security_center_install_check_publishes_0640_and_refuses_bad_roots(self) -> None:
        res = run("security_center_install_check.py")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        doc = json.loads(res.stdout)
        self.assertEqual(doc["result"], "pass")
        modes = {label: check.get("mode") for label, check in doc["checks"].items()
                 if isinstance(check, dict) and "mode" in check}
        self.assertTrue(modes, doc["checks"])
        self.assertEqual(set(modes.values()), {"0640"})
        for bad in ("/", "/nonexistent-wcos-parity-root"):
            with self.subTest(root=bad):
                res = run("security_center_install_check.py", "--installed-root", bad)
                self.assertNotIn("Traceback", res.stderr)
                self.assertNotEqual(res.returncode, 0)
                self.assertEqual(json.loads(res.stdout)["result"], "fail")


if __name__ == "__main__":
    unittest.main()
