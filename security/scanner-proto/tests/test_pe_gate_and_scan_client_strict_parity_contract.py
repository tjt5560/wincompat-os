#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Strict-parity contract for the PE pre-run gate and the PE scan service client.

Covers security/scanner-proto/pe_prerun_gate.py and security/scanner-proto/pe_scan_client.py:
SPDX header, executable mode, os.umask(0o077) in the CLI entry, no network imports, and
offline fail-closed behaviour on the host. Host-only, zero network, zero QEMU.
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
GATE = PROTO / "pe_prerun_gate.py"
CLIENT = PROTO / "pe_scan_client.py"
MODULES = {"pe_prerun_gate.py": GATE, "pe_scan_client.py": CLIENT}
NETWORK_TOP_MODULES = frozenset(
    {"urllib", "http", "requests", "socket", "ftplib", "smtplib", "ssl", "aiohttp", "httpx"}
)
# The client talks to the local service through pe_scan_service, which uses AF_UNIX only.
CLIENT_ALLOWED_LOCAL = {"pe_scan_service"}


def run(script: Path, *args: str, cwd: Path | None = None) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env.update({"HOME": "/nonexistent", "PYTHONDONTWRITEBYTECODE": "1"})
    if cwd is not None:
        env["TMPDIR"] = str(cwd)
    return subprocess.run(
        [sys.executable, "-B", "-W", "error::ResourceWarning", str(script), *args],
        capture_output=True, text=True, timeout=180, check=False, env=env,
        cwd=str(cwd) if cwd is not None else None,
    )


def cli_entry_sets_umask(tree: ast.Module) -> bool:
    """True if main() or the __main__ block calls os.umask(0o077)."""
    def has_call(nodes) -> bool:
        for node in nodes:
            for sub in ast.walk(node):
                if (isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute)
                        and sub.func.attr == "umask" and isinstance(sub.func.value, ast.Name)
                        and sub.func.value.id == "os" and len(sub.args) == 1
                        and isinstance(sub.args[0], ast.Constant) and sub.args[0].value == 0o077):
                    return True
        return False

    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "main" and has_call(node.body):
            return True
        if isinstance(node, ast.If) and has_call(node.body):
            test = node.test
            if (isinstance(test, ast.Compare) and isinstance(test.left, ast.Name)
                    and test.left.id == "__name__"):
                return True
    return False


def imported_top_modules(tree: ast.Module) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module.split(".")[0])
    return found


class PeGateAndScanClientStrictParityTest(unittest.TestCase):
    def test_spdx_executable_and_cli_umask(self) -> None:
        for name, path in MODULES.items():
            with self.subTest(module=name):
                text = path.read_text(encoding="utf-8")
                lines = text.splitlines()
                self.assertEqual(lines[0], "#!/usr/bin/env python3")
                self.assertEqual(lines[1], "# SPDX-License-Identifier: MPL-2.0")
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o755)
                self.assertTrue(cli_entry_sets_umask(ast.parse(text, filename=name)),
                                f"{name}: CLI entry does not call os.umask(0o077)")

    def test_no_network_imports(self) -> None:
        for name, path in MODULES.items():
            with self.subTest(module=name):
                imports = imported_top_modules(ast.parse(path.read_text(encoding="utf-8")))
                self.assertEqual(imports & NETWORK_TOP_MODULES, set(), f"{name}: network import")
        client_imports = imported_top_modules(ast.parse(CLIENT.read_text(encoding="utf-8")))
        self.assertTrue(CLIENT_ALLOWED_LOCAL <= client_imports)

    def test_gate_help_exits_zero(self) -> None:
        res = run(GATE, "check", "--help")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("--with-imports", res.stdout)

    def test_gate_blocks_non_pe_and_missing_inputs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-gate-parity-") as td:
            base = Path(td)
            text = base / "notes.txt"
            text.write_bytes(b"not an executable\n")
            mz_only = base / "mz.exe"
            mz_only.write_bytes(b"MZ" + b"\0" * 100)
            cases = {text: "not_pe", mz_only: "not_pe", base / "missing.exe": "unreadable",
                     base: "not_regular_file"}
            for path, reason in cases.items():
                with self.subTest(reason=reason, path=path.name):
                    res = run(GATE, "check", str(path), cwd=base)
                    self.assertNotIn("Traceback", res.stderr)
                    doc = json.loads(res.stdout)
                    self.assertEqual(doc["schema"], "wcos-pe-prerun-gate-v1")
                    self.assertEqual((res.returncode, doc["decision"], doc["reason"]),
                                     (2, "block", reason))
                    self.assertIs(doc["network_io"], False)
            res = run(GATE, cwd=base)
            self.assertEqual(res.returncode, 2, "gate without a subcommand must fail closed")

    def test_client_missing_socket_is_service_unavailable(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-client-parity-") as td:
            base = Path(td)
            target = base / "sample.dll"
            target.write_bytes(b"MZ" + b"\0" * 100)
            res = run(CLIENT, "--socket", str(base / "absent.sock"), str(target), cwd=base)
            self.assertNotIn("Traceback", res.stderr)
            doc = json.loads(res.stdout)
            self.assertEqual((res.returncode, doc["decision"], doc["reason"]),
                             (2, "block", "service_unavailable"))

    def test_client_refuses_symlink_and_missing_arguments(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-client-parity-") as td:
            base = Path(td)
            real = base / "real.dll"
            real.write_bytes(b"MZ" + b"\0" * 100)
            link = base / "link.dll"
            link.symlink_to(real)
            res = run(CLIENT, "--socket", str(base / "absent.sock"), str(link), cwd=base)
            doc = json.loads(res.stdout)
            self.assertEqual((res.returncode, doc["decision"], doc["reason"]), (2, "block", "symlink"))
            res = run(CLIENT, cwd=base)
            self.assertEqual(res.returncode, 2, "client without arguments must fail closed")


if __name__ == "__main__":
    unittest.main()
