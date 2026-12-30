#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Strict-parity contract for security/scanner-proto/firewall_live_collector.py.

Checks the SPDX header, executable mode, os.umask(0o077) in the CLI entry, no network
imports, and offline host behaviour: disabled by default (writes nothing), --help, and
fail-closed publication into an unusable output location. Host-only, zero network, zero QEMU.
"""
from __future__ import annotations

import ast
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
COLLECTOR = Path(__file__).resolve().parents[1] / "firewall_live_collector.py"
NETWORK_TOP_MODULES = frozenset(
    {"urllib", "http", "requests", "socket", "ftplib", "smtplib", "ssl", "aiohttp", "httpx"}
)


def run(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env.update({"HOME": "/nonexistent", "PYTHONDONTWRITEBYTECODE": "1"})
    return subprocess.run(
        [sys.executable, "-B", "-W", "error::ResourceWarning", str(COLLECTOR), *args],
        capture_output=True, text=True, timeout=120, check=False, env=env,
        cwd=str(cwd) if cwd is not None else None,
    )


def main_sets_umask(tree: ast.Module) -> bool:
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "main":
            for sub in ast.walk(node):
                if (isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute)
                        and sub.func.attr == "umask" and isinstance(sub.func.value, ast.Name)
                        and sub.func.value.id == "os" and len(sub.args) == 1
                        and isinstance(sub.args[0], ast.Constant) and sub.args[0].value == 0o077):
                    return True
    return False


class FirewallLiveCollectorStrictParityTest(unittest.TestCase):
    def test_spdx_executable_and_cli_umask(self) -> None:
        text = COLLECTOR.read_text(encoding="utf-8")
        lines = text.splitlines()
        self.assertEqual(lines[0], "#!/usr/bin/env python3")
        self.assertEqual(lines[1], "# SPDX-License-Identifier: MPL-2.0")
        self.assertEqual(stat.S_IMODE(COLLECTOR.stat().st_mode), 0o755)
        self.assertTrue(main_sets_umask(ast.parse(text)), "main() does not call os.umask(0o077)")

    def test_no_network_imports(self) -> None:
        found: set[str] = set()
        for node in ast.walk(ast.parse(COLLECTOR.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                found.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                found.add(node.module.split(".")[0])
        self.assertEqual(found & NETWORK_TOP_MODULES, set())

    def test_help_exits_zero(self) -> None:
        res = run("--help")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("--enable", res.stdout)

    def test_disabled_by_default_writes_nothing(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-fwc-parity-") as td:
            base = Path(td)
            private = base / "collector"
            private.mkdir(mode=0o700)
            res = run("--output", str(private / "result.json"), cwd=base)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("disabled", res.stderr)
            self.assertEqual(res.stdout, "")
            self.assertEqual(list(private.iterdir()), [])
            self.assertEqual(sorted(p.name for p in base.iterdir()), ["collector"])

    def test_enabled_with_unusable_output_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-fwc-parity-") as td:
            base = Path(td)
            cases = {
                "missing-parent": base / "absent" / "result.json",
                "relative-output": Path("result.json"),
            }
            for label, output in cases.items():
                with self.subTest(case=label):
                    res = run("--enable", "--output", str(output), cwd=base)
                    self.assertNotIn("Traceback", res.stderr)
                    self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
                    self.assertFalse((base / "absent").exists())
                    self.assertFalse((base / "result.json").exists())

    def test_unknown_option_is_rejected(self) -> None:
        res = run("--no-such-option")
        self.assertEqual(res.returncode, 2)


if __name__ == "__main__":
    unittest.main()
