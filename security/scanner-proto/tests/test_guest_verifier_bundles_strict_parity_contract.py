#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Strict-parity contract for the guest verification bundles' verifier scripts.

Covers:
- security/scanner-proto/guest_broker_receipts/verify_broker_receipts.py
- security/scanner-proto/guest_firewall_collector/verify_firewall_collector.py
- security/scanner-proto/guest_firewall_live/verify_firewall_live.py
- security/scanner-proto/guest_hardware_diagnostics/verify_hardware_diagnostics.py
- security/scanner-proto/guest_monitoring_recovery/verify_monitoring_recovery.py
- security/scanner-proto/guest_open_gate_events/verify_open_gate_events.py
- security/scanner-proto/guest_pack_status/verify_pack_status.py
- security/scanner-proto/guest_precompiled_rules/verify_precompiled_rules.py

Checks the SPDX header, executable mode, os.umask(0o077) as the first statement of main(),
no network imports, --help, rejection of unknown options, and --stage under umask 077:
the staged injection tree is created with traversable 0755 directories and 0644/0755 files
(as it was under umask 022), and staging never overwrites an existing destination.
Host-only, zero network, zero QEMU.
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
PROTO = Path(__file__).resolve().parents[1]
VERIFIERS = (
    "guest_broker_receipts/verify_broker_receipts.py",
    "guest_firewall_collector/verify_firewall_collector.py",
    "guest_firewall_live/verify_firewall_live.py",
    "guest_hardware_diagnostics/verify_hardware_diagnostics.py",
    "guest_monitoring_recovery/verify_monitoring_recovery.py",
    "guest_open_gate_events/verify_open_gate_events.py",
    "guest_pack_status/verify_pack_status.py",
    "guest_precompiled_rules/verify_precompiled_rules.py",
)
COLLECTOR_VERIFIER = "guest_firewall_collector/verify_firewall_collector.py"
NETWORK_TOP_MODULES = frozenset(
    {"urllib", "http", "requests", "socket", "ftplib", "smtplib", "ssl", "aiohttp", "httpx"}
)


def run(rel: str, *args: str, umask: int = 0o022) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env.update({"HOME": "/nonexistent", "PYTHONDONTWRITEBYTECODE": "1"})
    return subprocess.run(
        [sys.executable, "-B", "-W", "error::ResourceWarning", str(PROTO / rel), *args],
        capture_output=True, text=True, timeout=300, check=False, env=env,
        preexec_fn=lambda: os.umask(umask))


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


def tree_modes(root: Path) -> dict[str, tuple[str, int]]:
    out: dict[str, tuple[str, int]] = {}
    for base, dirs, files in os.walk(root):
        for name in dirs:
            p = Path(base) / name
            kind = "link" if p.is_symlink() else "dir"
            out[str(p.relative_to(root))] = (kind, stat.S_IMODE(os.lstat(p).st_mode))
        for name in files:
            p = Path(base) / name
            kind = "link" if p.is_symlink() else "file"
            out[str(p.relative_to(root))] = (kind, stat.S_IMODE(os.lstat(p).st_mode))
    out["."] = ("dir", stat.S_IMODE(os.lstat(root).st_mode))
    return out


def socket_import_only_in_reader_child(tree: ast.Module) -> bool:
    readers = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "reader_child"]
    if len(readers) != 1:
        return False
    inside = {id(n) for n in ast.walk(readers[0])}
    imports = [n for n in ast.walk(tree) if isinstance(n, ast.Import)
               and any(a.name.split(".")[0] == "socket" for a in n.names)]
    imports += [n for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)
                and n.module and n.module.split(".")[0] == "socket"]
    return bool(imports) and all(id(n) in inside for n in imports)


class GuestVerifierBundlesStrictParityTest(unittest.TestCase):
    def test_spdx_executable_and_main_umask_first(self) -> None:
        for rel in VERIFIERS:
            with self.subTest(module=rel):
                path = PROTO / rel
                lines = path.read_text(encoding="utf-8").splitlines()
                self.assertEqual(lines[0], "#!/usr/bin/env python3")
                self.assertEqual(lines[1], "# SPDX-License-Identifier: MPL-2.0")
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o755)
                self.assertTrue(main_starts_with_umask(ast.parse("\n".join(lines))),
                                f"{rel}: main() does not start with os.umask(0o077)")

    def test_no_network_imports(self) -> None:
        for rel in VERIFIERS:
            with self.subTest(module=rel):
                found: set[str] = set()
                for node in ast.walk(ast.parse((PROTO / rel).read_text(encoding="utf-8"))):
                    if isinstance(node, ast.Import):
                        found.update(alias.name.split(".")[0] for alias in node.names)
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        found.add(node.module.split(".")[0])
                net = found & NETWORK_TOP_MODULES
                if rel == COLLECTOR_VERIFIER:
                    # Its isolated reader_child imports socket only to prove that non-AF_UNIX
                    # families are refused; testing/ci hygiene pins that import inside reader_child.
                    self.assertEqual(net, {"socket"}, f"{rel}: unexpected network imports")
                    self.assertTrue(socket_import_only_in_reader_child(ast.parse(
                        (PROTO / rel).read_text(encoding="utf-8"))), f"{rel}: socket import outside reader_child")
                else:
                    self.assertEqual(net, set(), f"{rel}: network import")

    def test_help_exits_zero_and_unknown_option_is_rejected(self) -> None:
        for rel in VERIFIERS:
            with self.subTest(module=rel):
                res = run(rel, "--help")
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertIn("--stage", res.stdout)
                self.assertEqual(run(rel, "--bogus").returncode, 2)

    def test_stage_under_umask_077_keeps_traversable_directories(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-guest-parity-") as td:
            for index, rel in enumerate(VERIFIERS):
                with self.subTest(module=rel):
                    dest = Path(td) / f"stage{index}"
                    res = run(rel, "--stage", str(dest), umask=0o077)
                    self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                    modes = tree_modes(dest)
                    self.assertGreater(len(modes), 3)
                    for name, (kind, mode) in sorted(modes.items()):
                        if kind == "dir":
                            self.assertEqual(mode, 0o755, f"{rel}: staged directory {name} is {mode:04o}")
                        elif kind == "file":
                            self.assertIn(mode, (0o644, 0o755), f"{rel}: staged file {name} is {mode:04o}")
                    units = [n for n in modes if n.startswith("etc/systemd/system/") and n.endswith(".service")
                             and modes[n][0] == "file"]
                    self.assertTrue(units, f"{rel}: no staged systemd unit")

    def test_stage_never_overwrites_existing_destination(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-guest-parity-") as td:
            for index, rel in enumerate(VERIFIERS):
                with self.subTest(module=rel):
                    dest = Path(td) / f"stage{index}"
                    self.assertEqual(run(rel, "--stage", str(dest)).returncode, 0)
                    before = tree_modes(dest)
                    contents = {str(p.relative_to(dest)): p.read_bytes()
                                for p in dest.rglob("*") if p.is_file() and not p.is_symlink()}
                    res = run(rel, "--stage", str(dest))
                    self.assertNotEqual(res.returncode, 0, f"{rel}: restaging over an existing tree succeeded")
                    self.assertNotIn("Traceback", res.stderr)
                    self.assertEqual(tree_modes(dest), before)
                    after = {str(p.relative_to(dest)): p.read_bytes()
                             for p in dest.rglob("*") if p.is_file() and not p.is_symlink()}
                    self.assertEqual(after, contents)


if __name__ == "__main__":
    unittest.main()
