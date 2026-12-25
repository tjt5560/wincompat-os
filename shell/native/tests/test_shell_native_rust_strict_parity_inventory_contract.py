#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only 100% strict-parity inventory regression guard for Shell:
- Every tracked `shell/native/src/**/*.rs` module (including `bin/`):
  MPL-2.0 SPDX header, zero `unsafe`, zero network tokens, and coverage by at
  least one tracked contract test under `shell/native/tests/`.
- Every tracked non-test `shell/**/*.py` helper (excluding `vendor/`):
  MPL-2.0 SPDX header, zero-network AST hygiene (localhost-only `http.server`
  allowlisted for `shell/mockup/screenshot.py`), and `os.umask(0o077)` in every
  CLI script.
- Every tracked first-party shell script under `shell/` (excluding `vendor/`):
  MPL-2.0 SPDX header, strict `set -eu` / `set -euo pipefail`, `IFS=`,
  `umask 077`, `sh -n` / `bash -n` syntax validity, and zero network commands.

Zero network, zero QEMU.
"""

from __future__ import annotations

import ast
import os
import re
import subprocess
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
NATIVE_TESTS = REPO / "shell" / "native" / "tests"

FORBIDDEN_RUST_NET = (
    "std::net::",
    "TcpStream",
    "UdpSocket",
    "reqwest",
    "curl",
    "wget",
)

FORBIDDEN_PY_NET = {"socket", "urllib", "http", "ftplib", "smtplib", "requests"}
# Localhost-only throwaway HTTP server used by Playwright mockup renderer.
LOCALHOST_HTTP_ALLOWLIST = {"shell/mockup/screenshot.py"}

FORBIDDEN_SH_NET = (
    r"\bcurl\b",
    r"\bwget\b",
    r"\bnc\b",
    r"\bncat\b",
    r"\bsocat\b",
)


def _git_ls_files(*patterns: str) -> list[Path]:
    out = subprocess.check_output(
        ["git", "-C", str(REPO), "ls-files", *patterns],
        text=True,
    )
    return sorted({REPO / p for p in out.splitlines() if p})


def _strip_rust_comments_and_strings(src: str) -> str:
    no_block = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    no_line = re.sub(r"//.*", "", no_block)
    return re.sub(r'"(?:\\.|[^"\\])*"', '""', no_line)


class ShellNativeRustAndHelperStrictParityInventoryTests(unittest.TestCase):
    def test_all_tracked_shell_native_rust_sources_have_spdx_zero_unsafe_and_zero_network(self) -> None:
        rs_files = _git_ls_files("shell/native/src/*.rs", "shell/native/src/**/*.rs")
        self.assertGreaterEqual(len(rs_files), 60, "expected >= 60 tracked shell/native/src Rust files")
        for path in rs_files:
            rel = path.relative_to(REPO).as_posix()
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:250], f"{rel} missing MPL-2.0 SPDX")
            code = _strip_rust_comments_and_strings(src)
            self.assertNotRegex(code, r"\bunsafe\b", f"unexpected unsafe in {rel}")
            for tok in FORBIDDEN_RUST_NET:
                self.assertNotIn(tok, code, f"forbidden network token {tok!r} in {rel}")

    def test_every_shell_native_rust_module_is_covered_by_contract_tests(self) -> None:
        rs_files = _git_ls_files("shell/native/src/*.rs", "shell/native/src/**/*.rs")
        contract_files = [
            p for p in _git_ls_files("shell/native/tests/test_*.py")
            if p.name != Path(__file__).name
        ]
        self.assertTrue(contract_files, "expected tracked contract tests under shell/native/tests/")
        corpus = "\n".join(p.read_text(encoding="utf-8") for p in contract_files)
        missing: list[str] = []
        for path in rs_files:
            if path.name not in corpus:
                missing.append(path.relative_to(REPO).as_posix())
        self.assertEqual(missing, [], f"Rust modules missing contract-test coverage: {missing}")

    def test_all_tracked_non_test_shell_python_helpers_enforce_spdx_umask_and_offline_hygiene(self) -> None:
        py_files = [
            p for p in _git_ls_files("shell/*.py", "shell/**/*.py")
            if "/tests/" not in p.as_posix()
            and "/vendor/" not in p.as_posix()
            and not p.name.startswith("test_")
        ]
        self.assertGreaterEqual(len(py_files), 4, "expected >= 4 non-test shell Python helpers")
        for path in py_files:
            rel = path.relative_to(REPO).as_posix()
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:250], f"{rel} missing MPL-2.0 SPDX")
            tree = ast.parse(src, filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        if root == "http" and rel in LOCALHOST_HTTP_ALLOWLIST:
                            continue
                        self.assertNotIn(root, FORBIDDEN_PY_NET, f"forbidden import {alias.name!r} in {rel}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    root = node.module.split(".")[0]
                    if root == "http" and rel in LOCALHOST_HTTP_ALLOWLIST:
                        continue
                    self.assertNotIn(root, FORBIDDEN_PY_NET, f"forbidden import {node.module!r} in {rel}")
            is_cli = "argparse.ArgumentParser" in src or "def main(" in src
            if is_cli:
                self.assertIn("os.umask(0o077)", src, f"CLI helper {rel} missing os.umask(0o077)")

    def test_all_tracked_first_party_shell_scripts_enforce_strict_posix_parity(self) -> None:
        candidates = [
            p for p in _git_ls_files("shell/*.sh", "shell/**/*.sh", "shell/session/wcos-desktop-session")
            if "/vendor/" not in p.as_posix()
        ]
        self.assertGreaterEqual(len(candidates), 1, "expected at least shell/session/wcos-desktop-session")
        for path in candidates:
            rel = path.relative_to(REPO).as_posix()
            src = path.read_text(encoding="utf-8")
            first = src.splitlines()[0] if src.splitlines() else ""
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:250], f"{rel} missing MPL-2.0 SPDX")
            if "bash" in first:
                self.assertIn("set -euo pipefail", src, f"{rel} missing set -euo pipefail")
                checker = ["bash", "-n", str(path)]
            else:
                self.assertIn("set -eu", src, f"{rel} missing set -eu")
                checker = ["sh", "-n", str(path)]
            self.assertIn("IFS=", src, f"{rel} missing IFS=")
            self.assertIn("umask 077", src, f"{rel} missing umask 077")
            proc = subprocess.run(checker, capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, f"syntax check failed for {rel}: {proc.stderr}")
            stripped = "\n".join(
                ln for ln in src.splitlines() if not ln.lstrip().startswith("#")
            )
            for pat in FORBIDDEN_SH_NET:
                self.assertNotRegex(stripped, pat, f"forbidden network command {pat} in {rel}")

    def test_inventory_guard_itself_is_executable_and_offline(self) -> None:
        me = Path(__file__)
        self.assertTrue(os.access(me, os.X_OK), "inventory guard must be executable")
        tree = ast.parse(me.read_text(encoding="utf-8"), filename=str(me))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_PY_NET)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_PY_NET)


if __name__ == "__main__":
    unittest.main()
