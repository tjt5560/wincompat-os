#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Strict-parity contract for security/scanner-proto/secret_leak_history_audit.py.

Checks the SPDX header, executable mode, os.umask(0o077) in the CLI entry, no network
imports, and offline CLI behaviour on tiny synthetic git repositories built in a tempdir:
a clean history passes, a history-only synthetic leak fails without printing the value,
the JSON report is written 0600, and a missing repository fails closed. Host-only, zero network.
"""
from __future__ import annotations

import ast
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
AUDIT = Path(__file__).resolve().parents[1] / "secret_leak_history_audit.py"
NETWORK_TOP_MODULES = frozenset(
    {"urllib", "http", "requests", "socket", "ftplib", "smtplib", "ssl", "aiohttp", "httpx"}
)
FAKE_TOKEN = "gh" + "p_" + "R8" * 18  # github-token shape, synthetic, assembled at runtime
GIT_ENV = {k: v for k, v in os.environ.items() if not k.startswith("GIT_") and k != "PYTHONPATH"}
GIT_ENV.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
                "HOME": "/nonexistent", "PYTHONDONTWRITEBYTECODE": "1"})


def git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@localhost",
         "-c", "commit.gpgsign=false", *args],
        capture_output=True, text=True, env=GIT_ENV, timeout=120, check=True).stdout.strip()


def run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-B", "-W", "error::ResourceWarning", str(AUDIT), *args],
        capture_output=True, text=True, timeout=300, check=False, env=GIT_ENV)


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


class SecretLeakHistoryAuditStrictParityTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="wcos-hist-parity-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.empty_allow = self.tmp / "allow.json"
        self.empty_allow.write_text(json.dumps(
            {"schema": "wcos-secret-leak-history-allowlist-v1", "entries": []}))

    def repo(self, name: str) -> Path:
        repo = self.tmp / name
        repo.mkdir()
        git(repo, "init", "-q", "-b", "main")
        (repo / "clean.txt").write_text("nothing here\n")
        git(repo, "add", "clean.txt")
        git(repo, "commit", "-q", "-m", "clean")
        return repo

    def test_spdx_executable_and_cli_umask(self) -> None:
        text = AUDIT.read_text(encoding="utf-8")
        lines = text.splitlines()
        self.assertEqual(lines[0], "#!/usr/bin/env python3")
        self.assertEqual(lines[1], "# SPDX-License-Identifier: MPL-2.0")
        self.assertEqual(stat.S_IMODE(AUDIT.stat().st_mode), 0o755)
        self.assertTrue(main_sets_umask(ast.parse(text)), "main() does not call os.umask(0o077)")

    def test_no_network_imports(self) -> None:
        found: set[str] = set()
        for node in ast.walk(ast.parse(AUDIT.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                found.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                found.add(node.module.split(".")[0])
        self.assertEqual(found & NETWORK_TOP_MODULES, set())

    def test_help_exits_zero(self) -> None:
        res = run("--help")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("--repo-root", res.stdout)

    def test_clean_synthetic_history_passes(self) -> None:
        repo = self.repo("clean")
        res = run("--repo-root", str(repo), "--allowlist", str(self.empty_allow))
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        doc = json.loads(res.stdout)
        self.assertIs(doc["passed"], True)
        self.assertEqual(doc["findings"], [])
        self.assertEqual(doc["commits"], 1)

    def test_history_only_leak_fails_without_printing_value(self) -> None:
        repo = self.repo("leak")
        (repo / "leak.py").write_text(f'token = "{FAKE_TOKEN}"\n')
        git(repo, "add", "leak.py")
        git(repo, "commit", "-q", "-m", "leak")
        leak_commit = git(repo, "rev-parse", "HEAD")
        git(repo, "rm", "-q", "leak.py")
        git(repo, "commit", "-q", "-m", "remove")
        out = self.tmp / "report.json"
        res = run("--repo-root", str(repo), "--allowlist", str(self.empty_allow), "--out", str(out))
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        doc = json.loads(res.stdout)
        self.assertIs(doc["passed"], False)
        self.assertEqual(doc["findings"], [f"{leak_commit[:12]}:leak.py:1:github-token"])
        self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
        for text in (res.stdout, res.stderr, out.read_text()):
            self.assertNotIn(FAKE_TOKEN, text)

    def test_missing_repository_fails_closed(self) -> None:
        res = run("--repo-root", str(self.tmp / "missing"), "--allowlist", str(self.empty_allow))
        self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
        self.assertIs(json.loads(res.stdout)["passed"], False)
        self.assertNotIn("Traceback", res.stderr)


if __name__ == "__main__":
    unittest.main()
