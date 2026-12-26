#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline parity contract for testing/{hooks,contracts,appdb,phase5,preview}/.

Verifies without network or QEMU (and with ``HOME=/nonexistent``, zero ``PYTHONPATH``):
1. Strict SPDX headers, clean ``py_compile``, valid ``sh -n`` + executable mode on all
   three git hooks, and zero network/telemetry imports across all tracked files in
   ``testing/hooks/``, ``testing/contracts/``, ``testing/appdb/``, ``testing/phase5/``,
   and ``testing/preview/``.
2. Zero hardcoded personal or host paths across all tracked files in those five dirs.
3. Hook guard invariants (``pre-commit`` gates on ``privacy_lint.py`` + ``privacy-lint: OK``,
   ``pre-merge-commit`` delegates to ``pre-commit``, ``commit-msg`` invokes ``commit_guard.py``)
   and offline unit suites (``test_hooks.py``, ``test_check_phase5_exits.py``,
   ``test_check_image_contents.py``) pass under ``HOME=/nonexistent``.
4. ``testing/appdb/checks.toml`` parses cleanly with 0 orphan IDs outside
   ``compat/apps/corpus.toml``, and ``testing/phase5/check_phase5_exits.py --dry-run``
   passes offline.
"""

from __future__ import annotations

import ast
import os
import pathlib
import py_compile
import stat
import subprocess
import sys
import tomllib
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
TARGET_DIRS = (
    "testing/hooks/",
    "testing/contracts/",
    "testing/appdb/",
    "testing/phase5/",
    "testing/preview/",
)
HOOK_FILES = (
    "testing/hooks/commit-msg",
    "testing/hooks/pre-commit",
    "testing/hooks/pre-merge-commit",
)
FORBIDDEN_NET_MODULES = frozenset(
    {
        "aiohttp",
        "ftplib",
        "http",
        "httpx",
        "requests",
        "smtplib",
        "socket",
        "urllib",
        "urllib3",
        "xmlrpc",
    }
)
FORBIDDEN_PATH_SUBSTRINGS = (
    "/workspace/" + "scratch/",
    "C:\\" + "WCOS-VM",
    "WCOS-" + "Stage",
)


def _offline_env() -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("PYTHONPATH", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")
    }
    env["HOME"] = "/nonexistent"
    env["PYTHONWARNINGS"] = "error::ResourceWarning"
    return env


class HooksContractsAppdbPhase5AndPreviewParityContractTest(unittest.TestCase):
    def test_01_spdx_syntax_hooks_and_zero_network_imports(self) -> None:
        tracked = subprocess.check_output(
            ["git", "-C", str(REPO_ROOT), "ls-files", *TARGET_DIRS],
            text=True,
        ).splitlines()
        self.assertGreaterEqual(len(tracked), 20)

        missing_spdx: list[str] = []
        net_hits: list[tuple[str, str]] = []
        personal_hits: list[tuple[str, str]] = []

        for rel in tracked:
            path = REPO_ROOT / rel
            text = path.read_text(encoding="utf-8")
            lines = text.splitlines()
            first = lines[0] if lines else ""
            is_sh = (
                rel.endswith(".sh")
                or first.startswith("#!/bin/sh")
                or first.startswith("#!/usr/bin/env bash")
                or first.startswith("#!/bin/bash")
            )
            if rel.endswith((".py", ".sh", ".toml")) or is_sh:
                head = "\n".join(lines[:8])
                if "SPDX-License-Identifier:" not in head:
                    missing_spdx.append(rel)

            if is_sh:
                r = subprocess.run(
                    ["sh", "-n", str(path)],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(r.returncode, 0, f"sh -n failed for {rel}: {r.stderr}")

            if rel.endswith(".py"):
                py_compile.compile(str(path), doraise=True)
                tree = ast.parse(text, filename=rel)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            if alias.name.split(".")[0] in FORBIDDEN_NET_MODULES:
                                net_hits.append((rel, alias.name))
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        if node.module.split(".")[0] in FORBIDDEN_NET_MODULES:
                            net_hits.append((rel, node.module))

            if rel != "testing/contracts/test_hooks_contracts_appdb_phase5_and_preview_parity_contract.py":
                for needle in FORBIDDEN_PATH_SUBSTRINGS:
                    if needle in text:
                        personal_hits.append((rel, needle))

        self.assertEqual(missing_spdx, [], f"Missing SPDX: {missing_spdx}")
        self.assertEqual(net_hits, [], f"Forbidden network imports: {net_hits}")
        self.assertEqual(personal_hits, [], f"Personal path literals: {personal_hits}")

    def test_02_git_hook_guards_and_offline_unit_suites(self) -> None:
        for rel in HOOK_FILES:
            p = REPO_ROOT / rel
            self.assertTrue(p.is_file(), f"Missing hook: {rel}")
            mode = p.stat().st_mode
            self.assertTrue(
                bool(mode & stat.S_IXUSR), f"Hook not executable: {rel}"
            )

        pre_commit = (REPO_ROOT / "testing/hooks/pre-commit").read_text(encoding="utf-8")
        self.assertIn("testing/privacy/privacy_lint.py", pre_commit)
        self.assertIn("^privacy-lint: OK$", pre_commit)
        self.assertIn("exit 1", pre_commit)

        pre_merge = (REPO_ROOT / "testing/hooks/pre-merge-commit").read_text(
            encoding="utf-8"
        )
        self.assertIn('exec "$(dirname "$0")/pre-commit"', pre_merge)

        commit_msg = (REPO_ROOT / "testing/hooks/commit-msg").read_text(
            encoding="utf-8"
        )
        self.assertIn("testing/hooks/commit_guard.py", commit_msg)

        env = _offline_env()
        for test_rel in (
            "testing/hooks/test_hooks.py",
            "testing/phase5/test_check_phase5_exits.py",
            "testing/preview/test_check_image_contents.py",
        ):
            r = subprocess.run(
                [sys.executable, "-W", "error::ResourceWarning", "-m", "unittest", test_rel],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(r.returncode, 0, f"{test_rel} failed:\n{r.stdout}\n{r.stderr}")

    def test_03_appdb_checks_parity_and_phase5_dry_run_offline(self) -> None:
        checks = tomllib.loads(
            (REPO_ROOT / "testing/appdb/checks.toml").read_text(encoding="utf-8")
        )
        corpus = tomllib.loads(
            (REPO_ROOT / "compat/apps/corpus.toml").read_text(encoding="utf-8")
        )
        corpus_ids = {
            item["id"]
            for key in ("app", "bundle")
            for item in corpus.get(key, [])
        }
        mapped = checks.get("map", {})
        self.assertGreaterEqual(len(mapped), 10)
        orphans = sorted(set(mapped.keys()) - corpus_ids)
        self.assertEqual(orphans, [], f"Orphan app IDs in checks.toml: {orphans}")

        r_p5 = subprocess.run(
            [
                sys.executable,
                str(REPO_ROOT / "testing/phase5/check_phase5_exits.py"),
                "--dry-run",
            ],
            cwd=str(REPO_ROOT),
            env=_offline_env(),
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(r_p5.returncode, 0, r_p5.stdout + r_p5.stderr)


if __name__ == "__main__":
    unittest.main()
