#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Repo-wide strict v2 bare-metal parity closure contract for testing/."""

from __future__ import annotations

import ast
import os
import pathlib
import py_compile
import re
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
TARGET_SUBDIRS = (
    "appdb",
    "ci",
    "docs",
    "hooks",
    "phase5",
    "phase6",
    "phase7",
    "preview",
    "privacy",
    "smoke",
)
FORBIDDEN_NETWORK_MODULES = frozenset(
    {
        "urllib",
        "urllib3",
        "requests",
        "http",
        "httpx",
        "aiohttp",
        "ftplib",
        "smtplib",
        "paramiko",
    }
)
BARE_DOT_CHMOD_RE = re.compile(r"(?<!\bos)\.[ \t]*chmod\(")


def _tracked_testing_non_test_scripts() -> list[pathlib.Path]:
    out = subprocess.check_output(
        ["git", "-C", str(REPO_ROOT), "ls-files", "testing/"],
        text=True,
    ).splitlines()
    results: list[pathlib.Path] = []
    for rel in out:
        parts = rel.split("/")
        if len(parts) < 3 or parts[1] not in TARGET_SUBDIRS:
            continue
        if not (rel.endswith(".py") or rel.endswith(".sh")):
            continue
        if "/tests/" in rel or pathlib.Path(rel).name.startswith("test_"):
            continue
        results.append(REPO_ROOT / rel)
    return sorted(results)


class TestingRepoWideStrictV2ClosureContractTest(unittest.TestCase):
    def test_01_all_testing_non_test_scripts_have_spdx_clean_syntax_and_zero_network_imports(self) -> None:
        scripts = _tracked_testing_non_test_scripts()
        self.assertGreaterEqual(len(scripts), 40)

        env = os.environ.copy()
        env["HOME"] = "/nonexistent"
        env.pop("PYTHONPATH", None)

        with tempfile.TemporaryDirectory(prefix="wcos-testing-closure-") as tmpdir:
            for path in scripts:
                rel = path.relative_to(REPO_ROOT).as_posix()
                text = path.read_text(encoding="utf-8")
                head = "\n".join(text.splitlines()[:10])
                self.assertIn("SPDX-License-Identifier:", head, f"missing SPDX header in {rel}")

                if path.suffix == ".py":
                    cfile = pathlib.Path(tmpdir) / (path.name + "c")
                    py_compile.compile(str(path), cfile=str(cfile), doraise=True)
                    tree = ast.parse(text, filename=rel)
                    for node in ast.walk(tree):
                        if isinstance(node, ast.Import):
                            for alias in node.names:
                                top = alias.name.split(".")[0]
                                self.assertNotIn(
                                    top,
                                    FORBIDDEN_NETWORK_MODULES,
                                    f"network import {alias.name!r} in {rel}",
                                )
                        elif isinstance(node, ast.ImportFrom) and node.module:
                            top = node.module.split(".")[0]
                            self.assertNotIn(
                                top,
                                FORBIDDEN_NETWORK_MODULES,
                                f"network import {node.module!r} in {rel}",
                            )
                elif path.suffix == ".sh":
                    res = subprocess.run(
                        ["bash", "-n", str(path)],
                        capture_output=True,
                        text=True,
                        env=env,
                        check=False,
                    )
                    self.assertEqual(res.returncode, 0, f"bash -n failed for {rel}: {res.stderr}")

    def test_02_all_testing_python_writers_tolerate_enosys_and_avoid_bare_dot_chmod(self) -> None:
        scripts = [p for p in _tracked_testing_non_test_scripts() if p.suffix == ".py"]
        for path in scripts:
            rel = path.relative_to(REPO_ROOT).as_posix()
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(
                BARE_DOT_CHMOD_RE.search(text),
                f"bare .chmod() call bypasses FAT32-safe _safe_chmod in {rel}",
            )
            if "EOPNOTSUPP" in text or "ENOTSUP" in text:
                self.assertIn(
                    "ENOSYS",
                    text,
                    f"explicit chmod errno tuple missing ENOSYS in {rel}",
                )

    def test_03_all_testing_shell_scripts_and_st_rdonly_guards_satisfy_strict_v2_hygiene(self) -> None:
        scripts = _tracked_testing_non_test_scripts()
        for path in scripts:
            rel = path.relative_to(REPO_ROOT).as_posix()
            text = path.read_text(encoding="utf-8")
            if path.suffix == ".py" and "ST_RDONLY" in text:
                self.assertTrue(
                    "isinstance(" in text or "getattr(" in text,
                    f"raw ST_RDONLY check without type/attr guard in {rel}",
                )
            elif path.suffix == ".sh" and "sed" in text and "/root" in text:
                self.assertTrue(
                    any(tok in text for tok in ("gI", "gi", "IGNORECASE")),
                    f"case-sensitive /root sed redaction in {rel}",
                )

    def test_04_smoke_list_and_phase7_dry_run_work_under_home_nonexistent(self) -> None:
        env = os.environ.copy()
        env["HOME"] = "/nonexistent"
        env.pop("PYTHONPATH", None)

        r_list = subprocess.run(
            [sys.executable, str(REPO_ROOT / "testing/smoke/smoke.py"), "--list"],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_list.returncode, 0, r_list.stdout + r_list.stderr)
        self.assertIn("testing.suite-toml-and-smoke-offline-hygiene-contract", r_list.stdout)

        r_p7 = subprocess.run(
            [
                sys.executable,
                str(REPO_ROOT / "testing/phase7/check_phase7_exits.py"),
                "--dry-run",
                "--strict-spdx",
            ],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_p7.returncode, 0, r_p7.stdout + r_p7.stderr)
        self.assertIn("PHASE7-EXITS-1-5-DRYRUN: PASS", r_p7.stdout)


if __name__ == "__main__":
    unittest.main()
