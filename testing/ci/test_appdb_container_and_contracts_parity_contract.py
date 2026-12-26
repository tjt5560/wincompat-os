#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract test for testing/appdb/, testing/ci/container/, and testing/contracts/."""

import ast
import os
import py_compile
import re
import stat
import subprocess
import sys
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

TARGET_DIRS = (
    "testing/appdb",
    "testing/ci/container",
    "testing/contracts",
)

UNREGISTERED_CONTRACTS = (
    "testing/contracts/test_security_broker_contract.py",
    "testing/contracts/test_verifier_cli_contract.py",
)

FORBIDDEN_NET_IMPORTS = {
    "aiohttp",
    "ftplib",
    "http",
    "httpx",
    "requests",
    "smtplib",
    "urllib",
    "urllib3",
}

FORBIDDEN_HOST_PATTERNS = (
    re.compile(r"/home/" + "box", re.IGNORECASE),
    re.compile(r"/workspace/" + "wincompat-os", re.IGNORECASE),
    re.compile(r"C:\\" + "Users" + r"\\", re.IGNORECASE),
    re.compile(r"C:/" + "Users/", re.IGNORECASE),
)


def _tracked_targets() -> list[str]:
    out = subprocess.check_output(
        ["git", "ls-files", *TARGET_DIRS],
        cwd=REPO_ROOT,
        text=True,
    )
    return sorted(line.strip() for line in out.splitlines() if line.strip())


class TestAppdbContainerAndContractsParityContract(unittest.TestCase):
    def test_spdx_syntax_offline_imports_and_zero_host_path_hygiene(self) -> None:
        targets = _tracked_targets()
        self.assertGreaterEqual(len(targets), 12)

        for rel in targets:
            path = REPO_ROOT / rel
            text = path.read_text(encoding="utf-8")
            lines = text.splitlines()
            self.assertTrue(lines, f"{rel} is empty")
            self.assertTrue(
                any("SPDX-License-Identifier:" in l for l in lines[:10]),
                f"{rel} missing SPDX header",
            )

            for pat in FORBIDDEN_HOST_PATTERNS:
                self.assertIsNone(
                    pat.search(text),
                    f"{rel} matched forbidden host-path pattern {pat.pattern}",
                )

            if rel.endswith(".py"):
                py_compile.compile(str(path), doraise=True)
                tree = ast.parse(text, filename=rel)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS, rel)
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS, rel)
            elif rel.endswith(".sh"):
                mode = stat.S_IMODE(path.stat().st_mode)
                self.assertEqual(mode, 0o755, f"{rel} must be 0755")
                res = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True, check=False)
                self.assertEqual(res.returncode, 0, f"bash -n failed for {rel}: {res.stderr}")
            elif rel.endswith(".toml"):
                data = tomllib.loads(text)
                self.assertIsInstance(data, dict)

    def test_appdb_checks_toml_and_gen_list_offline_cli(self) -> None:
        checks_path = REPO_ROOT / "testing/appdb/checks.toml"
        data = tomllib.loads(checks_path.read_text(encoding="utf-8"))
        mapping = data.get("map")
        self.assertIsInstance(mapping, dict)
        self.assertGreaterEqual(len(mapping), 10)
        for app_id, checks in mapping.items():
            self.assertIsInstance(app_id, str)
            self.assertTrue(app_id.strip())
            self.assertIsInstance(checks, list)
            self.assertTrue(checks, f"{app_id} has empty checks list")
            for chk in checks:
                self.assertIsInstance(chk, str)
                self.assertTrue(chk.strip())

        gen_list = REPO_ROOT / "testing/appdb/gen_list.py"
        self.assertEqual(stat.S_IMODE(gen_list.stat().st_mode), 0o755)
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env["HOME"] = "/nonexistent"
        res = subprocess.run(
            [sys.executable, str(gen_list), "--help"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("--corpus", res.stdout)

    def test_ci_container_pins_run_job_hardening_and_unregistered_contract_guard(self) -> None:
        dockerfile = (REPO_ROOT / "testing/ci/container/Dockerfile").read_text(encoding="utf-8")
        self.assertIsNotNone(
            re.search(r"^FROM docker\.io/library/debian:trixie-\d+@sha256:[0-9a-f]{64}$", dockerfile, re.MULTILINE),
            "Dockerfile base image must be digest-pinned",
        )
        self.assertIn("ARG DEBIAN_SNAPSHOT=", dockerfile)
        self.assertIn("ARG RUST_VERSION=", dockerfile)
        self.assertIn("ARG CARGO_DENY_VERSION=", dockerfile)
        self.assertIn('SHELL ["/bin/bash", "-o", "pipefail", "-c"]', dockerfile)

        run_job = (REPO_ROOT / "testing/ci/container/run-job.sh").read_text(encoding="utf-8")
        self.assertIn("set -euo pipefail", run_job)
        self.assertIn("umask 077", run_job)
        self.assertIn("_scrub_pii()", run_job)

        suite_text = (REPO_ROOT / "testing/smoke/suite.toml").read_text(encoding="utf-8")
        for rel in UNREGISTERED_CONTRACTS:
            self.assertNotIn(rel, suite_text, f"{rel} must stay unregistered in suite.toml")


if __name__ == "__main__":
    unittest.main()
