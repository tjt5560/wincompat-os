#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Offline tests for the committed-contract registration safeguard."""

from __future__ import annotations

import importlib.util
import json
import shutil
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "testing" / "ci" / "check_suite_registration.py"
_spec = importlib.util.spec_from_file_location("wcos_check_suite_registration", SCRIPT)
assert _spec is not None and _spec.loader is not None
checker = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(checker)


def _env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env.pop("PYTHONPATH", None)
    return env


class ContractRegistrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.git("init", "-q")

    def git(self, *args: str) -> None:
        subprocess.run(
            [
                "git", "-C", str(self.root),
                "-c", "user.name=tjt5560",
                "-c", "user.email=wcos-dev@localhost",
                "-c", "commit.gpgsign=false",
                "-c", "core.hooksPath=" + os.devnull,
                *args,
            ],
            env=_env(), check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )

    def write(self, rel: str, text: str = "") -> None:
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")

    def suite(self, commands: list[str], comment: str = "") -> None:
        parts = [comment]
        if not commands:
            parts.append("test = []\n")
        for i, cmd in enumerate(commands):
            parts.append(f'[[test]]\nname = "test-{i}"\ncmd = {json.dumps(cmd)}\ntags = ["fast"]\n')
        self.write("testing/smoke/suite.toml", "\n".join(parts))

    def commit(self, paths: list[str]) -> None:
        self.git("add", "--", *paths)
        self.git("commit", "-q", "-m", "test fixture")

    def cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT), "--root", str(self.root), *args],
            env=_env(), text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=30, check=False,
        )

    def test_main_sets_private_umask(self) -> None:
        import contextlib
        import io

        previous = os.umask(0o022)
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                checker.main(["--root", str(ROOT), "--committed"])
            self.assertEqual(os.umask(0o077), 0o077)
        finally:
            os.umask(previous)

    def test_current_repository_contracts_are_registered(self) -> None:
        result = checker.run_check(ROOT, committed=True)
        self.assertEqual(result["missing"], [])
        result = checker.run_check(ROOT)
        self.assertEqual(result["missing"], [])

    def test_missing_committed_contracts_fail_in_every_scope(self) -> None:
        paths = [f"{d}/tests/test_example_contract.py" for d in checker.SCOPE]
        for p in paths:
            self.write(p)
        self.suite([])
        self.commit([*paths, "testing/smoke/suite.toml"])
        proc = self.cli()
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        for p in paths:
            self.assertIn(p, proc.stdout)

        self.suite([f"python3 -m unittest {p}" for p in paths])
        proc = self.cli()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        # The registration is not committed yet, so the committed snapshot still fails.
        self.assertEqual(self.cli("--committed").returncode, 1)
        self.commit(["testing/smoke/suite.toml"])
        self.assertEqual(self.cli("--committed").returncode, 0)

    def test_uncommitted_and_out_of_scope_files_are_ignored(self) -> None:
        self.suite([])
        self.write("installer/test_held_contract.py")
        self.write("kernel/tests/test_plain.py")
        self.commit(["installer/test_held_contract.py", "kernel/tests/test_plain.py", "testing/smoke/suite.toml"])
        self.write("kernel/tests/test_uncommitted_contract.py")
        self.write("shell/tests/test_staged_contract.py")
        self.git("add", "--", "shell/tests/test_staged_contract.py")
        proc = self.cli()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_explicit_allowlist_is_exact(self) -> None:
        paths = [
            "testing/contracts/test_security_broker_contract.py",
            "testing/contracts/test_verifier_cli_contract.py",
            "security/scanner-proto/tests/test_broker.py",
        ]
        for p in paths:
            self.write(p)
        self.suite([])
        self.commit([*paths, "testing/smoke/suite.toml"])
        proc = self.cli()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        other = "shell/tests/test_verifier_cli_contract.py"
        self.write(other)
        self.commit([other])
        proc = self.cli()
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn(other, proc.stdout)
        self.assertTrue(all(reason.strip() for reason in checker.ALLOWLIST.values()))

    def test_comments_and_similar_names_do_not_count_as_registration(self) -> None:
        path = "compat/tests/test_a_contract.py"
        self.write(path)
        self.suite(
            [
                f"python3 -m unittest compat/tests/other_contract.py # {path}",
                f"python3 -m unittest prefix/{path}",
            ],
            comment=f"# {path}",
        )
        self.commit([path, "testing/smoke/suite.toml"])
        self.assertEqual(self.cli().returncode, 1)

    def test_supported_command_forms(self) -> None:
        path = "testing/ci/test_example_contract.py"
        commands = [
            f"python3 -W error::ResourceWarning -m unittest {path} 2>&1",
            f"python3 ./{path}",
            "python3 -m unittest testing.ci.test_example_contract",
            "python3 -m unittest discover -s testing/ci -p test_example_contract.py",
            f"bash -c 'python3 {path}'",
        ]
        for cmd in commands:
            with self.subTest(cmd=cmd):
                result = checker.evaluate([path], {"test": [{"name": "x", "cmd": cmd}]})
                self.assertEqual(result["missing"], [])

    def test_unreadable_inputs_fail_closed(self) -> None:
        self.assertEqual(self.cli().returncode, 2)
        self.write("testing/smoke/suite.toml", "not = [valid")
        self.commit(["testing/smoke/suite.toml"])
        self.assertEqual(self.cli().returncode, 2)
        self.assertEqual(self.cli("--rev", "no-such-revision").returncode, 2)


    def prepare_ci_fixture(self, registered: bool) -> None:
        (self.root / "testing" / "ci").mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / "testing" / "ci" / "check_suite_registration.py",
                     self.root / "testing" / "ci" / "check_suite_registration.py")
        shutil.copy2(ROOT / "testing" / "ci" / "container" / "run-job.sh",
                     self.root / "run-job.sh")
        self.write("Makefile", "test-ci:\n\t@echo later-step\n")
        self.write("testing/ci/check_change_ships_test.py", "print('later change gate')\n")
        self.write("kernel/tests/test_ci_example_contract.py")
        self.suite(
            ["python3 -m unittest kernel/tests/test_ci_example_contract.py"] if registered else []
        )
        self.commit([
            "Makefile", "run-job.sh", "testing/ci/check_suite_registration.py",
            "testing/ci/check_change_ships_test.py",
            "kernel/tests/test_ci_example_contract.py", "testing/smoke/suite.toml",
        ])

    def run_ci(self) -> subprocess.CompletedProcess[str]:
        env = _env()
        for key in ("WCOS_CI_STEPS", "TMPDIR", "BASE", "PR_BODY", "FUZZ_SECONDS", "WCOS_REQUIRE_DBUS"):
            env.pop(key, None)
        bindir = self.root / ".fixture-bin"
        bindir.mkdir(exist_ok=True)
        fake_make = bindir / "make"
        fake_make.write_text("#!/bin/sh\necho later-step\n", encoding="utf-8")
        fake_make.chmod(0o755)
        env["PATH"] = str(bindir) + os.pathsep + env.get("PATH", "")
        env["HOME"] = str(self.root)
        env["WCOS_CI_STEPS"] = str(self.root / "steps.tsv")
        return subprocess.run(
            ["bash", str(self.root / "run-job.sh"), "change-gate"],
            cwd=str(self.root), env=env, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, check=False,
        )

    def test_ci_change_gate_fails_on_unregistered_contract(self) -> None:
        self.prepare_ci_fixture(registered=False)
        # An uncommitted registration must not hide a missing committed one.
        self.suite(["python3 -m unittest kernel/tests/test_ci_example_contract.py"])
        proc = self.run_ci()
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn(
            "contract-registration: missing from testing/smoke/suite.toml: "
            "kernel/tests/test_ci_example_contract.py",
            proc.stdout,
        )
        self.assertIn("run-job: change-gate FAILED at step 'every committed contract is registered'", proc.stdout)
        self.assertNotIn("later-step", proc.stdout)
        rows = (self.root / "steps.tsv").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].split("\t")[:3],
                         ["change-gate", "every committed contract is registered", "1"])

        self.commit(["testing/smoke/suite.toml"])
        proc = self.run_ci()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("contract-registration: PASS", proc.stdout)
        self.assertIn("run-job: change-gate PASSED", proc.stdout)

    def test_ci_change_gate_passes_with_registered_contract(self) -> None:
        self.prepare_ci_fixture(registered=True)
        proc = self.run_ci()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("contract-registration: PASS", proc.stdout)
        self.assertIn("later-step", proc.stdout)
        self.assertIn("run-job: change-gate PASSED", proc.stdout)

    def test_ci_change_gate_fails_closed_without_git_history(self) -> None:
        self.prepare_ci_fixture(registered=True)
        shutil.rmtree(self.root / ".git")
        proc = self.run_ci()
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("contract-registration: ERROR", proc.stderr)
        self.assertNotIn("later-step", proc.stdout)

    def test_hosted_and_local_ci_use_shared_change_gate(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        gate = workflow.split("\n  change-gate:\n", 1)[1].split("\n  fuzz:\n", 1)[0]
        self.assertIn("testing/ci/container/run-job.sh change-gate", gate)
        self.assertNotIn("continue-on-error", gate)
        local = (ROOT / "testing" / "ci" / "ci_local.sh").read_text(encoding="utf-8")
        self.assertIn("testing/ci/container/run-job.sh", local)
        self.assertIn('ALL_JOBS="build-test boot change-gate fuzz tsan rust"', local)


if __name__ == "__main__":
    unittest.main()
