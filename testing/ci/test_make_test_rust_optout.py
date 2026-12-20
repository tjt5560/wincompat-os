#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Tests for the 'make test' Rust-gate opt-out (WCOS_TEST_RUST=skip).

'make test' runs the Rust gates (rust-check) first. The public CI build-test job installs no
Rust toolchain or cargo-deny, so its 'make test' step sets WCOS_TEST_RUST=skip and leaves the
Rust gates to the separate rust job, which runs 'make rust-check'.

These tests check that:
  * only the exact value "skip" opts out, and only for the 'test' target;
  * 'make rust-check' ignores the opt-out;
  * in ci.yml only the build-test 'make test' step sets it, and the rust job runs
    'make rust-check' without it;
  * testing.rust-check in suite.toml still requires "rust-check: PASS" with no skip exit;
  * with cargo-deny absent, 'make test' fails clearly unless the opt-out is set.

'make' runs with -n (dry run) except the missing-cargo-deny checks, which stop inside
rust-check before any build.
"""
import os
import re
import pathlib
import shutil
import subprocess
import tempfile
import tomllib
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
MAKE = shutil.which("make")
CI = REPO / ".github" / "workflows" / "ci.yml"
RUN_JOB = REPO / "testing" / "ci" / "container" / "run-job.sh"
SKIP_LINE = "rust-check: SKIPPED by 'make test' because WCOS_TEST_RUST=skip"


def make_n(target, **extra_env):
    env = {k: v for k, v in os.environ.items() if k != "WCOS_TEST_RUST"}
    env.update(extra_env)
    p = subprocess.run([MAKE, "-n", target], cwd=REPO, env=env, capture_output=True, text=True, timeout=60)
    return p.returncode, p.stdout + p.stderr


@unittest.skipUnless(MAKE, "make not installed")
class MakeTestOptOut(unittest.TestCase):
    def test_default_runs_rust_check(self):
        rc, out = make_n("test")
        self.assertEqual(rc, 0, out)
        self.assertIn("python3 testing/ci/rust_check.py", out)
        self.assertNotIn(SKIP_LINE, out)

    def test_only_exact_skip_opts_out(self):
        for value in ("run", "", "Skip", "SKIP", "skip ", "1", "true", "yes"):
            with self.subTest(value=value):
                rc, out = make_n("test", WCOS_TEST_RUST=value)
                self.assertEqual(rc, 0, out)
                self.assertIn("python3 testing/ci/rust_check.py", out)
                self.assertNotIn(SKIP_LINE, out)

    def test_skip_leaves_out_rust_check_with_clear_message(self):
        rc, out = make_n("test", WCOS_TEST_RUST="skip")
        self.assertEqual(rc, 0, out)
        self.assertIn(SKIP_LINE, out)
        self.assertNotIn("rust_check.py", out)
        self.assertIn("compat/peloader test", out)
        self.assertNotIn("rust-check: PASS", out)

    def test_rust_check_target_ignores_opt_out(self):
        for target in ("rust-check", "rust-fuzz"):
            with self.subTest(target=target):
                rc, out = make_n(target, WCOS_TEST_RUST="skip")
                self.assertEqual(rc, 0, out)
                self.assertIn("python3 testing/ci/rust_check.py", out)
                self.assertNotIn("SKIPPED", out)


class CiAndSuiteWiring(unittest.TestCase):
    def load_ci(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML not installed")
        return yaml.safe_load(CI.read_text())

    def job_sections(self):
        """Each ci.yml job runs testing/ci/container/run-job.sh <job>; return {job: its case section}."""
        text = RUN_JOB.read_text()
        body = text.split('case "$JOB" in\n', 1)[1]
        return dict(re.findall(r"^  ([a-z-]+)\)\n(.*?)^    ;;", body, re.M | re.S))

    def test_only_build_test_make_test_step_sets_opt_out(self):
        ci = self.load_ci()
        self.assertNotIn("WCOS_TEST_RUST", ci.get("env") or {})
        for job_name, job in ci["jobs"].items():
            self.assertNotIn("WCOS_TEST_RUST", job.get("env") or {}, job_name)
            for step in job.get("steps", []):
                self.assertNotIn("WCOS_TEST_RUST", (step.get("env") or {}), job_name)
                self.assertNotIn("WCOS_TEST_RUST", step.get("run") or "", job_name)
        setters = [(job, line.strip()) for job, sec in self.job_sections().items()
                   for line in sec.splitlines() if "WCOS_TEST_RUST" in line and not line.strip().startswith("#")]
        self.assertEqual(len(setters), 1, setters)
        self.assertEqual(setters[0][0], "build-test")
        self.assertTrue(setters[0][1].endswith("env WCOS_TEST_RUST=skip make test"), setters)

    def test_rust_job_runs_make_rust_check_without_opt_out(self):
        ci = self.load_ci()
        runs = [s.get("run", "") for s in ci["jobs"]["rust"]["steps"]]
        self.assertTrue(any("testing/ci/container/run-job.sh rust" in r for r in runs), runs)
        rust = self.job_sections()["rust"]
        self.assertRegex(rust, r'(?m)^    step "[^"]+" make rust-check$')
        self.assertNotIn("WCOS_TEST_RUST", rust)

    def test_smoke_rust_check_is_still_a_required_pass(self):
        suite = tomllib.loads((REPO / "testing" / "smoke" / "suite.toml").read_text())
        entry = [t for t in suite["test"] if t["name"] == "testing.rust-check"]
        self.assertEqual(len(entry), 1)
        entry = entry[0]
        self.assertIs(entry.get("skip_exit_code"), False)
        self.assertIn("rust-check: PASS", entry["expect_stdout"])
        self.assertNotIn("WCOS_TEST_RUST", entry["cmd"])


@unittest.skipUnless(MAKE, "make not installed")
class MissingCargoDeny(unittest.TestCase):
    """cargo-deny hidden: PATH without its directory and an empty CARGO_HOME."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wcos-no-deny-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        # Keep cargo/rustfmt/clippy on PATH when they share a directory (e.g. ~/.cargo/bin)
        # with cargo-deny by mirroring that directory without cargo-deny.
        dirs = []
        for idx, d in enumerate(os.environ.get("PATH", "").split(os.pathsep)):
            if not d:
                continue
            if os.path.exists(os.path.join(d, "cargo-deny")):
                mirror = os.path.join(self.tmp, f"bin-{idx}")
                os.makedirs(mirror, exist_ok=True)
                try:
                    entries = os.listdir(d)
                except OSError:
                    entries = []
                for name in entries:
                    if name == "cargo-deny":
                        continue
                    try:
                        os.symlink(os.path.join(d, name), os.path.join(mirror, name))
                    except OSError:
                        pass
                dirs.append(mirror)
            else:
                dirs.append(d)
        self.env = {k: v for k, v in os.environ.items() if k != "WCOS_TEST_RUST"}
        self.env["PATH"] = os.pathsep.join(dirs)
        self.env["CARGO_HOME"] = os.path.join(self.tmp, "cargo-home")
        os.makedirs(self.env["CARGO_HOME"])
        if shutil.which("cargo-deny", path=self.env["PATH"]):
            self.skipTest("could not hide cargo-deny")

    def run_make(self, *args, **extra):
        env = dict(self.env, **extra)
        return subprocess.run([MAKE, *args], cwd=REPO, env=env, capture_output=True, text=True, timeout=600)

    def test_make_test_fails_clearly_without_opt_out(self):
        p = self.run_make("test")
        out = p.stdout + p.stderr
        self.assertNotEqual(p.returncode, 0, out)
        self.assertRegex(out, r"FAIL: rust-check: Rust crates found but .*cargo-deny.* missing")
        self.assertNotIn(SKIP_LINE, out)

    def test_make_rust_check_fails_even_with_opt_out(self):
        p = self.run_make("rust-check", WCOS_TEST_RUST="skip")
        out = p.stdout + p.stderr
        self.assertNotEqual(p.returncode, 0, out)
        self.assertRegex(out, r"FAIL: rust-check: Rust crates found but .*cargo-deny.* missing")

    def test_make_test_with_opt_out_runs_peloader_tests(self):
        p = self.run_make("test", WCOS_TEST_RUST="skip")
        out = p.stdout + p.stderr
        self.assertEqual(p.returncode, 0, out)
        self.assertIn(SKIP_LINE, out)
        self.assertIn("cli_tests: ", out)
        self.assertNotIn("FAIL: rust-check", out)


if __name__ == "__main__":
    unittest.main()
