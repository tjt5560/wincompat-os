# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for saving A/B update recheck results to a new file."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "kernel/systemd-image/wcos_ab_update_recheck.py"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


base = load("wcos_ab_recheck_output_fixtures", ROOT / "kernel/tests/test_ab_update_recheck_boot_contract.py")
snapshot = base.snapshot


class AbUpdateRecheckOutputContract(unittest.TestCase):
    def setUp(self):
        self.b = base.AbUpdateRecheckBootContract()
        self.b.setUp()
        self.addCleanup(self.b.doCleanups)
        self.root = self.b.root

    def run_cli(self, *extra, boot=False):
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        env.pop("PYTHONDONTWRITEBYTECODE", None)
        args = [sys.executable, str(CLI), f"--plan={self.b.plan}",
                f"--build-manifest={self.b.f.build}", f"--candidate-root={self.b.f.candidate}"]
        if boot:
            args += [f"{key}={value}" for key, value in self.b.options().items()]
        args += list(map(str, extra))
        return subprocess.run(args, capture_output=True, text=True, check=False,
                              env=env, cwd=self.root, timeout=60)

    def assert_refused(self, output, boot=False):
        before = snapshot(self.root)
        result = self.run_cli(f"--output={output}", boot=boot)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn("AB-UPDATE-RECHECK: ERROR", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(snapshot(self.root), before)

    def test_saves_same_result_with_and_without_boot_check(self):
        for boot in (False, True):
            with self.subTest(boot=boot):
                default = self.run_cli(boot=boot)
                self.assertEqual(default.returncode, 0, default.stdout + default.stderr)
                output = self.root / f"result-{boot}.json"
                before = snapshot(self.root)
                result = self.run_cli(f"--output={output}", boot=boot)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertEqual(output.read_text(encoding="utf-8"), default.stdout)
                self.assertEqual(output.stat().st_mode & 0o777, 0o600)
                data = json.loads(output.read_text(encoding="utf-8"))
                self.assertIs(data["boot_and_driver_checked"], boot)
                self.assertIs(data["armed"], False)
                after = snapshot(self.root)
                del after[output.name]
                self.assertEqual(after, before)

    def test_default_stdout_and_relative_output(self):
        before = snapshot(self.root)
        default = self.run_cli()
        self.assertEqual(default.returncode, 0, default.stderr)
        self.assertEqual(json.loads(default.stdout)["status"], "verified")
        self.assertEqual(snapshot(self.root), before)
        result = self.run_cli("--output", "relative-result.json")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / "relative-result.json").read_text(encoding="utf-8"), default.stdout)

    def test_existing_files_directories_and_symlinks_are_not_overwritten(self):
        existing = self.root / "existing.json"
        existing.write_text("keep", encoding="utf-8")
        directory = self.root / "existing-dir"
        directory.mkdir()
        link = self.root / "link.json"
        link.symlink_to(existing)
        dangling = self.root / "dangling.json"
        dangling.symlink_to(self.root / "absent.json")
        hard = self.root / "hard.json"
        os.link(self.b.plan, hard)
        for path in (existing, directory, link, dangling, hard, self.b.plan, self.b.f.build):
            with self.subTest(path=path.name):
                self.assert_refused(path)
        self.assertFalse((self.root / "absent.json").exists())

    def test_candidate_root_and_input_files_are_protected(self):
        candidate = self.b.f.candidate
        for path in (candidate, candidate / "result.json", candidate / "usr/result.json",
                     self.b.plan / "result.json", self.b.f.build / "result.json",
                     "candidate/result.json"):
            with self.subTest(path=str(path)):
                self.assert_refused(path)

    def test_efi_and_boot_inputs_are_protected(self):
        esp = self.b.boot.esp
        for path in (esp, esp / "result.json", esp / "loader/entries/result.json",
                     self.b.update, self.b.update / "result.json",
                     self.b.boot.state, self.b.boot.state / "result.json",
                     "/efi/result.json", "/boot/result.json"):
            with self.subTest(path=str(path)):
                self.assert_refused(path, boot=True)

    def test_driver_inputs_are_protected(self):
        fixtures = base.base.base.fixtures
        boot = self.b.boot
        new = boot.make_extension(fixtures.NEW)
        store = self.root / "driver-store"
        store.mkdir()
        self.b.replan(boot.nvidia_manifest(new, driver_store="driver-store"), slot="a")
        options = self.b.options("a")
        for path in (new / "result.json", boot.active / "result.json", store / "result.json"):
            with self.subTest(path=str(path)):
                before = snapshot(self.root)
                result = self.run_cli(*(f"{k}={v}" for k, v in options.items()), f"--output={path}")
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertEqual(snapshot(self.root), before)
        output = self.root / "driver-result.json"
        result = self.run_cli(*(f"{k}={v}" for k, v in options.items()), f"--output={output}")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads(output.read_text())["boot_and_driver"]["driver"], "nvidia-open")

    def test_unsafe_and_missing_output_paths_are_refused(self):
        link = self.root / "linked"
        link.symlink_to(self.b.f.candidate, target_is_directory=True)
        for path in ("", ".", "..", "../outside.json", str(self.root) + "/",
                     self.root / "missing/result.json", link / "result.json",
                     self.root / "bad\nname.json"):
            with self.subTest(path=str(path)):
                self.assert_refused(path)

    def test_failed_recheck_writes_no_output(self):
        output = self.root / "failed.json"
        self.b.f.build.write_bytes(self.b.f.build.read_bytes() + b"\n")
        before = snapshot(self.root)
        result = self.run_cli(f"--output={output}")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertFalse(output.exists())
        self.assertEqual(snapshot(self.root), before)

    def test_changed_malformed_update_manifest_keeps_failure(self):
        self.b.update.write_text("{", encoding="utf-8")
        output = self.root / "failed.json"
        before = snapshot(self.root)
        result = self.run_cli(f"--output={output}", boot=True)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("update manifest SHA-256 does not match", result.stderr)
        self.assertEqual(snapshot(self.root), before)

    def test_file_created_during_write_is_not_overwritten(self):
        cli = load("wcos_ab_recheck_output_cli", CLI)
        output = self.root / "race.json"
        real_link = os.link

        def race(src, dst, **kw):
            output.write_text("concurrent", encoding="utf-8")
            return real_link(src, dst, **kw)

        stdout, stderr = io.StringIO(), io.StringIO()
        old_mask = os.umask(0o077)
        try:
            with mock.patch.object(cli.os, "link", side_effect=race), \
                    contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = cli.main([f"--plan={self.b.plan}", f"--build-manifest={self.b.f.build}",
                                 f"--candidate-root={self.b.f.candidate}", f"--output={output}"])
        finally:
            os.umask(old_mask)
        self.assertEqual(code, 2, stdout.getvalue() + stderr.getvalue())
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(output.read_text(encoding="utf-8"), "concurrent")
        self.assertEqual(list(self.root.glob(".wcos-update-recheck-*")), [])


if __name__ == "__main__":
    unittest.main()
