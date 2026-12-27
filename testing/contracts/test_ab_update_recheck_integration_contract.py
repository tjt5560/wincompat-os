#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only integration from desktop manifest generation to saved update plan rechecks."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
IMAGE = ROOT / "kernel/systemd-image"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


fixtures = load("wcos_update_recheck_integration_fixtures",
                ROOT / "kernel/tests/test_ab_update_build_manifest_contract.py")


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class AbUpdateRecheckIntegrationContract(unittest.TestCase):
    def setUp(self):
        self.f = fixtures.AbUpdateBuildManifestContract()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.boot = self.f.f
        self.root = self.boot.root
        self.update = self.root / "update.json"
        self.home = self.root / "home"
        self.home.mkdir()
        self.env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.home),
            "TMPDIR": str(self.home),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        self.f.build.unlink()
        self.ok(self.cli("build_manifest.py", "--rootfs", self.f.candidate,
                         "--output", self.f.build, "--wcos-desktop", "1"))
        self.ok(self.cli("build_manifest.py", "--rootfs", self.f.candidate,
                         "--verify", self.f.build))
        self.counter = 0

    def cli(self, script, *args):
        return subprocess.run(
            [sys.executable, "-B", "-W", "error::ResourceWarning",
             str(IMAGE / script), *map(str, args)],
            cwd=self.root, env=self.env, capture_output=True, text=True, timeout=60,
        )

    def ok(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        return result

    def snapshot(self):
        return fixtures.fixtures.snapshot(self.root)

    def boot_args(self, slot):
        return ["--manifest", self.update, "--esp-dir", self.boot.esp,
                "--state-file", self.boot.state, "--active-slot", slot]

    def save_plan(self, slot="b", verified=True, code=0):
        self.counter += 1
        path = self.root / f"integration-plan-{self.counter}.json"
        before = self.snapshot()
        args = [*self.boot_args(slot), "--output", path]
        if verified:
            args += ["--build-manifest", self.f.build, "--candidate-root", self.f.candidate]
        result = self.cli("wcos_ab_update_plan.py", *args)
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        self.assertTrue(path.is_file(), result.stdout + result.stderr)
        after = self.snapshot()
        after.pop(path.name)
        self.assertEqual(after, before, "saving a plan changed other files")
        plan = json.loads(path.read_text(encoding="utf-8"))
        self.assertIs(plan["armed"], False)
        self.assertIs(plan["advisory"], True)
        if code == 0:
            self.assertEqual(plan["status"], "ready")
            self.assertIs(plan["can_arm"], True)
            self.assertEqual(plan["manifest_sha256"], sha(self.update))
            if verified:
                self.assertEqual(plan["desktop_build_manifest"], {
                    "status": "verified", "sha256": sha(self.f.build), "errors": [],
                })
        return path, plan

    def recheck(self, path, full, slot="b", error=None, code=1, extra=None):
        before = self.snapshot()
        boot_before = fixtures.fixtures.snapshot(self.boot.esp)
        plan_before = path.read_bytes()
        args = ["--plan", path, "--build-manifest", self.f.build,
                "--candidate-root", self.f.candidate]
        if extra is not None:
            args += extra
        elif full:
            args += self.boot_args(slot)
        result = self.cli("wcos_ab_update_recheck.py", *args)
        self.assertEqual(self.snapshot(), before, "recheck changed files")
        self.assertEqual(fixtures.fixtures.snapshot(self.boot.esp), boot_before)
        self.assertEqual(path.read_bytes(), plan_before)
        plan = json.loads(plan_before)
        self.assertIs(plan["armed"], False)
        self.assertFalse((self.boot.entries / "wcos-a+3.conf").exists())
        self.assertFalse((self.boot.entries / "wcos-b+3.conf").exists())
        self.assertNotIn("Traceback", result.stderr)
        if error is not None:
            self.assertEqual(result.returncode, code, result.stdout + result.stderr)
            self.assertEqual(result.stdout, "")
            self.assertIn(error, result.stderr)
            return None
        data = json.loads(self.ok(result).stdout)
        self.assertEqual(data["status"], "verified")
        self.assertIs(data["armed"], False)
        self.assertIs(data["advisory"], True)
        self.assertIs(data["boot_and_driver_checked"], full)
        self.assertEqual(data["plan_sha256"], sha(path))
        self.assertEqual(data["build_manifest_sha256"], sha(self.f.build))
        if full:
            self.assertEqual(data["manifest_sha256"], sha(self.update))
            for key, value in data["boot_and_driver"].items():
                self.assertEqual(value, plan[key], key)
            self.assertEqual(data["boot_and_driver"]["proposed_entry"], plan["proposed_entry"])
        else:
            self.assertNotIn("boot_and_driver", data)
            self.assertNotIn("manifest_sha256", data)
            self.assertIn("Check boot and driver state before applying", data["note"])
        return data

    def test_saved_plans_for_both_slots_remain_unarmed(self):
        for slot, target, driver in (("b", "a", "nouveau"), ("a", "b", "nvidia-open")):
            with self.subTest(slot=slot):
                if slot == "a":
                    ext = self.boot.make_extension(fixtures.fixtures.NEW)
                    self.boot.write_manifest(self.boot.nvidia_manifest(ext))
                path, plan = self.save_plan(slot)
                self.assertEqual(plan["active_slot"], slot)
                self.assertEqual(plan["inactive_slot"], target)
                self.assertEqual(plan["driver"], driver)
                self.assertEqual(plan["proposed_entry"], f"wcos-{target}+3.conf")
                for full in (False, True, False, True):
                    self.recheck(path, full, slot)
                self.assertFalse(self.boot.state.exists())

    def test_current_boot_changes_are_detected_only_by_full_recheck(self):
        path, _ = self.save_plan()
        self.boot.state.parent.mkdir()
        self.boot.state.write_text("{}", encoding="utf-8")
        self.recheck(path, False)
        self.recheck(path, True, error="rollback is already armed")
        self.boot.state.unlink()

        kernel = self.boot.esp / "bzImage-a"
        content = kernel.read_bytes()
        kernel.unlink()
        self.recheck(path, False)
        self.recheck(path, True, error="update is now blocked")
        kernel.write_bytes(content)

        self.recheck(path, True, slot="a", error="current active slot differs")
        original = self.update.read_bytes()
        self.update.write_bytes(original + b"\n")
        self.recheck(path, False)
        self.recheck(path, True, error="update manifest SHA-256 does not match")
        self.update.write_bytes(original)

        for full in (False, True):
            self.recheck(path, full)

    def test_changed_driver_is_rejected_by_full_recheck(self):
        ext = self.boot.make_extension(fixtures.fixtures.NEW)
        self.boot.write_manifest({
            "schema": "wcos-ab-update-manifest-v1",
            "new_kernel_release": fixtures.fixtures.NEW,
            "driver_extension": ext.relative_to(self.root).as_posix(),
            "driver_sha256": self.boot.pin(ext),
        })
        path, plan = self.save_plan()
        self.assertEqual(plan["driver"], "nouveau")
        self.recheck(path, True)
        entry = self.boot.entries / "wcos-b.conf"
        text = entry.read_text(encoding="utf-8")
        entry.write_text(
            text.rstrip("\n") + f" {fixtures.fixtures.NVIDIA} wcos.gpu_driver=nvidia-open\n",
            encoding="utf-8",
        )
        self.recheck(path, False)
        self.recheck(path, True, error="current previous_driver differs")
        entry.write_text(text, encoding="utf-8")
        self.recheck(path, True)

    def test_desktop_changes_fail_both_rechecks(self):
        path, _ = self.save_plan()
        original = self.f.build.read_bytes()
        self.f.build.write_bytes(original + b"\n")
        for full in (False, True):
            self.recheck(path, full, error="build manifest SHA-256 does not match")
        self.f.build.write_bytes(original)

        shell = self.f.candidate / "usr/libexec/wcos/wcos-shell"
        content = shell.read_bytes()
        shell.write_bytes(content + b" changed")
        for full in (False, True):
            self.recheck(path, full, error="candidate desktop verification failed")
        blocked, plan = self.save_plan(code=1)
        self.assertEqual(plan["status"], "blocked")
        shell.write_bytes(content)
        unverified, _ = self.save_plan(verified=False)
        for full in (False, True):
            self.recheck(blocked, full, error="blocked or not ready")
            self.recheck(unverified, full, error="no verified desktop build manifest")
            self.recheck(path, full)

    def test_partial_boot_arguments_do_not_fall_back_to_desktop_check(self):
        path, _ = self.save_plan()
        args = self.boot_args("b")
        for index in range(0, len(args), 2):
            with self.subTest(missing=args[index]):
                self.recheck(path, True, extra=args[:index] + args[index + 2:],
                             error="must be supplied together", code=2)
        self.recheck(path, True)


if __name__ == "__main__":
    unittest.main()
