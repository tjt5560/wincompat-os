# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for optional boot and driver checks of saved update plans."""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import itertools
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


base = load("wcos_ab_recheck_boot_fixtures", ROOT / "kernel/tests/test_ab_update_recheck_contract.py")
snapshot = base.snapshot


class AbUpdateRecheckBootContract(unittest.TestCase):
    def setUp(self):
        self.r = base.AbUpdateRecheckContract()
        self.r.setUp()
        self.addCleanup(self.r.doCleanups)
        self.f = self.r.f
        self.boot = self.f.f
        self.root = self.r.root
        self.plan = self.r.plan
        self.update = self.root / "update.json"

    def options(self, slot="b"):
        return {
            "--manifest": str(self.update),
            "--esp-dir": str(self.boot.esp),
            "--state-file": str(self.boot.state),
            "--active-slot": slot,
        }

    def run_check(self, options=None):
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        env.pop("PYTHONDONTWRITEBYTECODE", None)
        options = self.options() if options is None else options
        return subprocess.run(
            [sys.executable, str(CLI), f"--plan={self.plan}",
             f"--build-manifest={self.f.build}", f"--candidate-root={self.f.candidate}",
             *(f"{key}={value}" for key, value in options.items())],
            capture_output=True, text=True, check=False, env=env, cwd=self.root, timeout=60,
        )

    def assert_passed(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return json.loads(result.stdout)

    def assert_failed_unchanged(self, options=None, message=None, code=None):
        before = snapshot(self.root)
        result = self.run_check(options)
        self.r.assert_failed(result, message)
        if code is not None:
            self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        self.assertEqual(snapshot(self.root), before)

    def replan(self, data, slot="b"):
        self.boot.write_manifest(data)
        result = self.f.checked() if slot == "b" else subprocess.run(
            [sys.executable, "-B", str(ROOT / "kernel/systemd-image/wcos_ab_update_plan.py"),
             f"--manifest={self.update}", f"--esp-dir={self.boot.esp}",
             f"--state-file={self.boot.state}", f"--active-slot={slot}",
             f"--build-manifest={self.f.build}", f"--candidate-root={self.f.candidate}"],
            capture_output=True, text=True, check=False, cwd=self.root, timeout=60,
        )
        plan = self.assert_passed(result)
        self.plan.write_text(result.stdout, encoding="utf-8")
        return plan

    def test_unchanged_boot_and_driver_state_passes_without_writing(self):
        before = snapshot(self.root)
        data = self.assert_passed(self.run_check())
        self.assertIs(data["boot_and_driver_checked"], True)
        self.assertIs(data["armed"], False)
        self.assertIs(data["advisory"], True)
        self.assertEqual(data["manifest_sha256"], hashlib.sha256(self.update.read_bytes()).hexdigest())
        self.assertEqual(data["boot_and_driver"]["active_slot"], "b")
        self.assertEqual(data["boot_and_driver"]["inactive_slot"], "a")
        self.assertEqual(data["boot_and_driver"]["driver"], "nouveau")
        self.assertEqual(data["boot_and_driver"]["proposed_entry"], "wcos-a+3.conf")
        self.assertEqual(snapshot(self.root), before)

    def test_omitted_options_keep_desktop_only_check(self):
        self.update.unlink()
        self.boot.state.parent.mkdir()
        self.boot.state.write_text("{}", encoding="utf-8")
        before = snapshot(self.root)
        data = self.assert_passed(self.run_check({}))
        self.assertEqual(data, {
            "status": "verified",
            "plan_sha256": hashlib.sha256(self.plan.read_bytes()).hexdigest(),
            "build_manifest_sha256": hashlib.sha256(self.f.build.read_bytes()).hexdigest(),
            "armed": False,
            "advisory": True,
            "boot_and_driver_checked": False,
            "note": "Read-only recheck. No slot was armed and no boot entry was changed. Check boot and driver state before applying.",
        })
        self.assertEqual(snapshot(self.root), before)
        (self.f.candidate / "usr/libexec/wcos/wcos-shell").unlink()
        self.assert_failed_unchanged({}, "candidate desktop verification failed")

    def test_partial_options_are_refused(self):
        options = self.options()
        for count in range(1, 4):
            for keys in itertools.combinations(options, count):
                with self.subTest(keys=keys):
                    self.assert_failed_unchanged(
                        {key: options[key] for key in keys}, "must be supplied together", code=2)

    def test_changed_update_manifest_fails(self):
        original = self.update.read_bytes()
        self.update.write_bytes(original + b"\n")
        self.assert_failed_unchanged(message="update manifest SHA-256 does not match", code=1)
        self.update.write_bytes(original)
        for value in (None, "", "bad"):
            with self.subTest(value=value):
                data = copy.deepcopy(self.r.saved)
                if value is None:
                    del data["manifest_sha256"]
                else:
                    data["manifest_sha256"] = value
                self.r.save(data)
                self.assert_failed_unchanged(message="no valid update manifest SHA-256", code=1)

    def test_current_rollback_boot_and_driver_blocks_fail(self):
        self.boot.state.parent.mkdir()
        self.boot.state.write_text("{}", encoding="utf-8")
        self.assert_failed_unchanged(message="rollback is already armed", code=1)
        self.boot.state.unlink()

        kernel = self.boot.esp / "bzImage-a"
        content = kernel.read_bytes()
        kernel.unlink()
        self.assert_failed_unchanged(message="update is now blocked", code=1)
        kernel.write_bytes(content)

        entry = self.boot.entries / "wcos-b.conf"
        original = entry.read_text(encoding="utf-8")
        entry.write_text(original.rstrip("\n") + f" {base.base.fixtures.NVIDIA}\n", encoding="utf-8")
        self.assert_failed_unchanged(message="update is now blocked", code=1)
        entry.write_text(original, encoding="utf-8")
        self.assert_passed(self.run_check())

    def test_changed_active_slot_fails(self):
        self.assert_failed_unchanged(self.options("a"), "current active slot differs", code=1)

    def test_nvidia_driver_and_changed_driver_state(self):
        new = self.boot.make_extension(base.base.fixtures.NEW)
        plan = self.replan(self.boot.nvidia_manifest(new), slot="a")
        self.assertEqual(plan["driver"], "nvidia-open")
        before = snapshot(self.root)
        data = self.assert_passed(self.run_check(self.options("a")))
        self.assertEqual(data["boot_and_driver"]["driver_sha256"], self.boot.pin(new))
        self.assertEqual(snapshot(self.root), before)

        module = new / "usr/lib/modules" / base.base.fixtures.NEW / "updates/wcos-gpu/nvidia.ko"
        module.write_bytes(b"tampered")
        self.assert_failed_unchanged(self.options("a"), "update is now blocked", code=1)

    def test_driver_difference_without_blocking_fails(self):
        new = self.boot.make_extension(base.base.fixtures.NEW)
        plan = self.replan({
            "schema": "wcos-ab-update-manifest-v1",
            "new_kernel_release": base.base.fixtures.NEW,
            "driver_extension": new.relative_to(self.root).as_posix(),
            "driver_sha256": self.boot.pin(new),
        })
        self.assertEqual(plan["driver"], "nouveau")
        entry = self.boot.entries / "wcos-b.conf"
        text = entry.read_text(encoding="utf-8")
        entry.write_text(text.rstrip("\n") + f" {base.base.fixtures.NVIDIA} wcos.gpu_driver=nvidia-open\n",
                         encoding="utf-8")
        current = self.assert_passed(self.f.checked())
        self.assertEqual(current["driver"], "nvidia-open")
        self.assert_failed_unchanged(message="current previous_driver differs", code=1)

    def test_saved_plan_differences_fail(self):
        for key, value in (
            ("driver", "nvidia-open"),
            ("previous_driver", "nvidia-open"),
            ("extension", "other"),
            ("driver_sha256", "0" * 64),
            ("new_kernel_release", "7.3.11-wcos"),
        ):
            with self.subTest(key=key):
                data = copy.deepcopy(self.r.saved)
                data[key] = value
                self.r.save(data)
                self.assert_failed_unchanged(message=f"current {key} differs", code=1)
                del data[key]
                self.r.save(data)
                self.assert_failed_unchanged(message=f"current {key} differs", code=1)
        self.r.save(self.r.saved)
        data = copy.deepcopy(self.r.saved)
        data["proposed_entry"] = "wcos-b+3.conf"
        self.r.save(data)
        self.assert_failed_unchanged(code=1)

    def test_only_read_only_check_runs_and_changed_entry_fails(self):
        cli = load("wcos_ab_recheck_boot_cli", CLI)
        planner = cli._load_planner()
        real_run = subprocess.run
        calls = []
        change = {}

        def record(command, **kw):
            calls.append(list(command))
            result = real_run(command, **kw)
            if change:
                payload = json.loads(result.stdout)
                payload.update(change)
                return subprocess.CompletedProcess(command, result.returncode, json.dumps(payload), result.stderr)
            return result

        def check():
            return cli.recheck_boot(self.plan, self.f.build, self.f.candidate,
                                    str(self.update), str(self.boot.esp), str(self.boot.state), "b")

        before = snapshot(self.root)
        with mock.patch.object(cli, "_load_planner", return_value=planner), \
                mock.patch.object(planner.subprocess, "run", side_effect=record):
            self.assertIs(check()["boot_and_driver_checked"], True)
            self.assertEqual(len(calls), 1)
            self.assertIn("check-update", calls[0])
            self.assertNotIn("arm-update", calls[0])
            for key, value in (
                ("to_entry", "wcos-a+2.conf"),
                ("to_slot", "b"),
                ("from_slot", "a"),
                ("armed", True),
            ):
                with self.subTest(key=key):
                    change.clear()
                    change[key] = value
                    with self.assertRaises(cli.RecheckError):
                        check()
        self.assertEqual(snapshot(self.root), before)

    def test_invalid_and_unsafe_boot_inputs_fail(self):
        link = self.root / "update-link.json"
        link.symlink_to(self.update)
        for key, value in (
            ("--manifest", ""),
            ("--manifest", str(self.root / "absent")),
            ("--manifest", str(link)),
            ("--esp-dir", ""),
            ("--esp-dir", str(self.root / "absent")),
            ("--state-file", ""),
            ("--active-slot", ""),
            ("--active-slot", "c"),
        ):
            with self.subTest(key=key, value=value):
                options = self.options()
                options[key] = value
                before = snapshot(self.root)
                result = self.run_check(options)
                self.assertIn(result.returncode, (1, 2), result.stdout + result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertNotIn("Traceback", result.stderr)
                self.assertEqual(snapshot(self.root), before)

    def test_desktop_changes_still_fail_with_boot_check(self):
        (self.f.candidate / "usr/libexec/wcos/wcos-shell").unlink()
        self.assert_failed_unchanged(message="candidate desktop verification failed", code=1)


if __name__ == "__main__":
    unittest.main()
