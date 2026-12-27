# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for rechecking saved A/B update plans."""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "kernel/systemd-image/wcos_ab_update_recheck.py"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


base = load("wcos_ab_recheck_fixtures", ROOT / "kernel/tests/test_ab_update_build_manifest_contract.py")
snapshot = base.fixtures.snapshot


class AbUpdateRecheckContract(unittest.TestCase):
    def setUp(self):
        self.f = base.AbUpdateBuildManifestContract()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.root = self.f.f.root
        self.plan = self.root / "saved-plan.json"
        result = self.f.checked("--output", self.plan)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.saved = json.loads(self.plan.read_text(encoding="utf-8"))

    def run_recheck(self, plan=None, build=None, candidate=None):
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        env.pop("PYTHONDONTWRITEBYTECODE", None)
        return subprocess.run(
            [sys.executable, str(CLI),
             f"--plan={self.plan if plan is None else plan}",
             f"--build-manifest={self.f.build if build is None else build}",
             f"--candidate-root={self.f.candidate if candidate is None else candidate}"],
            capture_output=True, text=True, check=False, env=env, cwd=self.root, timeout=60,
        )

    def save(self, data):
        self.plan.write_text(json.dumps(data), encoding="utf-8")

    def assert_failed(self, result, message=None):
        self.assertIn(result.returncode, (1, 2), result.stdout + result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn("AB-UPDATE-RECHECK:", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        if message is not None:
            self.assertIn(message, result.stderr)

    def test_unchanged_plan_passes_without_writing(self):
        before = snapshot(self.root)
        result = self.run_recheck()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data["status"], "verified")
        self.assertIs(data["armed"], False)
        self.assertIs(data["advisory"], True)
        self.assertEqual(data["build_manifest_sha256"], hashlib.sha256(self.f.build.read_bytes()).hexdigest())
        self.assertEqual(data["plan_sha256"], hashlib.sha256(self.plan.read_bytes()).hexdigest())
        self.assertEqual(snapshot(self.root), before)

    def test_changed_manifest_fails_even_if_root_still_matches(self):
        original = self.f.build.read_bytes()
        self.f.build.write_bytes(original + b"\n")
        self.assertEqual(base.manifest.verify_manifest(self.f.build, self.f.candidate), [])
        before = snapshot(self.root)
        self.assert_failed(self.run_recheck(), "build manifest SHA-256 does not match")
        self.assertEqual(snapshot(self.root), before)

    def test_changed_missing_and_symlinked_root_files_fail(self):
        path = self.f.candidate / "usr/libexec/wcos/archive_scan_hook.py"
        original = path.read_bytes()
        path.write_bytes(b"changed")
        before = snapshot(self.root)
        self.assert_failed(self.run_recheck(), "archive-scan-hook")
        self.assertEqual(snapshot(self.root), before)
        path.unlink()
        self.assert_failed(self.run_recheck(), "archive-scan-hook")
        outside = self.root / "outside"
        outside.write_bytes(original)
        path.symlink_to(outside)
        self.assert_failed(self.run_recheck(), "archive-scan-hook")
        path.unlink()
        path.write_bytes(original)
        self.assertEqual(self.run_recheck().returncode, 0)

    def test_blocked_plan_fails(self):
        path = self.f.candidate / "usr/libexec/wcos/wcos-shell"
        original = path.read_bytes()
        path.write_bytes(b"changed")
        blocked = self.f.checked()
        self.assertEqual(blocked.returncode, 1, blocked.stdout + blocked.stderr)
        self.plan.write_text(blocked.stdout, encoding="utf-8")
        path.write_bytes(original)
        self.assert_failed(self.run_recheck(), "blocked or not ready")

    def test_plan_without_verified_desktop_manifest_fails(self):
        plain = self.f.run_plan()
        self.assertEqual(plain.returncode, 0, plain.stdout + plain.stderr)
        self.plan.write_text(plain.stdout, encoding="utf-8")
        self.assert_failed(self.run_recheck(), "no verified desktop build manifest")
        digest = self.saved["desktop_build_manifest"]["sha256"]
        for desktop in (
            None, {}, [],
            {"status": "failed", "sha256": digest, "errors": []},
            {"status": "verified", "sha256": digest, "errors": ["failure"]},
            {"status": "verified", "sha256": None, "errors": []},
        ):
            with self.subTest(desktop=desktop):
                data = copy.deepcopy(self.saved)
                data["desktop_build_manifest"] = desktop
                self.save(data)
                self.assert_failed(self.run_recheck(), "no verified desktop build manifest")

    def test_inconsistent_plan_fails(self):
        for key, value in (
            ("schema", "other"), ("status", "blocked"), ("can_arm", False),
            ("can_arm", 1), ("armed", True), ("advisory", False),
            ("error", "failure"), ("inactive_slot", "b"), ("proposed_entry", None),
        ):
            with self.subTest(key=key, value=value):
                data = copy.deepcopy(self.saved)
                data[key] = value
                self.save(data)
                self.assert_failed(self.run_recheck())

    def test_malformed_missing_and_unsafe_inputs_fail(self):
        for content in (b"", b"{", b"[]", b"\xff", b'{"schema": 1, "schema": 2}', b" " * (256 * 1024 + 1)):
            with self.subTest(content=content[:30]):
                self.plan.write_bytes(content)
                self.assert_failed(self.run_recheck())
        self.save(self.saved)
        link = self.root / "plan-link.json"
        link.symlink_to(self.plan)
        self.assert_failed(self.run_recheck(plan=link))
        self.assert_failed(self.run_recheck(plan=""))
        self.assert_failed(self.run_recheck(plan=self.root / "absent"))
        self.assert_failed(self.run_recheck(build=self.root / "absent"))
        self.assert_failed(self.run_recheck(candidate=self.root / "absent"))

    def test_older_desktop_manifest_passes(self):
        data = json.loads(self.f.build.read_text(encoding="utf-8"))
        del data["desktop_security_version"]
        names = {name for name, _, _ in base.manifest.COMPONENT_SPECS}
        data["components"] = {k: v for k, v in data["components"].items() if k in names}
        self.f.write_build(data)
        result = self.f.checked()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.plan.write_text(result.stdout, encoding="utf-8")
        rechecked = self.run_recheck()
        self.assertEqual(rechecked.returncode, 0, rechecked.stdout + rechecked.stderr)


if __name__ == "__main__":
    unittest.main()
