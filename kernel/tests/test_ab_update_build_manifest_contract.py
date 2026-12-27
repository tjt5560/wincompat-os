# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for optional desktop manifest verification in A/B update plans."""
from __future__ import annotations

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
CLI = ROOT / "kernel/systemd-image/wcos_ab_update_plan.py"


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


fixtures = load("wcos_ab_build_manifest_fixtures", ROOT / "kernel/tests/test_ab_update_plan_contract.py")
manifest = load("wcos_ab_build_manifest_verifier", ROOT / "kernel/systemd-image/build_manifest.py")


class AbUpdateBuildManifestContract(unittest.TestCase):
    def setUp(self):
        self.f = fixtures.AbUpdatePlanContract()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.f.write_manifest()
        self.candidate = self.f.root / "candidate"
        self.candidate.mkdir()
        for _, guest, required in manifest.COMPONENT_SPECS + manifest.DESKTOP_SECURITY_SPECS:
            if required:
                path = self.candidate / guest.lstrip("/")
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b'{"enabled": false}' if guest.endswith("open-gate.json") else guest.encode())
        link = self.candidate / manifest.DESKTOP_SECURITY_LINK.lstrip("/")
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(manifest.DESKTOP_SECURITY_LINK_TARGET)
        self.build = self.f.root / "build-manifest.json"
        self.write_build(manifest.build_manifest(self.candidate))

    def write_build(self, data):
        self.build.write_text(manifest.serialize_manifest(data), encoding="utf-8")

    def run_plan(self, *extra):
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        return subprocess.run(
            [sys.executable, "-B", str(CLI), "--manifest", str(self.f.root / "update.json"),
             "--esp-dir", str(self.f.esp), "--state-file", str(self.f.state),
             "--active-slot", "b", *map(str, extra)],
            capture_output=True, text=True, check=False, env=env, cwd=self.f.root, timeout=60,
        )

    def checked(self, *extra):
        return self.run_plan("--build-manifest", self.build, "--candidate-root", self.candidate, *extra)

    def assert_blocked(self, result):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        plan = json.loads(result.stdout)
        self.assertEqual(plan["status"], "blocked")
        self.assertIs(plan["can_arm"], False)
        self.assertIs(plan["armed"], False)
        for key in ("driver", "extension", "driver_sha256", "proposed_entry"):
            self.assertIsNone(plan[key])
        self.assertEqual(plan["desktop_build_manifest"]["status"], "failed")
        self.assertTrue(plan["desktop_build_manifest"]["errors"])
        self.assertIn("desktop build manifest verification failed", plan["error"])
        return plan

    def test_matching_candidate_is_ready_and_read_only(self):
        before = fixtures.snapshot(self.f.root)
        result = self.checked()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        plan = json.loads(result.stdout)
        self.assertEqual(plan["status"], "ready")
        self.assertIs(plan["can_arm"], True)
        self.assertIs(plan["armed"], False)
        self.assertEqual(plan["desktop_build_manifest"], {
            "status": "verified",
            "sha256": hashlib.sha256(self.build.read_bytes()).hexdigest(),
            "errors": [],
        })
        baseline = json.loads(self.run_plan().stdout)
        del plan["desktop_build_manifest"]
        self.assertEqual(plan, baseline)
        self.assertEqual(fixtures.snapshot(self.f.root), before)

    def test_changed_and_missing_files_block_plan(self):
        path = self.candidate / "usr/libexec/wcos/archive_scan_hook.py"
        original = path.read_bytes()
        path.write_bytes(b"changed")
        self.assert_blocked(self.checked())
        path.unlink()
        output = self.f.root / "blocked.json"
        result = self.checked("--output", output)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        plan = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(plan["status"], "blocked")
        self.assertFalse(plan["can_arm"])
        self.assertIn("archive-scan-hook", plan["error"])
        path.write_bytes(original)
        self.assertEqual(self.checked().returncode, 0)

    def test_invalid_missing_and_non_desktop_inputs_block_plan(self):
        original = self.build.read_bytes()
        for content in (b"{", b"[]", b'{"schema_version": 99}'):
            with self.subTest(content=content):
                self.build.write_bytes(content)
                self.assert_blocked(self.checked())
        self.build.unlink()
        self.assert_blocked(self.checked())
        self.write_build(manifest.build_manifest(self.candidate, wcos_desktop=False))
        self.assert_blocked(self.checked())
        self.build.write_bytes(original)
        self.assert_blocked(self.run_plan("--build-manifest", self.build,
                                          "--candidate-root", self.f.root / "absent"))
        self.assert_blocked(self.run_plan("--build-manifest", "", "--candidate-root", self.candidate))
        link = self.f.root / "linked.json"
        link.symlink_to(self.build)
        self.assert_blocked(self.run_plan("--build-manifest", link, "--candidate-root", self.candidate))

    def test_older_desktop_manifest_is_accepted(self):
        data = json.loads(self.build.read_text(encoding="utf-8"))
        del data["desktop_security_version"]
        names = {name for name, _, _ in manifest.COMPONENT_SPECS}
        data["components"] = {k: v for k, v in data["components"].items() if k in names}
        self.write_build(data)
        result = self.checked()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_existing_block_remains_blocked(self):
        self.f.state.parent.mkdir()
        self.f.state.write_text("{}", encoding="utf-8")
        baseline = self.run_plan()
        self.assertEqual(baseline.returncode, 1)
        result = self.checked()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        plan = json.loads(result.stdout)
        self.assertEqual(plan.pop("desktop_build_manifest")["status"], "verified")
        self.assertEqual(plan, json.loads(baseline.stdout))
        (self.candidate / "usr/libexec/wcos/wcos-shell").unlink()
        blocked = self.assert_blocked(self.checked())
        self.assertIn("rollback is already armed", blocked["error"])

    def test_plans_without_build_manifest_ignore_candidate_state(self):
        baseline = self.run_plan()
        self.assertEqual(baseline.returncode, 0, baseline.stderr)
        plan = json.loads(baseline.stdout)
        self.assertNotIn("desktop_build_manifest", plan)
        self.build.unlink()
        (self.candidate / "usr/libexec/wcos/wcos-shell").unlink()
        again = self.run_plan()
        self.assertEqual(again.returncode, 0)
        self.assertEqual(again.stdout, baseline.stdout)

    def test_incomplete_options_and_output_into_candidate_are_refused(self):
        for args in (
            ("--build-manifest", self.build),
            ("--candidate-root", self.candidate),
            ("--build-manifest", self.build, "--candidate-root", self.candidate,
             "--output", self.candidate / "plan.json"),
        ):
            with self.subTest(args=args):
                before = fixtures.snapshot(self.f.root)
                result = self.run_plan(*args)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertIn("AB-UPDATE-PLAN: ERROR", result.stderr)
                self.assertEqual(fixtures.snapshot(self.f.root), before)


if __name__ == "__main__":
    unittest.main()
