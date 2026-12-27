#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Contract tests for 0.1.0-preview Testing readiness.

Verifies without running QEMU or touching Compat's corpus:
  1. Every kernel/preview/ release script and launcher is exercised by
     kernel/preview/tests/test_package_vm_preview.sh (including --strict-release
     and generate-release-notes.sh) and wired into testing/smoke/suite.toml.
  2. Every sub-suite marker printed by security/scanner-proto/tests/smoke.sh
     (including CrashLoopGuard and behavioural rules integration tests) is
     asserted across the split security.scanner-proto.* entries' expect_stdout in testing/smoke/suite.toml.
"""
import pathlib
import re
import tomllib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SUITE = ROOT / "testing" / "smoke" / "suite.toml"
PREVIEW_DIR = ROOT / "kernel" / "preview"
PREVIEW_TEST = PREVIEW_DIR / "tests" / "test_package_vm_preview.sh"
SEC_SMOKE = ROOT / "security" / "scanner-proto" / "tests" / "smoke.sh"


def load_suite_by_name():
    data = tomllib.loads(SUITE.read_text(encoding="utf-8"))
    return {t["name"]: t for t in data.get("test", [])}


class PreviewReadinessTests(unittest.TestCase):
    def test_preview_scripts_are_wired_into_preview_unit_test(self):
        test_src = PREVIEW_TEST.read_text(encoding="utf-8")
        for script in (
            "package-vm-preview.sh",
            "verify-preview-release.sh",
            "generate-release-notes.sh",
            "run-wcos-vm.sh",
            "run-wcos-vm.ps1",
        ):
            self.assertTrue((PREVIEW_DIR / script).is_file(), f"missing {script}")
            self.assertIn(script, test_src, f"{script} not exercised in {PREVIEW_TEST}")
        self.assertIn("--strict-release", test_src)

    def test_preview_unit_test_is_wired_into_suite_toml(self):
        tests = load_suite_by_name()
        self.assertIn("kernel.preview.package-vm", tests)
        entry = tests["kernel.preview.package-vm"]
        self.assertEqual(entry["cmd"], "kernel/preview/tests/test_package_vm_preview.sh")
        self.assertIn("fast", entry.get("tags", []))
        self.assertIn("kernel", entry.get("tags", []))
        self.assertIn(" passed, 0 failed", entry.get("expect_stdout", []))

        self.assertIn("kernel.preview.gpu-sysext-unit", tests)
        sysext = tests["kernel.preview.gpu-sysext-unit"]
        self.assertEqual(sysext["cmd"], "python3 kernel/preview/tests/test_preview_gpu_sysext.py")
        self.assertIn("fast", sysext.get("tags", []))
        self.assertIn("kernel", sysext.get("tags", []))
        self.assertIn(" passed, 0 failed", sysext.get("expect_stdout", []))

    def test_security_smoke_markers_all_asserted_in_suite_toml(self):
        smoke_src = SEC_SMOKE.read_text(encoding="utf-8")
        markers = re.findall(r'echo "([^"]+ OK)"', smoke_src)
        self.assertIn("crash_rollback_integration OK", markers)
        self.assertIn("behavioural_dbus_integration OK", markers)
        self.assertIn("security.scanner-proto smoke OK", markers)

        tests = load_suite_by_name()
        split = [t for name, t in tests.items() if name.startswith("security.scanner-proto.")]
        self.assertTrue(split, "no split security.scanner-proto entries registered")
        expected = {m for t in split for m in t.get("expect_stdout", [])}
        missing = [m for m in markers if m not in expected]
        self.assertEqual(missing, [], f"markers in smoke.sh missing from suite.toml: {missing}")


if __name__ == "__main__":
    unittest.main()
