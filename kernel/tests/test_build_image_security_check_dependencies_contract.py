# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract for the installed System Check security dependencies."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BUILD = ROOT / "kernel/systemd-image/build-image.sh"


class BuildImageSecurityCheckDependenciesContract(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="wcos-security-stage-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.stage = self.root / "rootfs"
        self.stage.mkdir()
        self.lib = self.stage / "usr/libexec/wcos"
        self.env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.root),
            "LC_ALL": "C",
            "PYTHONDONTWRITEBYTECODE": "1",
        }

    def build(self):
        return subprocess.run(
            ["bash", str(BUILD), "--stage-system-check-only", str(self.stage)],
            cwd=self.root, env=self.env, capture_output=True, text=True, timeout=60,
        )

    def fixture(self):
        fixture = self.root / "fixture"
        files = {
            "proc/sys/kernel/randomize_va_space": "2",
            "proc/sys/kernel/kptr_restrict": "0",
            "proc/sys/kernel/yama/ptrace_scope": "1",
            "sys/kernel/security/lockdown": "[none] integrity confidentiality",
            "sys/devices/system/cpu/vulnerabilities/meltdown": "Not affected",
        }
        for name, value in files.items():
            path = fixture / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(value + "\n", encoding="utf-8")
        return fixture

    def test_staged_security_check_reads_hardware_diagnostics(self):
        result = self.build()
        self.assertEqual(result.returncode, 0, result.stderr)
        for name in ("installer_image_verify.py", "definitions.py"):
            installed = self.lib / name
            self.assertTrue(installed.is_file(), name)
            self.assertFalse(installed.is_symlink(), name)
            self.assertEqual(
                installed.read_bytes(),
                (ROOT / "security/scanner-proto" / name).read_bytes(),
            )
            self.assertEqual(installed.stat().st_mode & 0o777, 0o644)

        fixture = self.fixture()
        hook = self.lib / "security_system_check.py"
        direct = subprocess.run(
            [sys.executable, "-B", str(hook), "--json", "--hardware-diagnostics",
             "--hardware-root", str(fixture)],
            cwd=self.root, env=self.env, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(direct.stderr, "")
        self.assertTrue(direct.stdout, "installed security check produced no report")
        hardware = json.loads(direct.stdout)["hardware_diagnostics"]
        checks = {item["id"]: item for item in hardware["checks"]}
        self.assertEqual(checks["address_space_randomization"]["value"], "full")
        self.assertEqual(checks["kernel_pointer_restriction"]["value"], "unrestricted")
        self.assertEqual(checks["kernel_lockdown"]["value"], "none")
        self.assertEqual(checks["cpu_vulnerabilities"]["value"], "not_affected")

        reports = {}
        for name, extra in (
            ("default", []),
            ("enabled", ["--hardware-diagnostics", "--hardware-root", str(fixture)]),
        ):
            out = self.root / name
            out.mkdir()
            run = subprocess.run(
                [sys.executable, "-B", str(self.stage / "usr/bin/wcos_system_check.py"),
                 "--out-dir", str(out), "--tmp-dir", str(out),
                 "--desktop-dir", str(out / "desktop"), "--no-live-dmesg",
                 "--security-hook", str(hook), "--json", *extra],
                cwd=self.root, env=self.env, capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            reports[name] = json.loads(run.stdout)
        self.assertNotIn("hardware_diagnostics", reports["default"])
        self.assertEqual(reports["enabled"]["hardware_diagnostics"], hardware)

    def test_symlinked_dependency_destination_is_refused(self):
        self.lib.mkdir(parents=True)
        outside = self.root / "outside"
        outside.write_text("unchanged\n", encoding="utf-8")
        (self.lib / "definitions.py").symlink_to(outside)
        result = self.build()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(outside.read_text(encoding="utf-8"), "unchanged\n")


if __name__ == "__main__":
    unittest.main()
