#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline dry-run unit tests for kernel/boot/build-kernel.sh (no kernel rebuild)."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "kernel" / "boot" / "build-kernel.sh"
GPU_FRAG = ROOT / "kernel" / "config" / "gpu-hardware.config"
HW_DIR = ROOT / "kernel" / "config" / "hardware"
HW_MERGE = ROOT / "kernel" / "config" / "merge_hardware_config.py"


class TestBuildKernelCli(unittest.TestCase):
    def _run(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(SCRIPT), *args],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )

    def test_bash_syntax_and_shellcheck(self) -> None:
        r = subprocess.run(["bash", "-n", str(SCRIPT)], capture_output=True, text=True, check=False)
        self.assertEqual(r.returncode, 0, msg=r.stderr)
        if shutil.which("shellcheck"):
            sc = subprocess.run(["shellcheck", str(SCRIPT)], capture_output=True, text=True, check=False)
            self.assertEqual(sc.returncode, 0, msg=sc.stdout + sc.stderr)

    def test_help_flag(self) -> None:
        r = self._run("--help")
        self.assertEqual(r.returncode, 0, msg=r.stderr)
        self.assertIn("--config-fragment", r.stdout)
        self.assertIn("--with-modules", r.stdout)
        self.assertIn("--with-hardware-modules", r.stdout)
        self.assertIn("--dry-run", r.stdout)

    def test_default_dry_run_positional_version(self) -> None:
        r = self._run("--dry-run", "7.3.9")
        self.assertEqual(r.returncode, 0, msg=r.stdout + r.stderr)
        self.assertIn("DRY-RUN: version=7.3.9", r.stdout)
        self.assertIn("DRY-RUN: extra_fragments=0", r.stdout)
        self.assertIn("DRY-RUN: with_modules=0", r.stdout)
        self.assertIn("DRY-RUN: with_hardware_modules=0", r.stdout)
        self.assertNotIn("DRY-RUN: cmd_modules=", r.stdout)
        self.assertNotIn("DRY-RUN: cmd_hardware_merge=", r.stdout)

    def test_config_fragment_and_with_modules_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            extra = Path(td) / "extra.config"
            extra.write_text("CONFIG_DRM_SIMPLEDRM=y\n", encoding="utf-8")
            mod_out = Path(td) / "mods"
            r = self._run(
                "--dry-run",
                "--config-fragment", "kernel/config/gpu-hardware.config",
                f"--config-fragment={extra}",
                "--with-modules",
                "--modules-out", str(mod_out),
                "7.3.9",
            )
            self.assertEqual(r.returncode, 0, msg=r.stdout + r.stderr)
            self.assertIn("DRY-RUN: extra_fragments=2", r.stdout)
            self.assertIn(f"DRY-RUN: fragment={GPU_FRAG}", r.stdout)
            self.assertIn(f"DRY-RUN: fragment={extra.resolve()}", r.stdout)
            self.assertIn("DRY-RUN: with_modules=1", r.stdout)
            self.assertIn("DRY-RUN: with_hardware_modules=0", r.stdout)
            self.assertIn(f"DRY-RUN: modules_out={mod_out}", r.stdout)
            self.assertIn("DRY-RUN: cmd_modules=make -s -j$(nproc) modules", r.stdout)
            self.assertIn(f"INSTALL_MOD_PATH={mod_out}", r.stdout)
            self.assertIn("MODULES_ABI.sha256", r.stdout)

    def test_with_hardware_modules_dry_run_wires_all_fragments_and_zstd(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            mod_out = Path(td) / "hw-mods"
            r = self._run(
                "--dry-run",
                "--with-hardware-modules",
                "--modules-out", str(mod_out),
                "7.3.9",
            )
            self.assertEqual(r.returncode, 0, msg=r.stdout + r.stderr)
            self.assertIn("DRY-RUN: with_modules=1", r.stdout)
            self.assertIn("DRY-RUN: with_hardware_modules=1", r.stdout)
            self.assertIn("DRY-RUN: extra_fragments=8", r.stdout)
            self.assertIn(f"DRY-RUN: hardware_merge_tool={HW_MERGE}", r.stdout)
            self.assertIn("DRY-RUN: cmd_hardware_merge=", r.stdout)
            self.assertIn("DRY-RUN: cmd_modules=make -s -j$(nproc) modules", r.stdout)
            self.assertIn(f"INSTALL_MOD_PATH={mod_out}", r.stdout)
            self.assertIn("DRY-RUN: cmd_modules_zstd=", r.stdout)
            self.assertIn("zstd -q -T0 --rm", r.stdout)
            for frag in sorted(HW_DIR.glob("*.config")):
                self.assertIn(f"DRY-RUN: fragment={frag}", r.stdout)

    def test_rejects_missing_fragment_and_unknown_option(self) -> None:
        r1 = self._run("--dry-run", "--config-fragment", "/nonexistent/missing.config")
        self.assertEqual(r1.returncode, 2)
        self.assertIn("config fragment not found", r1.stderr)

        r2 = self._run("--dry-run", "--bogus-flag")
        self.assertEqual(r2.returncode, 2)
        self.assertIn("unknown option", r2.stderr)

        r3 = self._run("--dry-run", "7.3.9", "7.4.0")
        self.assertEqual(r3.returncode, 2)
        self.assertIn("unexpected extra positional argument", r3.stderr)

    def test_missing_tools_named_before_any_work(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Private copy of the script, so a broken check can never touch the real work/ folder.
            boot = Path(td) / "kernel" / "boot"
            boot.mkdir(parents=True)
            script = boot / "build-kernel.sh"
            shutil.copy(SCRIPT, script)
            bindir = Path(td) / "bin"
            bindir.mkdir()
            for tool in ("dirname", "python3"):
                (bindir / tool).symlink_to(shutil.which(tool))
            r = subprocess.run([shutil.which("bash"), str(script), "--with-hardware-modules", "7.3.9"],
                               env={"PATH": str(bindir)}, capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 1, msg=r.stdout + r.stderr)
            line = next(x for x in r.stderr.splitlines() if x.startswith("error: missing build tools"))
            for tool in ("flex", "bison", "bc", "xz", "curl", "zstd"):
                self.assertIn(tool, line.split())
            self.assertNotIn("python3", line.split())
            self.assertFalse((boot / "work").exists())


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    passed = result.testsRun - len(result.failures) - len(result.errors)
    failed = len(result.failures) + len(result.errors)
    print(f"test_build_kernel: {passed} passed, {failed} failed")
    sys.exit(0 if result.wasSuccessful() else 1)
