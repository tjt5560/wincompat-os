#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for P7-DRV hardware modules + P7-36 udev packaging in build-image.sh."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
BUILD_IMAGE = REPO_ROOT / "kernel" / "systemd-image" / "build-image.sh"
MAKE_LIVE_ISO = REPO_ROOT / "installer" / "make_live_iso.sh"
UDEV_RULE = REPO_ROOT / "kernel" / "systemd-image" / "udev" / "70-wcos-gaming-hid.rules"


def _make_fake_modules_stage(base: Path, kver: str = "7.3.9-wcos", with_raw_ko: bool = False) -> Path:
    stage = base / "modules-stage"
    kdir = stage / "lib" / "modules" / kver
    (kdir / "kernel" / "drivers" / "hid").mkdir(parents=True, exist_ok=True)
    (kdir / "kernel" / "drivers" / "gpu" / "drm" / "i915").mkdir(parents=True, exist_ok=True)
    (kdir / "modules.dep").write_text("kernel/drivers/hid/hid-playstation.ko.zst:\n", encoding="utf-8")
    (kdir / "kernel" / "drivers" / "hid" / "hid-playstation.ko.zst").write_bytes(b"fake-zst-ps")
    (kdir / "kernel" / "drivers" / "gpu" / "drm" / "i915" / "i915.ko.zst").write_bytes(b"fake-zst-i915")
    if with_raw_ko:
        (kdir / "kernel" / "drivers" / "hid" / "uncompressed.ko").write_bytes(b"raw-ko")
    return stage



def _env_with_fake_kernel(base: Path) -> dict[str, str]:
    k = base / "fake-bzImage-wcos"
    if not k.exists():
        k.write_bytes(b"fake-kernel")
    env = os.environ.copy()
    env["KERNEL"] = str(k)
    return env


class TestBuildImageHardwareModules(unittest.TestCase):
    def test_dry_run_reports_hardware_modules_and_gaming_udev_rule(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-hwmods-dry-") as td:
            stage = _make_fake_modules_stage(Path(td))
            res = subprocess.run(
                ["bash", str(BUILD_IMAGE), "--dry-run", "--with-hardware-modules-dir", str(stage)],
                cwd=REPO_ROOT,
                env=_env_with_fake_kernel(Path(td)),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr + res.stdout)
            self.assertIn("BUILD-IMAGE-DRY-RUN:", res.stdout)
            self.assertIn("gaming_hid_udev_rule=/usr/lib/udev/rules.d/70-wcos-gaming-hid.rules", res.stdout)
            self.assertIn("hardware_modules_kver=7.3.9-wcos", res.stdout)
            self.assertIn("hardware_modules_ko_zst=2", res.stdout)
            self.assertIn("hardware_modules_dest=/usr/lib/modules/7.3.9-wcos", res.stdout)

    def test_stage_hardware_modules_only_and_live_iso_dry_run_integration(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-hwmods-stage-") as td:
            root = Path(td)
            stage = _make_fake_modules_stage(root)
            rootfs = root / "rootfs"
            rootfs.mkdir()
            res = subprocess.run(
                [
                    "bash",
                    str(BUILD_IMAGE),
                    "--with-hardware-modules-dir",
                    str(stage),
                    "--stage-hardware-modules-only",
                    str(rootfs),
                ],
                cwd=REPO_ROOT,
                env=_env_with_fake_kernel(Path(td)),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr + res.stdout)
            self.assertIn("STAGE-HARDWARE-MODULES: kver=7.3.9-wcos ko_zst=2", res.stdout)

            dep = rootfs / "usr" / "lib" / "modules" / "7.3.9-wcos" / "modules.dep"
            ko = rootfs / "usr" / "lib" / "modules" / "7.3.9-wcos" / "kernel" / "drivers" / "hid" / "hid-playstation.ko.zst"
            udev = rootfs / "usr" / "lib" / "udev" / "rules.d" / "70-wcos-gaming-hid.rules"
            self.assertTrue(dep.is_file())
            self.assertTrue(ko.is_file())
            self.assertTrue(udev.is_file())
            self.assertEqual(stat.S_IMODE(udev.stat().st_mode), 0o644)
            self.assertEqual(udev.read_text(encoding="utf-8"), UDEV_RULE.read_text(encoding="utf-8"))

            # Verify Live ISO builder accepts the staged rootfs in --dry-run mode.
            fake_k = root / "bzImage-wcos"
            fake_i = root / "initramfs.cpio.gz"
            fake_e = root / "systemd-bootx64.efi"
            for f in (fake_k, fake_i, fake_e):
                f.write_bytes(b"wcos-test-artifact")
            out_dir = root / "iso-out"
            iso_res = subprocess.run(
                [
                    "bash",
                    str(MAKE_LIVE_ISO),
                    "--dry-run",
                    "--kernel",
                    str(fake_k),
                    "--initramfs",
                    str(fake_i),
                    "--efi-boot",
                    str(fake_e),
                    "--rootfs-dir",
                    str(rootfs),
                    "--out-dir",
                    str(out_dir),
                ],
                cwd=REPO_ROOT,
                env=_env_with_fake_kernel(Path(td)),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(iso_res.returncode, 0, msg=iso_res.stderr + iso_res.stdout)
            payload = json.loads(iso_res.stdout)
            self.assertEqual(payload["status"], "dry_run_ok")
            self.assertEqual(payload["manifest"]["schema"], "wcos-live-iso-manifest-v1")
            self.assertTrue(payload["manifest"]["offline_only"])

    def test_fail_closed_rejects_raw_ko_symlinks_and_unsafe_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-hwmods-fail-") as td:
            root = Path(td)
            # 1. Raw uncompressed .ko rejected
            bad_raw = _make_fake_modules_stage(root / "raw", with_raw_ko=True)
            r1 = subprocess.run(
                ["bash", str(BUILD_IMAGE), "--dry-run", "--with-hardware-modules-dir", str(bad_raw)],
                cwd=REPO_ROOT,
                env=_env_with_fake_kernel(Path(td)),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(r1.returncode, 0)
            self.assertIn("uncompressed .ko", r1.stderr)

            # 2. Symlink modules dir rejected
            good = _make_fake_modules_stage(root / "good")
            sym_mod = root / "sym-mods"
            os.symlink(good, sym_mod)
            r2 = subprocess.run(
                ["bash", str(BUILD_IMAGE), "--dry-run", "--with-hardware-modules-dir", str(sym_mod)],
                cwd=REPO_ROOT,
                env=_env_with_fake_kernel(Path(td)),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(r2.returncode, 0)
            self.assertIn("symlink", r2.stderr)

            # 3. Symlink stage rootfs rejected
            real_rootfs = root / "real-rootfs"
            real_rootfs.mkdir()
            sym_rootfs = root / "sym-rootfs"
            os.symlink(real_rootfs, sym_rootfs)
            r3 = subprocess.run(
                [
                    "bash",
                    str(BUILD_IMAGE),
                    "--with-hardware-modules-dir",
                    str(good),
                    "--stage-hardware-modules-only",
                    str(sym_rootfs),
                ],
                cwd=REPO_ROOT,
                env=_env_with_fake_kernel(Path(td)),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(r3.returncode, 0)
            self.assertIn("symlink", r3.stderr)

            # 4. Unsafe /proc path rejected
            r4 = subprocess.run(
                ["bash", str(BUILD_IMAGE), "--dry-run", "--with-hardware-modules-dir", "/proc/self"],
                cwd=REPO_ROOT,
                env=_env_with_fake_kernel(Path(td)),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(r4.returncode, 0)
            self.assertIn("unsafe", r4.stderr)


if __name__ == "__main__":
    unittest.main()
