#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline unit tests for kernel/config/gpu-hardware.config and kernel/sysext/*."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
GPU_FRAG = ROOT / "kernel" / "config" / "gpu-hardware.config"
WCOS_CFG = ROOT / "kernel" / "config" / "wcos.config"
LINUX_TREE = ROOT / "kernel" / "boot" / "work" / "linux-7.3.9"
BUILD_SCRIPT = ROOT / "kernel" / "sysext" / "build-gpu-sysext.py"
VERIFY_SCRIPT = ROOT / "kernel" / "sysext" / "verify-gpu-sysext.py"


def _has_e2fs_tools() -> bool:
    if os.environ.get("WCOS_SYSEXT_FORCE_NO_E2FS") == "1":
        return False
    for name in ("mke2fs", "debugfs"):
        if shutil.which(name):
            continue
        if not any((Path(d) / name).is_file() for d in ("/usr/sbin", "/sbin")):
            return False
    return True


HAS_E2FS = _has_e2fs_tools()


def parse_kconfig_fragment(path: Path) -> dict[str, str]:
    opts: dict[str, str] = {}
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^(CONFIG_[A-Z0-9_]+)=(.+)$", line)
        if not m:
            raise AssertionError(f"{path}:{lineno}: invalid Kconfig line: {raw!r}")
        key, val = m.group(1), m.group(2)
        if key in opts:
            raise AssertionError(f"{path}:{lineno}: duplicate Kconfig key: {key}")
        opts[key] = val
    return opts


def make_synthetic_modules(mod_dir: Path, ext: str = ".ko.zst") -> None:
    mod_dir.mkdir(parents=True, exist_ok=True)
    for name in ("nvidia", "nvidia-modeset", "nvidia-drm", "nvidia-uvm"):
        (mod_dir / f"{name}{ext}").write_bytes(
            f"WCOS-SYNTHETIC-MODULE:{name}:7.3.9-wcos\n".encode("utf-8")
        )


def make_synthetic_userspace(us_dir: Path) -> None:
    icd = us_dir / "usr" / "share" / "vulkan" / "icd.d"
    icd.mkdir(parents=True, exist_ok=True)
    (icd / "nvidia_icd.json").write_text(
        json.dumps({"file_format_version": "1.0.0", "ICD": {"library_path": "libGLX_nvidia.so.0"}}) + "\n",
        encoding="utf-8",
    )


class TestGpuHardwareConfig(unittest.TestCase):
    def test_fragment_policy_and_no_wcos_conflicts(self) -> None:
        gpu = parse_kconfig_fragment(GPU_FRAG)
        wcos = parse_kconfig_fragment(WCOS_CFG)

        # Early display & zstd compression
        self.assertEqual(gpu.get("CONFIG_DRM_SIMPLEDRM"), "y")
        self.assertEqual(gpu.get("CONFIG_DRM_FBDEV_EMULATION"), "y")
        self.assertEqual(gpu.get("CONFIG_MODULE_COMPRESS"), "y")
        self.assertEqual(gpu.get("CONFIG_MODULE_COMPRESS_ZSTD"), "y")
        self.assertEqual(gpu.get("CONFIG_FW_LOADER_COMPRESS"), "y")
        self.assertEqual(gpu.get("CONFIG_FW_LOADER_COMPRESS_ZSTD"), "y")

        # Real-hardware GPU drivers must be loadable modules (=m)
        self.assertEqual(gpu.get("CONFIG_DRM_NOUVEAU"), "m", "nouveau must be =m for modprobe.blacklist=nouveau")
        self.assertEqual(gpu.get("CONFIG_DRM_AMDGPU"), "m")
        self.assertEqual(gpu.get("CONFIG_DRM_AMDGPU_SI"), "y")
        self.assertEqual(gpu.get("CONFIG_DRM_AMDGPU_CIK"), "y")
        self.assertEqual(gpu.get("CONFIG_DRM_RADEON"), "m")
        self.assertEqual(gpu.get("CONFIG_DRM_I915"), "m")
        self.assertEqual(gpu.get("CONFIG_DRM_XE"), "m")

        # Must not override built-in virtual QEMU graphics from wcos.config
        self.assertEqual(wcos.get("CONFIG_DRM_VIRTIO_GPU"), "y")
        self.assertEqual(wcos.get("CONFIG_DRM_BOCHS"), "y")
        self.assertNotIn("CONFIG_DRM_VIRTIO_GPU", gpu)
        self.assertNotIn("CONFIG_DRM_BOCHS", gpu)

        # Confirm every symbol exists in Kconfig when the kernel source is here. A folder without
        # Kconfig files (for example one holding only a .config) is not the source, so no lookup.
        kconfig_files = list(LINUX_TREE.rglob("Kconfig*")) if LINUX_TREE.is_dir() else []
        if not kconfig_files:
            print(f"note: no Kconfig files under {LINUX_TREE.name}, symbol lookup not done")
        else:
            kconfig_blob = "\n".join(
                p.read_text(encoding="utf-8", errors="ignore")
                for p in kconfig_files
                if p.is_file()
            )
            for key in gpu:
                sym = key[len("CONFIG_"):]
                self.assertRegex(
                    kconfig_blob,
                    rf"(?m)^(?:menu)?config\s+{re.escape(sym)}\b",
                    f"{key} not found in linux-7.3.9 Kconfig",
                )


class TestGpuSysextScaffold(unittest.TestCase):
    @unittest.skipUnless(HAS_E2FS, "mke2fs/debugfs not installed")
    def test_build_and_verify_ext4_raw_nvidia_open(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            mods = t / "mods"
            out = t / "out"
            make_synthetic_modules(mods)

            build = subprocess.run(
                [
                    sys.executable,
                    str(BUILD_SCRIPT),
                    "--branch", "nvidia-open",
                    "--driver-version", "570.124.04",
                    "--kernel-release", "7.3.9-wcos",
                    "--modules-dir", str(mods),
                    "--output-dir", str(out),
                    "--format", "ext4",
                    "--json",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(build.returncode, 0, build.stderr)
            info = json.loads(build.stdout)
            raw_path = Path(info["artifact_path"])
            sha_path = Path(info["sha256_path"])
            self.assertTrue(raw_path.is_file())
            self.assertTrue(sha_path.is_file())
            self.assertEqual(info["extension_name"], "wcos-nvidia-open-570.124.04-7.3.9-wcos")

            verify = subprocess.run(
                [
                    sys.executable,
                    str(VERIFY_SCRIPT),
                    str(raw_path),
                    "--expected-kernel-release", "7.3.9-wcos",
                    "--expected-branch", "nvidia-open",
                    "--sha256-file", str(sha_path),
                    "--json",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(verify.returncode, 0, verify.stdout + verify.stderr)
            rep = json.loads(verify.stdout)
            self.assertEqual(rep["status"], "pass")
            self.assertEqual(rep["kernel_release"], "7.3.9-wcos")
            self.assertEqual(rep["branch"], "nvidia-open")

    @unittest.skipUnless(HAS_E2FS, "mke2fs/debugfs not installed")
    def test_build_and_verify_nvidia_580_with_abi_and_userspace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            mods = t / "mods"
            us = t / "userspace"
            out = t / "out"
            symvers = t / "Module.symvers"
            symvers.write_text("0xdeadbeef\tdrm_dev_register\tvmlinux\tEXPORT_SYMBOL\n", encoding="utf-8")
            make_synthetic_modules(mods, ext=".ko")
            make_synthetic_userspace(us)

            build = subprocess.run(
                [
                    sys.executable,
                    str(BUILD_SCRIPT),
                    "--branch", "nvidia-580",
                    "--driver-version", "580.95.05",
                    "--kernel-release", "7.3.9-wcos",
                    "--modules-dir", str(mods),
                    "--userspace-dir", str(us),
                    "--abi-file", str(symvers),
                    "--output-dir", str(out),
                    "--format", "ext4",
                    "--json",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(build.returncode, 0, build.stderr)
            info = json.loads(build.stdout)
            self.assertIsNotNone(info["kernel_abi_sha256"])

            # Verify matching ABI succeeds
            ok = subprocess.run(
                [
                    sys.executable,
                    str(VERIFY_SCRIPT),
                    info["artifact_path"],
                    "--expected-kernel-release", "7.3.9-wcos",
                    "--expected-branch", "nvidia-580",
                    "--abi-file", str(symvers),
                    "--sha256-file", info["sha256_path"],
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
            self.assertIn("VERIFY-GPU-SYSEXT: status=PASS", ok.stdout)

            # Verify mismatched ABI fails (A/B lockstep guard)
            other_symvers = t / "Module.symvers.next"
            other_symvers.write_text("0x11112222\tdrm_dev_register\tvmlinux\tEXPORT_SYMBOL\n", encoding="utf-8")
            bad_abi = subprocess.run(
                [
                    sys.executable,
                    str(VERIFY_SCRIPT),
                    info["artifact_path"],
                    "--expected-kernel-release", "7.3.9-wcos",
                    "--abi-file", str(other_symvers),
                    "--json",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(bad_abi.returncode, 1)
            rep = json.loads(bad_abi.stdout)
            self.assertEqual(rep["status"], "fail")
            self.assertTrue(any("kernel_abi_sha256" in e for e in rep["errors"]))

    def test_kernel_release_mismatch_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            mods = t / "mods"
            out = t / "out"
            make_synthetic_modules(mods)
            build = subprocess.run(
                [
                    sys.executable, str(BUILD_SCRIPT),
                    "--branch", "nvidia-open",
                    "--driver-version", "570.124.04",
                    "--kernel-release", "7.3.9-wcos",
                    "--modules-dir", str(mods),
                    "--output-dir", str(out),
                    "--format", "dir",
                    "--json",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(build.returncode, 0, build.stderr)
            info = json.loads(build.stdout)

            bad = subprocess.run(
                [
                    sys.executable, str(VERIFY_SCRIPT),
                    info["artifact_path"],
                    "--expected-kernel-release", "7.4.0-wcos",
                    "--json",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(bad.returncode, 1)
            rep = json.loads(bad.stdout)
            self.assertTrue(any("kernel_release_lock" in e for e in rep["errors"]))

    def test_rejects_unsupported_340_branch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            mods = t / "mods"
            make_synthetic_modules(mods)
            res = subprocess.run(
                [
                    sys.executable, str(BUILD_SCRIPT),
                    "--branch", "nvidia-340",
                    "--driver-version", "340.108",
                    "--kernel-release", "7.3.9-wcos",
                    "--modules-dir", str(mods),
                    "--output-dir", str(t / "out"),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 2)
            self.assertIn("unsupported GPU branch", res.stderr)

    def test_missing_required_module_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            mods = t / "mods"
            make_synthetic_modules(mods)
            (mods / "nvidia-uvm.ko.zst").unlink()
            res = subprocess.run(
                [
                    sys.executable, str(BUILD_SCRIPT),
                    "--branch", "nvidia-open",
                    "--driver-version", "570.124.04",
                    "--kernel-release", "7.3.9-wcos",
                    "--modules-dir", str(mods),
                    "--output-dir", str(t / "out"),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 2)
            self.assertIn("nvidia-uvm", res.stderr)

    def test_tampered_file_and_boot_snippet_checked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            mods = t / "mods"
            out = t / "out"
            make_synthetic_modules(mods)
            build = subprocess.run(
                [
                    sys.executable, str(BUILD_SCRIPT),
                    "--branch", "nvidia-open",
                    "--driver-version", "570.124.04",
                    "--kernel-release", "7.3.9-wcos",
                    "--modules-dir", str(mods),
                    "--output-dir", str(out),
                    "--format", "dir",
                    "--json",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(build.returncode, 0, build.stderr)
            info = json.loads(build.stdout)
            stage = Path(info["artifact_path"])

            # Verify boot snippet includes required cmdline and Safe Graphics fallback
            snippet = (
                stage / "usr" / "share" / "wcos-gpu" / f"{info['extension_name']}.boot-snippet.conf"
            ).read_text(encoding="utf-8")
            self.assertIn("modprobe.blacklist=nouveau nvidia_drm.modeset=1 nvidia_drm.fbdev=1", snippet)
            self.assertIn("WCOS Safe Graphics (nouveau)", snippet)

            # Tamper with a packaged module -> verify MUST fail
            mod = stage / "usr" / "lib" / "modules" / "7.3.9-wcos" / "updates" / "wcos-gpu" / "nvidia.ko.zst"
            mod.write_bytes(b"TAMPERED")
            bad = subprocess.run(
                [sys.executable, str(VERIFY_SCRIPT), str(stage), "--json"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(bad.returncode, 1)
            rep = json.loads(bad.stdout)
            self.assertTrue(any("manifest_files_sha256" in e for e in rep["errors"]))


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    skipped = len(result.skipped)
    failed = len(result.failures) + len(result.errors)
    passed = result.testsRun - failed - skipped
    if failed == 0 and skipped > 0:
        print(f"test_gpu_sysext: SKIP ({passed} passed, {skipped} skipped: missing mke2fs/debugfs)")
        sys.exit(77)
    print(f"test_gpu_sysext: {passed} passed, {failed} failed")
    sys.exit(0 if result.wasSuccessful() else 1)
