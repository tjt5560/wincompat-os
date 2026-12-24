#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests verifying lockstep between wcos-hwcheck GPU/hardware
tier classification, wcos-hwcheck.service/wcos-hwcheck-boot, and the P7-DRV
8-fragment hardware-modules kernel config bundle.

Zero root, zero QEMU, zero network.
"""

from __future__ import annotations

import ast
import configparser
import importlib.util
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
HWCHECK_PY = REPO_ROOT / "kernel/systemd-image/wcos-hwcheck.py"
HWCHECK_BOOT = REPO_ROOT / "kernel/systemd-image/guest/wcos-hwcheck-boot"
HWCHECK_SERVICE = REPO_ROOT / "kernel/systemd-image/guest/wcos-hwcheck.service"
WCOS_CONFIG = REPO_ROOT / "kernel/config/wcos.config"
GPU_HW_CONFIG = REPO_ROOT / "kernel/config/gpu-hardware.config"
HW_FRAGMENTS_DIR = REPO_ROOT / "kernel/config/hardware"
MERGE_HW_CONFIG = REPO_ROOT / "kernel/config/merge_hardware_config.py"
GPU_POLICY_DOC = REPO_ROOT / "docs/kernel/GPU_DRIVER_PACKAGING.md"
HW_MATRIX_DOC = REPO_ROOT / "docs/kernel/HARDWARE_DRIVER_MATRIX.md"

EXPECTED_FRAGMENTS = (
    "00-base-modules-firmware.config",
    "10-gpu.config",
    "20-wifi-bluetooth.config",
    "30-ethernet.config",
    "40-storage-buses.config",
    "50-audio.config",
    "60-input-gaming-webcam.config",
    "70-acpi-power-printers.config",
)

FORBIDDEN_NET_IMPORTS = frozenset(
    {
        "aiohttp",
        "ftplib",
        "http",
        "httpx",
        "paramiko",
        "requests",
        "smtplib",
        "socket",
        "ssl",
        "urllib",
    }
)


def _load_hwcheck_module():
    spec = importlib.util.spec_from_file_location("wcos_hwcheck_mod", HWCHECK_PY)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _parse_kconfig(path: Path) -> dict[str, str]:
    opts: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^(CONFIG_[A-Z0-9_]+)=(.+)$", line)
        if m:
            opts[m.group(1)] = m.group(2)
    return opts


def _build_synthetic_roots(
    base: Path,
    *,
    gpus: list[tuple[str, int, int, str | None]],
    mem_kib: int = 8 * 1024 * 1024,
    cpu_flags: str = "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush lm cx16 lahf_lm popcnt pni ssse3 sse4_1 sse4_2 avx2 vmx",
    uefi: bool = True,
    evdev_count: int = 2,
) -> tuple[Path, Path, Path]:
    sysfs = base / "sys"
    proc = base / "proc"
    dev = base / "dev"
    (sysfs / "bus/pci/devices").mkdir(parents=True, exist_ok=True)
    (sysfs / "class/drm").mkdir(parents=True, exist_ok=True)
    (sysfs / "class/input").mkdir(parents=True, exist_ok=True)
    proc.mkdir(parents=True, exist_ok=True)
    (dev / "input").mkdir(parents=True, exist_ok=True)

    if uefi:
        (sysfs / "firmware/efi/efivars").mkdir(parents=True, exist_ok=True)

    (proc / "cpuinfo").write_text(
        f"processor\t: 0\nflags\t\t: {cpu_flags}\n\n"
        f"processor\t: 1\nflags\t\t: {cpu_flags}\n",
        encoding="utf-8",
    )
    (proc / "meminfo").write_text(f"MemTotal:       {mem_kib} kB\n", encoding="utf-8")

    for i in range(evdev_count):
        (dev / "input" / f"event{i}").write_bytes(b"")

    for idx, (slot, vendor, device, drv) in enumerate(gpus):
        pdev = sysfs / "bus/pci/devices" / slot
        pdev.mkdir(parents=True, exist_ok=True)
        (pdev / "class").write_text("0x030000\n", encoding="utf-8")
        (pdev / "vendor").write_text(f"0x{vendor:04x}\n", encoding="utf-8")
        (pdev / "device").write_text(f"0x{device:04x}\n", encoding="utf-8")
        if drv:
            (pdev / "uevent").write_text(f"DRIVER={drv}\n", encoding="utf-8")
        (sysfs / "class/drm" / f"card{idx}").mkdir(parents=True, exist_ok=True)

    return sysfs, proc, dev


class TestHwcheckGpuPolicyLockstepContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.hwcheck = _load_hwcheck_module()
        cls.tmp_obj = tempfile.TemporaryDirectory(prefix="wcos-hwcheck-lockstep-")
        cls.addClassCleanup(cls.tmp_obj.cleanup)
        cls.tmp = Path(cls.tmp_obj.name)
        cls.merged_cfg = cls.tmp / "merged-p7drv.config"
        res = subprocess.run(
            [
                sys.executable,
                str(MERGE_HW_CONFIG),
                "--merge",
                "--base",
                str(WCOS_CONFIG),
                "--hardware-dir",
                str(HW_FRAGMENTS_DIR),
                "--out",
                str(cls.merged_cfg),
            ],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            raise AssertionError(f"merge_hardware_config.py failed: {res.stdout}\n{res.stderr}")
        cls.base_opts = _parse_kconfig(WCOS_CONFIG)
        cls.gpu_hw_opts = _parse_kconfig(GPU_HW_CONFIG)
        cls.merged_opts = _parse_kconfig(cls.merged_cfg)


    def test_every_hwcheck_driver_default_backed_by_merged_p7drv_config(self) -> None:
        """Every GPU driver_default emitted by wcos-hwcheck must have its backing Kconfig in P7-DRV."""
        cases = [
            # (vendor, device, bound_driver, expected_driver_default, expected_tier, expected_kconfig, expected_val)
            (0x1AF4, 0x1050, "virtio-pci", "virtio-gpu", "virtual-kms", "CONFIG_DRM_VIRTIO_GPU", "y"),
            (0x1234, 0x1111, "bochs-drm", "bochs-drm", "virtual-basic", "CONFIG_DRM_BOCHS", "y"),
            (0x1002, 0x744C, "amdgpu", "amdgpu", "Full", "CONFIG_DRM_AMDGPU", "m"),
            (0x1002, 0x15BF, None, "amdgpu", "Full", "CONFIG_DRM_AMDGPU", "m"),
            (0x1002, 0x9501, "radeon", "radeon", "Desktop-only", "CONFIG_DRM_RADEON", "m"),
            (0x8086, 0x9A49, "i915", "i915", "Full", "CONFIG_DRM_I915", "m"),
            (0x8086, 0x56A0, "xe", "xe", "Full", "CONFIG_DRM_XE", "m"),
            (0x8086, 0xE20B, None, "xe", "Full", "CONFIG_DRM_XE", "m"),
            (0x10DE, 0x2684, "nouveau", "nouveau", "Full", "CONFIG_DRM_NOUVEAU", "m"),
            (0x10DE, 0x1B80, "nouveau", "nouveau", "Full", "CONFIG_DRM_NOUVEAU", "m"),
            (0x10DE, 0x1180, "nouveau", "nouveau", "Desktop-only", "CONFIG_DRM_NOUVEAU", "m"),
            (0x10DE, 0x0640, "nouveau", "nouveau", "Desktop-only", "CONFIG_DRM_NOUVEAU", "m"),
            (0x9999, 0x0001, None, "simpledrm", "Unsupported", "CONFIG_DRM_SIMPLEDRM", "y"),
        ]
        for ven, dev, drv, exp_drv, exp_tier, kopt, exp_val in cases:
            info = self.hwcheck.classify_pci_gpu(ven, dev, drv)
            self.assertEqual(info["driver_default"], exp_drv, f"PCI {ven:04x}:{dev:04x}")
            self.assertEqual(info["tier"], exp_tier, f"PCI {ven:04x}:{dev:04x}")
            self.assertEqual(
                self.merged_opts.get(kopt),
                exp_val,
                f"Merged P7-DRV config must set {kopt}={exp_val} for hwcheck driver {exp_drv}",
            )

        # Base wcos.config must keep VM DRM built in (=y) and zero =m modules.
        self.assertEqual(self.base_opts.get("CONFIG_DRM_VIRTIO_GPU"), "y")
        self.assertEqual(self.base_opts.get("CONFIG_DRM_BOCHS"), "y")
        self.assertEqual(self.merged_opts.get("CONFIG_DRM_AMDGPU_SI"), "y")
        self.assertEqual(self.merged_opts.get("CONFIG_DRM_AMDGPU_CIK"), "y")
        self.assertEqual(self.merged_opts.get("CONFIG_DRM_FBDEV_EMULATION"), "y")

        # Every option in legacy gpu-hardware.config must stay in lockstep with the P7-DRV bundle.
        for key, val in self.gpu_hw_opts.items():
            self.assertEqual(
                self.merged_opts.get(key),
                val,
                f"P7-DRV merged config drifted from gpu-hardware.config on {key}",
            )

    def test_hwcheck_preflight_subsystems_and_security_baseline_in_p7drv_bundle(self) -> None:
        """All 8 P7-DRV fragments must preserve security baseline and back hwcheck subsystems."""
        actual = tuple(sorted(p.name for p in HW_FRAGMENTS_DIR.glob("*.config")))
        self.assertEqual(actual, EXPECTED_FRAGMENTS)

        required_merged = {
            "CONFIG_EFIVAR_FS": "y",
            "CONFIG_INPUT_EVDEV": "y",
            "CONFIG_MODULES": "y",
            "CONFIG_MODULE_UNLOAD": "y",
            "CONFIG_MODULE_COMPRESS": "y",
            "CONFIG_MODULE_COMPRESS_ZSTD": "y",
            "CONFIG_FW_LOADER": "y",
            "CONFIG_FW_LOADER_COMPRESS": "y",
            "CONFIG_FW_LOADER_COMPRESS_ZSTD": "y",
            "CONFIG_BPF_LSM": "y",
            "CONFIG_SECURITY_LANDLOCK": "y",
            "CONFIG_FANOTIFY_ACCESS_PERMISSIONS": "y",
            "CONFIG_NF_TABLES": "y",
        }
        for key, val in required_merged.items():
            self.assertEqual(
                self.merged_opts.get(key),
                val,
                f"Merged P7-DRV bundle missing {key}={val}",
            )

    def test_hwcheck_service_and_boot_wrapper_across_gpu_tiers(self) -> None:
        """wcos-hwcheck.service hardening + wcos-hwcheck-boot end-to-end across all GPU tiers."""
        cfg = configparser.ConfigParser(interpolation=None, strict=False)
        cfg.optionxform = str
        cfg.read_string(HWCHECK_SERVICE.read_text(encoding="utf-8"))
        self.assertIn("systemd-udevd.service", cfg.get("Unit", "After"))
        self.assertIn("multi-user.target", cfg.get("Unit", "Before"))
        self.assertEqual(cfg.get("Service", "ExecStart"), "/usr/libexec/wcos/wcos-hwcheck-boot")
        self.assertEqual(cfg.get("Service", "PrivateNetwork"), "yes")
        self.assertEqual(cfg.get("Service", "NoNewPrivileges"), "yes")
        self.assertEqual(cfg.get("Service", "ProtectSystem"), "strict")
        self.assertEqual(cfg.get("Service", "CapabilityBoundingSet"), "")
        self.assertEqual(cfg.get("Service", "ReadWritePaths"), "/run/wcos")

        tier_scenarios = [
            (
                "hybrid-intel-nvidia",
                [("0000:00:02.0", 0x8086, 0x9A49, "i915"), ("0000:01:00.0", 0x10DE, 0x2684, "nouveau")],
                "0",
                "Full",
                "pass",
                0,
            ),
            (
                "amd-rdna3",
                [("0000:03:00.0", 0x1002, 0x744C, "amdgpu")],
                "0",
                "Full",
                "pass",
                0,
            ),
            (
                "intel-arc-xe",
                [("0000:04:00.0", 0x8086, 0x56A0, "xe")],
                "0",
                "Full",
                "pass",
                0,
            ),
            (
                "amd-pre-gcn-radeon",
                [("0000:01:00.0", 0x1002, 0x9501, "radeon")],
                "0",
                "Desktop-only",
                "pass",
                0,
            ),
            (
                "qemu-virtio-gpu",
                [("0000:00:02.0", 0x1AF4, 0x1050, "virtio-pci")],
                "1",
                "virtual-kms",
                "pass",
                0,
            ),
            (
                "unknown-simpledrm-nonblocking",
                [("0000:00:02.0", 0x9999, 0x0001, None)],
                "0",
                "Unsupported",
                "fail",
                1,
            ),
        ]

        for label, gpus, vm_mode, exp_tier, exp_status, exp_strict_rc in tier_scenarios:
            with self.subTest(scenario=label):
                case_dir = self.tmp / f"case-{label}"
                out_dir = case_dir / "run-wcos"
                sysfs, proc, dev = _build_synthetic_roots(case_dir, gpus=gpus)

                env = os.environ.copy()
                env.update(
                    {
                        "WCOS_HWCHECK_BIN": str(HWCHECK_PY),
                        "WCOS_HWCHECK_OUT_DIR": str(out_dir),
                        "WCOS_HWCHECK_VM_MODE": vm_mode,
                        "WCOS_HWCHECK_SYSFS": str(sysfs),
                        "WCOS_HWCHECK_PROC": str(proc),
                        "WCOS_HWCHECK_DEV": str(dev),
                        "WCOS_HWCHECK_DISK_TOTAL_GIB": "128.0",
                        "WCOS_HWCHECK_DISK_FREE_GIB": "80.0",
                    }
                )
                boot = subprocess.run(
                    ["bash", str(HWCHECK_BOOT)],
                    capture_output=True,
                    text=True,
                    env=env,
                )
                # Boot wrapper must never block boot even when preflight_status == fail.
                self.assertEqual(boot.returncode, 0, msg=boot.stdout + boot.stderr)
                self.assertIn(f"status={exp_status.upper()}", boot.stdout)
                self.assertIn(f"gpu_tier={exp_tier}", boot.stdout)

                out_json = out_dir / "hwcheck.json"
                self.assertTrue(out_json.is_file())
                self.assertEqual(stat.S_IMODE(out_json.stat().st_mode), 0o644)
                data = json.loads(out_json.read_text(encoding="utf-8"))
                self.assertEqual(data["preflight_status"], exp_status)
                self.assertEqual(data["gpus"]["best_tier"], exp_tier)
                self.assertEqual(data["gpus"]["count"], len(gpus))

                # Direct --strict CLI must fail closed when preflight_status == fail.
                strict_cmd = [
                    sys.executable,
                    str(HWCHECK_PY),
                    "--sysfs",
                    str(sysfs),
                    "--proc",
                    str(proc),
                    "--dev",
                    str(dev),
                    "--disk-total-gib",
                    "128.0",
                    "--disk-free-gib",
                    "80.0",
                    "--json",
                    "--strict",
                ]
                if vm_mode == "1":
                    strict_cmd.append("--vm-mode")
                strict = subprocess.run(strict_cmd, capture_output=True, text=True)
                self.assertEqual(strict.returncode, exp_strict_rc, msg=strict.stdout + strict.stderr)

    def test_nvidia_policy_docs_spdx_and_offline_ast_lockstep(self) -> None:
        """Verify NVIDIA optional-package policy, docs alignment, MPL-2.0 SPDX, and zero network imports."""
        allowed_pkgs = {None, "nvidia-open-wcos", "nvidia-580-wcos"}
        for dev_id in (0x0190, 0x0640, 0x0DC0, 0x1180, 0x1340, 0x1B80, 0x1E00, 0x2684, 0x3500):
            info = self.hwcheck.classify_pci_gpu(0x10DE, dev_id, "nouveau")
            self.assertEqual(info["driver_default"], "nouveau")
            self.assertIn(info["optional_package"], allowed_pkgs)
            self.assertNotIn("340", str(info["optional_package"]))
            self.assertNotIn("470", str(info["optional_package"]))

        gpu_doc = GPU_POLICY_DOC.read_text(encoding="utf-8")
        hw_doc = HW_MATRIX_DOC.read_text(encoding="utf-8")
        for token in ("amdgpu", "i915", "xe", "nouveau", "simpledrm"):
            self.assertIn(token, gpu_doc, f"{GPU_POLICY_DOC.name} missing {token}")
            self.assertIn(token, hw_doc, f"{HW_MATRIX_DOC.name} missing {token}")
        self.assertIn("radeon", hw_doc, f"{HW_MATRIX_DOC.name} missing radeon")
        for pkg in ("nvidia-open-wcos", "nvidia-580-wcos"):
            self.assertIn(pkg, gpu_doc, f"{GPU_POLICY_DOC.name} missing {pkg}")

        for py_path in (HWCHECK_PY, Path(__file__)):
            src = py_path.read_text(encoding="utf-8")
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                "\n".join(src.splitlines()[:5]),
                f"{py_path.name} missing MPL-2.0 SPDX header",
            )
            tree = ast.parse(src, filename=py_path.name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)


if __name__ == "__main__":
    unittest.main()
