#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Host-only policy & lint tests for kernel/config/ and kernel/boot/."""
from __future__ import annotations

import os
import pathlib
import re
import shutil
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
WCOS_CONFIG = ROOT / "kernel" / "config" / "wcos.config"
GPU_HW_CONFIG = ROOT / "kernel" / "config" / "gpu-hardware.config"
BOOT_DIR = ROOT / "kernel" / "boot"


def _parse_config(path: pathlib.Path) -> dict[str, str]:
    opts: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^(CONFIG_[A-Z0-9_]+)=(.+)$", line)
        if m:
            opts[m.group(1)] = m.group(2)
    return opts


class KernelConfigPolicyTests(unittest.TestCase):
    def test_wcos_config_has_no_modules_and_keeps_baseline_policies(self) -> None:
        opts = _parse_config(WCOS_CONFIG)
        modules = [k for k, v in opts.items() if v == "m"]
        self.assertEqual(modules, [], f"bzImage-only wcos.config must not set =m: {modules}")

        required_y = (
            "CONFIG_BINFMT_MISC",
            "CONFIG_NTSYNC",
            "CONFIG_SECCOMP_FILTER",
            "CONFIG_USER_NS",
            "CONFIG_DRM",
            "CONFIG_DRM_BOCHS",
            "CONFIG_DRM_VIRTIO_GPU",
            "CONFIG_FANOTIFY",
            "CONFIG_FANOTIFY_ACCESS_PERMISSIONS",
            "CONFIG_BPF_SYSCALL",
            "CONFIG_BPF_LSM",
            "CONFIG_CGROUP_BPF",
            "CONFIG_SECURITY_LANDLOCK",
            "CONFIG_SECURITY_YAMA",
            "CONFIG_SECURITY_LOCKDOWN_LSM",
            "CONFIG_SECURITY_SAFESETID",
            "CONFIG_NF_TABLES",
            "CONFIG_NF_TABLES_INET",
            "CONFIG_NFT_SOCKET",
            "CONFIG_FORTIFY_SOURCE",
            "CONFIG_INIT_ON_ALLOC_DEFAULT_ON",
            "CONFIG_RANDOMIZE_KSTACK_OFFSET_DEFAULT",
            "CONFIG_PSI",
            "CONFIG_EFIVAR_FS",
        )
        for key in required_y:
            self.assertEqual(opts.get(key), "y", f"{key} must be =y in wcos.config")

        # CONFIG_LEGACY_TIOCSTI=n is queued for the next planned kernel rebuild;
        # ensure the fragment never re-enables it.
        self.assertNotEqual(opts.get("CONFIG_LEGACY_TIOCSTI"), "y")

        # Every LSM listed in CONFIG_LSM must have its backing option built in.
        lsm_raw = opts.get("CONFIG_LSM", "").strip('"')
        self.assertTrue(lsm_raw, "CONFIG_LSM must be set in wcos.config")
        lsm_map = {
            "landlock": "CONFIG_SECURITY_LANDLOCK",
            "lockdown": "CONFIG_SECURITY_LOCKDOWN_LSM",
            "yama": "CONFIG_SECURITY_YAMA",
            "safesetid": "CONFIG_SECURITY_SAFESETID",
            "integrity": "CONFIG_INTEGRITY_SIGNATURE",
            "bpf": "CONFIG_BPF_LSM",
        }
        for name in lsm_raw.split(","):
            self.assertIn(name, lsm_map, f"Unexpected LSM in CONFIG_LSM: {name}")
            self.assertEqual(opts.get(lsm_map[name]), "y", f"LSM {name} missing {lsm_map[name]}=y")

    def test_gpu_hardware_config_keeps_drivers_modular_and_nouveau_blacklistable(self) -> None:
        opts = _parse_config(GPU_HW_CONFIG)
        self.assertEqual(opts.get("CONFIG_DRM_SIMPLEDRM"), "y")
        self.assertEqual(opts.get("CONFIG_MODULE_COMPRESS_ZSTD"), "y")
        self.assertEqual(opts.get("CONFIG_FW_LOADER_COMPRESS_ZSTD"), "y")
        for drv in (
            "CONFIG_DRM_NOUVEAU",
            "CONFIG_DRM_AMDGPU",
            "CONFIG_DRM_RADEON",
            "CONFIG_DRM_I915",
            "CONFIG_DRM_XE",
        ):
            self.assertEqual(opts.get(drv), "m", f"{drv} must stay =m in gpu-hardware.config")


class KernelBootShellcheckTests(unittest.TestCase):
    def test_all_tracked_boot_shell_scripts_pass_shellcheck_warning(self) -> None:
        sc = shutil.which("shellcheck")
        if sc is None:
            if os.environ.get("CI"):
                self.fail("shellcheck is required in CI for kernel/boot lint policy")
            self.skipTest("shellcheck not installed")
        tracked = subprocess.run(
            ["git", "-C", str(ROOT), "ls-files", "kernel/boot"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.splitlines()

        scripts: list[pathlib.Path] = []
        for rel in tracked:
            p = ROOT / rel
            if not p.is_file():
                continue
            if p.suffix == ".sh":
                scripts.append(p)
            else:
                first_line = p.read_text(encoding="utf-8", errors="ignore").splitlines()[:1]
                if first_line and re.match(r"^#!.*\b(sh|bash)\b", first_line[0]):
                    scripts.append(p)

        self.assertGreaterEqual(len(scripts), 15)
        res = subprocess.run(
            [sc, "-S", "warning", *(str(p) for p in scripts)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, f"shellcheck -S warning failed:\n{res.stdout}\n{res.stderr}")


if __name__ == "__main__":
    unittest.main()
