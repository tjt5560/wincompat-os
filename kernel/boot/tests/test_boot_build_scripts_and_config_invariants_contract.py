#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for kernel/boot build scripts and kernel/config fragments.

Covers:
  - kernel/boot/{build-kernel.sh,build-rootfs.sh,verify-config.sh,ensure-pkgs.sh,
                 fetch-distro-kernel.sh,run-qemu.sh}
  - kernel/config/{wcos.config,gpu-hardware.config}

Verifies executable bits, bash -n syntax, MPL-2.0 SPDX headers, -wcos localversion and
required Win32/Wayland/security/ADR-0004/dm-verity config invariants, live dry-run &
verify-config.sh pass/fail-closed behavior, offline QEMU defaults, and zero-network AST.

Host-only, zero network, no QEMU, no sudo.
"""

from __future__ import annotations

import ast
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
BOOT_DIR = REPO_ROOT / "kernel" / "boot"
CONFIG_DIR = REPO_ROOT / "kernel" / "config"

BUILD_KERNEL_SH = BOOT_DIR / "build-kernel.sh"
BUILD_ROOTFS_SH = BOOT_DIR / "build-rootfs.sh"
VERIFY_CONFIG_SH = BOOT_DIR / "verify-config.sh"
ENSURE_PKGS_SH = BOOT_DIR / "ensure-pkgs.sh"
FETCH_DISTRO_SH = BOOT_DIR / "fetch-distro-kernel.sh"
RUN_QEMU_SH = BOOT_DIR / "run-qemu.sh"

WCOS_CONFIG = CONFIG_DIR / "wcos.config"
GPU_HW_CONFIG = CONFIG_DIR / "gpu-hardware.config"
VERITY_CHECK_PY = CONFIG_DIR / "check_verity_sig.py"
SELF_PATH = Path(__file__).resolve()

ALL_BOOT_SCRIPTS = (
    BUILD_KERNEL_SH,
    BUILD_ROOTFS_SH,
    VERIFY_CONFIG_SH,
    ENSURE_PKGS_SH,
    FETCH_DISTRO_SH,
    RUN_QEMU_SH,
)

FORBIDDEN_NET_IMPORTS = frozenset({
    "aiohttp",
    "ftplib",
    "http",
    "httplib",
    "httpx",
    "imaplib",
    "poplib",
    "requests",
    "smtplib",
    "socket",
    "ssl",
    "telnetlib",
    "urllib",
    "urllib3",
    "xmlrpc",
})


class TestBootBuildScriptsAndConfigInvariantsContract(unittest.TestCase):
    """Contract tests for kernel/boot build scripts and kernel/config fragments."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.wcos_cfg_txt = WCOS_CONFIG.read_text(encoding="utf-8")
        cls.gpu_cfg_txt = GPU_HW_CONFIG.read_text(encoding="utf-8")
        cls.build_kernel_txt = BUILD_KERNEL_SH.read_text(encoding="utf-8")
        cls.build_rootfs_txt = BUILD_ROOTFS_SH.read_text(encoding="utf-8")
        cls.ensure_pkgs_txt = ENSURE_PKGS_SH.read_text(encoding="utf-8")
        cls.fetch_distro_txt = FETCH_DISTRO_SH.read_text(encoding="utf-8")
        cls.run_qemu_txt = RUN_QEMU_SH.read_text(encoding="utf-8")

    def test_boot_scripts_executable_syntax_and_spdx_headers(self) -> None:
        """Verify executable bit, bash -n syntax, strict mode, and MPL-2.0 SPDX on all 6 scripts."""
        for path in ALL_BOOT_SCRIPTS:
            mode = path.stat().st_mode
            self.assertTrue(bool(mode & stat.S_IXUSR), f"{path.name} must be executable")
            res = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, f"bash -n failed on {path.name}: {res.stderr}")
            text = path.read_text(encoding="utf-8")
            header = "\n".join(text.splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", header, f"{path.name} missing MPL-2.0 SPDX")
            self.assertRegex(text, r"(?m)^set -e?uo pipefail$", f"{path.name} missing pipefail strict mode")

        self_header = "\n".join(SELF_PATH.read_text(encoding="utf-8").splitlines()[:5])
        self.assertIn("SPDX-License-Identifier: MPL-2.0", self_header)

    def test_wcos_and_gpu_config_security_wayland_and_verity_invariants(self) -> None:
        """Verify required Win32/Wayland/security/reliability invariants and check_verity_sig.py pass."""
        required_wcos = (
            'CONFIG_LOCALVERSION="-wcos"',
            "CONFIG_BINFMT_MISC=y",
            "CONFIG_NTSYNC=y",
            "CONFIG_IA32_EMULATION=y",
            "CONFIG_MODIFY_LDT_SYSCALL=y",
            "CONFIG_DRM=y",
            "CONFIG_DRM_VIRTIO_GPU=y",
            "CONFIG_DRM_BOCHS=y",
            "CONFIG_INPUT_EVDEV=y",
            "CONFIG_SECCOMP_FILTER=y",
            "CONFIG_FANOTIFY=y",
            "CONFIG_FANOTIFY_ACCESS_PERMISSIONS=y",
            "CONFIG_BPF_SYSCALL=y",
            "CONFIG_BPF_LSM=y",
            "CONFIG_CGROUP_BPF=y",
            'CONFIG_LSM="landlock,lockdown,yama,safesetid,integrity,bpf"',
            "CONFIG_SECURITY_LANDLOCK=y",
            "CONFIG_SECURITY_LOCKDOWN_LSM=y",
            "CONFIG_SECURITY_YAMA=y",
            "CONFIG_SECURITY_SAFESETID=y",
            "CONFIG_NF_TABLES=y",
            "CONFIG_NF_TABLES_INET=y",
            "CONFIG_NFT_SOCKET=y",
            "CONFIG_PSTORE=y",
            "CONFIG_PSTORE_RAM=y",
            "CONFIG_I6300ESB_WDT=y",
            "CONFIG_EFIVAR_FS=y",
            "CONFIG_PSI=y",
        )
        for line in required_wcos:
            self.assertIn(line, self.wcos_cfg_txt, f"wcos.config missing invariant: {line}")

        # wcos.config builds bzImage-only without modules: no =m entries allowed.
        self.assertNotRegex(
            self.wcos_cfg_txt,
            r"(?m)^CONFIG_[A-Z0-9_]+=m$",
            "wcos.config must not set =m (bzImage-only base build)",
        )

        # gpu-hardware.config keeps real-hardware GPU drivers as loadable =m modules.
        required_gpu = (
            "CONFIG_DRM_SIMPLEDRM=y",
            "CONFIG_DRM_FBDEV_EMULATION=y",
            "CONFIG_MODULE_COMPRESS_ZSTD=y",
            "CONFIG_FW_LOADER_COMPRESS_ZSTD=y",
            "CONFIG_DRM_NOUVEAU=m",
            "CONFIG_DRM_AMDGPU=m",
            "CONFIG_DRM_RADEON=m",
            "CONFIG_DRM_I915=m",
            "CONFIG_DRM_XE=m",
        )
        for line in required_gpu:
            self.assertIn(line, self.gpu_cfg_txt, f"gpu-hardware.config missing invariant: {line}")

        # dm-verity signature dependency validator passes on wcos.config + gpu-hardware.config.
        res = subprocess.run(
            [sys.executable, str(VERITY_CHECK_PY), str(WCOS_CONFIG), str(GPU_HW_CONFIG)],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(res.returncode, 0, f"check_verity_sig.py failed: {res.stdout}\n{res.stderr}")

    def test_build_kernel_dry_run_and_verify_config_live_behavior(self) -> None:
        """Exercise build-kernel.sh --help/--dry-run and verify-config.sh pass & fail-closed paths."""
        res_help = subprocess.run(
            ["bash", str(BUILD_KERNEL_SH), "--help"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(res_help.returncode, 0, f"build-kernel.sh --help failed: {res_help.stderr}")
        for flag in ("--config-fragment", "--with-modules", "--modules-out", "--dry-run"):
            self.assertIn(flag, res_help.stdout)

        res_dry = subprocess.run(
            [
                "bash",
                str(BUILD_KERNEL_SH),
                "--dry-run",
                "--config-fragment",
                "kernel/config/gpu-hardware.config",
                "--with-modules",
                "7.3.9",
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(res_dry.returncode, 0, f"build-kernel.sh --dry-run failed:\n{res_dry.stdout}\n{res_dry.stderr}")
        self.assertIn("DRY-RUN: version=7.3.9", res_dry.stdout)
        self.assertIn("DRY-RUN: with_modules=1", res_dry.stdout)
        self.assertIn("gpu-hardware.config", res_dry.stdout)
        self.assertIn("DRY-RUN: cmd_abi_hash=sha256sum Module.symvers", res_dry.stdout)

        with tempfile.TemporaryDirectory() as tmp:
            good_cfg = Path(tmp) / "good.config"
            good_cfg.write_text(self.wcos_cfg_txt + "\nCONFIG_INTEGRITY=y\n", encoding="utf-8")
            res_ok = subprocess.run(
                ["bash", str(VERIFY_CONFIG_SH), str(good_cfg)],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(res_ok.returncode, 0, f"verify-config.sh failed on good cfg:\n{res_ok.stdout}")
            self.assertIn("verify-config: 0 missing", res_ok.stdout)
            self.assertIn("verify-config: 0 LSM problem(s)", res_ok.stdout)

            # Dropping CONFIG_BPF_LSM=y must fail closed with both missing and LSM failure.
            bad_cfg = Path(tmp) / "bad.config"
            bad_cfg.write_text(
                (self.wcos_cfg_txt + "\nCONFIG_INTEGRITY=y\n").replace("CONFIG_BPF_LSM=y", "# CONFIG_BPF_LSM is not set"),
                encoding="utf-8",
            )
            res_bad = subprocess.run(
                ["bash", str(VERIFY_CONFIG_SH), str(bad_cfg)],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertNotEqual(res_bad.returncode, 0, "verify-config.sh must fail closed when BPF_LSM is dropped")
            self.assertIn("MISSING: CONFIG_BPF_LSM=y", res_bad.stdout)
            self.assertIn("LSM-CHECK: FAIL: 'bpf'", res_bad.stdout)

    def test_run_qemu_rootfs_ensure_pkgs_and_fetch_distro_contracts(self) -> None:
        """Verify offline QEMU defaults in run-qemu.sh and safety invariants in rootfs/distro scripts."""
        for tok in (
            '-machine q35,accel="$ACCEL"',
            '-smp "${QEMU_SMP:-4}"',
            "-nographic -no-reboot",
            'echo "initrd $(_scrub_path "$INITRD") sha256 $(sha256sum "$INITRD" | cut -d\' \' -f1)" >&2',
            'ACCEL="tcg"; [ -w /dev/kvm ] && ACCEL="kvm"',
        ):
            self.assertIn(tok, self.run_qemu_txt, f"run-qemu.sh missing: {tok}")

        for forbidden in ("-netdev user", "-nic user", "hostfwd="):
            self.assertNotIn(forbidden, self.run_qemu_txt, f"run-qemu.sh must not enable user networking: {forbidden}")

        # build-rootfs.sh pins trixie multiarch, calls fetch-apps/ensure-pkgs/install-guest/template, cleans apt caches.
        for tok in (
            "--architectures=amd64,i386",
            "APT::Install-Recommends \"false\"",
            "fetch-apps.sh",
            "ensure-pkgs.sh",
            "install-guest.sh",
            "build-wine-prefix-template.sh",
            "mkfs.ext4 -q -F -L wcosroot",
        ):
            self.assertIn(tok, self.build_rootfs_txt, f"build-rootfs.sh missing: {tok}")

        # ensure-pkgs.sh must suppress daemon startup in chroot and clean up policy-rc.d & resolv.conf on EXIT.
        for tok in (
            "trap cleanup EXIT",
            "policy-rc.d",
            "exit 101",
            "--no-install-recommends",
            "apt-get clean",
        ):
            self.assertIn(tok, self.ensure_pkgs_txt, f"ensure-pkgs.sh missing: {tok}")

        # fetch-distro-kernel.sh extracts vmlinuz-distro and handles .xz/.zst/.ko binfmt_misc module.
        for tok in ("linux-image-amd64", "vmlinuz-distro", "binfmt_misc.ko"):
            self.assertIn(tok, self.fetch_distro_txt, f"fetch-distro-kernel.sh missing: {tok}")

    def test_zero_network_ast_hygiene(self) -> None:
        """Verify zero network imports in this test module and check_verity_sig.py."""
        for py_path in (SELF_PATH, VERITY_CHECK_PY):
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, f"network import in {py_path.name}: {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".", 1)[0]
                    self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, f"network import in {py_path.name}: {node.module}")

        # Runtime/verification scripts and config fragments must carry zero external URLs.
        for offline_path in (VERIFY_CONFIG_SH, RUN_QEMU_SH, WCOS_CONFIG, GPU_HW_CONFIG, SELF_PATH):
            self.assertNotRegex(
                offline_path.read_text(encoding="utf-8"),
                r"https?://",
                f"external URL found in offline file {offline_path.name}",
            )


if __name__ == "__main__":
    unittest.main()
