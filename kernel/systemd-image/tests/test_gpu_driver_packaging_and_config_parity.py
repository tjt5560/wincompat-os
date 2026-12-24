#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only GPU driver packaging & kernel config parity test.

Verifies alignment across:
  - docs/kernel/GPU_DRIVER_PACKAGING.md (GPU support tiers, out-of-box DRM/KMS,
    optional NVIDIA prebuilt sysext packaging, module signing & A/B rollback rules)
  - docs/security/KERNEL_CONFIG_PROPOSAL.md (security-suite, LSM, & hardening options)
  - kernel/config/wcos.config (locked built-in =y flags and deferred options)
  - kernel/boot/verify-config.sh (fail-closed CONFIG_LSM & fragment verification)
  - Static AST zero-network-import guarantee.
"""

from __future__ import annotations

import ast
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
GPU_DOC = REPO_ROOT / "docs" / "kernel" / "GPU_DRIVER_PACKAGING.md"
PROP_DOC = REPO_ROOT / "docs" / "security" / "KERNEL_CONFIG_PROPOSAL.md"
WCOS_CONFIG = REPO_ROOT / "kernel" / "config" / "wcos.config"
VERIFY_CONFIG_SH = REPO_ROOT / "kernel" / "boot" / "verify-config.sh"

FORBIDDEN_NET_MODULES = {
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
}


def _parse_kconfig_fragment(path: Path) -> dict[str, str]:
    """Parse active CONFIG_FOO=val lines from a kconfig fragment."""
    opts: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("CONFIG_") and "=" in line:
            key, val = line.split("=", 1)
            opts[key] = val
    return opts


class TestGPUDriverPackagingAndConfigParity(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.gpu_text = GPU_DOC.read_text(encoding="utf-8")
        cls.prop_text = PROP_DOC.read_text(encoding="utf-8")
        cls.kcfg = _parse_kconfig_fragment(WCOS_CONFIG)

    def test_gpu_driver_packaging_tiers_and_nvidia_policy(self) -> None:
        """Verify GPU packaging tiers, opt-in NVIDIA branches, sysext model, and signing rules."""
        for token in (
            "nouveau",
            "nvidia-open-wcos",
            "nvidia-580-wcos",
            "340.xx",
            "Desktop-only",
            "systemd-sysext",
            "/var/lib/extensions/wcos-nvidia-<branch>-<kver>.raw",
            "modprobe.blacklist=nouveau",
            "nvidia_drm.modeset=1",
            "WCOS Safe Graphics (nouveau)",
            "systemd-bless-boot",
            "CONFIG_DRM_NOUVEAU",
            "Must be `=m`",
            "CONFIG_SYSTEM_TRUSTED_KEYRING",
            "lockdown=integrity",
            "no MOK enrollment required",
        ):
            self.assertIn(token, self.gpu_text, f"GPU_DRIVER_PACKAGING.md missing required token: {token}")

        # nouveau must never be built-in (=y) in wcos.config so modprobe.blacklist=nouveau works cleanly.
        self.assertNotEqual(self.kcfg.get("CONFIG_DRM_NOUVEAU"), "y")

    def test_out_of_box_drm_kms_and_input_config_parity(self) -> None:
        """Verify out-of-box virtual DRM/KMS/input and core WCOS symbols in wcos.config."""
        self.assertEqual(self.kcfg.get("CONFIG_LOCALVERSION"), '"-wcos"')
        for sym in (
            "CONFIG_IKCONFIG",
            "CONFIG_IKCONFIG_PROC",
            "CONFIG_DRM",
            "CONFIG_DRM_VIRTIO_GPU",
            "CONFIG_DRM_BOCHS",
            "CONFIG_INPUT_EVDEV",
            "CONFIG_NTSYNC",
            "CONFIG_BINFMT_MISC",
            "CONFIG_IA32_EMULATION",
            "CONFIG_MODIFY_LDT_SYSCALL",
            "CONFIG_SECCOMP",
            "CONFIG_SECCOMP_FILTER",
            "CONFIG_CGROUPS",
            "CONFIG_MEMCG",
            "CONFIG_PSI",
        ):
            self.assertEqual(self.kcfg.get(sym), "y", f"wcos.config must set {sym}=y")

        # Current build-kernel.sh builds bzImage only; fragment must not contain =m entries.
        modular = [k for k, v in self.kcfg.items() if v == "m"]
        self.assertEqual(modular, [], f"wcos.config must not have modular (=m) entries yet: {modular}")

    def test_kernel_config_proposal_and_hardening_parity(self) -> None:
        """Verify locked security-suite, nftables, and kernel hardening flags match KERNEL_CONFIG_PROPOSAL.md."""
        required_builtin = (
            "CONFIG_FANOTIFY",
            "CONFIG_FANOTIFY_ACCESS_PERMISSIONS",
            "CONFIG_BPF_SYSCALL",
            "CONFIG_BPF_JIT",
            "CONFIG_BPF_LSM",
            "CONFIG_CGROUP_BPF",
            "CONFIG_NETFILTER",
            "CONFIG_NF_TABLES",
            "CONFIG_NF_TABLES_INET",
            "CONFIG_NF_CONNTRACK",
            "CONFIG_NFT_CT",
            "CONFIG_NFT_SOCKET",
            "CONFIG_NFT_REJECT",
            "CONFIG_NFT_REJECT_INET",
            "CONFIG_NFT_LIMIT",
            "CONFIG_NFT_LOG",
            "CONFIG_NF_LOG_SYSLOG",
            "CONFIG_SECURITY_LANDLOCK",
            "CONFIG_SECURITY_YAMA",
            "CONFIG_SECURITY_SAFESETID",
            "CONFIG_AUDIT",
            "CONFIG_AUDITSYSCALL",
            "CONFIG_X86_USER_SHADOW_STACK",
            "CONFIG_INTEGRITY_SIGNATURE",
            "CONFIG_IMA",
            "CONFIG_EVM",
            "CONFIG_MODULE_SIG",
            "CONFIG_SECURITY_LOCKDOWN_LSM",
            "CONFIG_FORTIFY_SOURCE",
            "CONFIG_INIT_ON_ALLOC_DEFAULT_ON",
            "CONFIG_RANDOMIZE_KSTACK_OFFSET_DEFAULT",
        )
        for sym in required_builtin:
            self.assertEqual(self.kcfg.get(sym), "y", f"wcos.config missing locked hardening/security flag {sym}=y")

        # Deferred/dropped options must stay unset in wcos.config and documented as deferred/dropped in proposal.
        for deferred_sym in ("CONFIG_IMA_APPRAISE", "CONFIG_DEBUG_INFO_BTF", "CONFIG_SECURITY_LOADPIN"):
            self.assertNotIn(deferred_sym, self.kcfg, f"{deferred_sym} must remain deferred/unset in wcos.config")
        self.assertIn("`CONFIG_IMA_APPRAISE` is deferred", self.prop_text)
        self.assertIn("BTF (`CONFIG_DEBUG_INFO_BTF`) is deferred", self.prop_text)
        self.assertIn("LoadPin is dropped", self.prop_text)

    def test_lsm_list_and_verify_config_script_parity(self) -> None:
        """Verify CONFIG_LSM parity across proposal, wcos.config, and fail-closed verify-config.sh."""
        expected_lsm = '"landlock,lockdown,yama,safesetid,integrity,bpf"'
        self.assertEqual(self.kcfg.get("CONFIG_LSM"), expected_lsm)
        self.assertIn(f"CONFIG_LSM={expected_lsm}", self.prop_text)

        frag_text = WCOS_CONFIG.read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as td:
            good_cfg = Path(td) / "good.config"
            good_cfg.write_text(frag_text + "\nCONFIG_INTEGRITY=y\n", encoding="utf-8")
            ok = subprocess.run(
                ["bash", str(VERIFY_CONFIG_SH), str(good_cfg)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok.returncode, 0, f"verify-config.sh failed on valid synthetic .config:\n{ok.stdout}\n{ok.stderr}")
            self.assertIn("verify-config: 0 missing", ok.stdout)
            self.assertIn("verify-config: 0 LSM problem(s)", ok.stdout)

            # Dropping CONFIG_SECURITY_SAFESETID=y while listed in CONFIG_LSM must fail closed.
            bad_text = "\n".join(
                ln for ln in (frag_text + "\nCONFIG_INTEGRITY=y\n").splitlines()
                if ln.strip() != "CONFIG_SECURITY_SAFESETID=y"
            ) + "\n"
            bad_cfg = Path(td) / "bad.config"
            bad_cfg.write_text(bad_text, encoding="utf-8")
            bad = subprocess.run(
                ["bash", str(VERIFY_CONFIG_SH), str(bad_cfg)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(bad.returncode, 0, "verify-config.sh must fail closed when an LSM option is missing")
            self.assertIn("CONFIG_SECURITY_SAFESETID", bad.stdout)

    def test_zero_network_imports_ast(self) -> None:
        """Verify zero network module imports in this test file."""
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=__file__)
        found: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top in FORBIDDEN_NET_MODULES:
                        found.add(top)
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                if top in FORBIDDEN_NET_MODULES:
                    found.add(top)
        self.assertEqual(found, set(), f"Forbidden network imports found: {sorted(found)}")


if __name__ == "__main__":
    unittest.main()
