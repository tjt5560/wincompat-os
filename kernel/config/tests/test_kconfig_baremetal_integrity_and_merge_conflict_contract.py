#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Kconfig integrity, SPDX, and zero-conflict merge contract
across kernel/config/wcos.config, kernel/config/gpu-hardware.config, and all
kernel/config/hardware/*.config fragments in a clean non-.git archive.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
CFG_DIR = REPO / "kernel" / "config"
VERIFY_SH = REPO / "kernel" / "boot" / "verify-config.sh"

SYM_SET = re.compile(r"^(CONFIG_[A-Z0-9_]+)=(.+)$")
SYM_UNSET = re.compile(r"^#\s*(CONFIG_[A-Z0-9_]+)\s+is not set$")

REQUIRED_DRIVER_FAMILIES: dict[str, tuple[str, ...]] = {
    "wifi": (
        "CONFIG_CFG80211",
        "CONFIG_MAC80211",
        "CONFIG_IWLWIFI",
        "CONFIG_IWLMVM",
        "CONFIG_RTW88",
        "CONFIG_RTW89",
        "CONFIG_ATH11K",
        "CONFIG_MT7921E",
    ),
    "bluetooth": (
        "CONFIG_BT",
        "CONFIG_BT_HCIBTUSB",
        "CONFIG_BT_INTEL",
        "CONFIG_BT_RTL",
    ),
    "ethernet": (
        "CONFIG_R8169",
        "CONFIG_E1000E",
        "CONFIG_IGC",
        "CONFIG_IGB",
    ),
    "storage": (
        "CONFIG_BLK_DEV_NVME",
        "CONFIG_SATA_AHCI",
        "CONFIG_USB_STORAGE",
        "CONFIG_USB_UAS",
    ),
    "usb_hid": (
        "CONFIG_USB_XHCI_HCD",
        "CONFIG_USB_XHCI_PCI",
        "CONFIG_HID_GENERIC",
        "CONFIG_USB_HID",
    ),
    "audio": (
        "CONFIG_SND_HDA_INTEL",
        "CONFIG_SND_SOC_SOF_TOPLEVEL",
        "CONFIG_SND_SOC_SOF_PCI",
        "CONFIG_SND_USB_AUDIO",
    ),
    "gpu": (
        "CONFIG_DRM",
        "CONFIG_DRM_I915",
        "CONFIG_DRM_XE",
        "CONFIG_DRM_AMDGPU",
        "CONFIG_DRM_NOUVEAU",
    ),
}

REQUIRED_SECURITY_BUILTINS = (
    "CONFIG_SECURITY_LANDLOCK",
    "CONFIG_SECURITY_LOCKDOWN_LSM",
    "CONFIG_SECURITY_YAMA",
    "CONFIG_SECURITY_SAFESETID",
    "CONFIG_BPF_LSM",
    "CONFIG_FANOTIFY_ACCESS_PERMISSIONS",
    "CONFIG_NF_TABLES",
)


def _parse_kconfig(path: Path) -> tuple[dict[str, str], list[tuple[int, str, str, str]]]:
    syms: dict[str, str] = {}
    conflicts: list[tuple[int, str, str, str]] = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        s = line.strip()
        m = SYM_SET.match(s)
        if m:
            k, v = m.group(1), m.group(2)
            if k in syms and syms[k] != v:
                conflicts.append((lineno, k, syms[k], v))
            syms[k] = v
            continue
        m2 = SYM_UNSET.match(s)
        if m2:
            k, v = m2.group(1), "n"
            if k in syms and syms[k] != v:
                conflicts.append((lineno, k, syms[k], v))
            syms[k] = v
    return syms, conflicts


def _clean_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C",
    }


class TestKconfigBaremetalIntegrityAndMergeConflict(unittest.TestCase):
    def test_spdx_and_zero_symbol_conflicts_across_all_fragments(self) -> None:
        base = CFG_DIR / "wcos.config"
        gpu_legacy = CFG_DIR / "gpu-hardware.config"
        frags = sorted((CFG_DIR / "hardware").glob("*.config"))
        self.assertEqual(len(frags), 8, "expected 8 hardware fragments")

        for f in (base, gpu_legacy, *frags, CFG_DIR / "merge_hardware_config.py", CFG_DIR / "check_verity_sig.py"):
            self.assertIn("SPDX-License-Identifier: MPL-2.0", f.read_text(encoding="utf-8")[:300], str(f))

        base_syms, base_dups = _parse_kconfig(base)
        self.assertEqual(base_dups, [], f"internal conflict in wcos.config: {base_dups}")

        seen: dict[str, tuple[str, str]] = {}
        for f in frags:
            syms, dups = _parse_kconfig(f)
            self.assertEqual(dups, [], f"internal conflict in {f.name}: {dups}")
            for k, v in syms.items():
                if k in base_syms:
                    self.assertEqual(base_syms[k], v, f"{f.name} conflicts with wcos.config on {k}")
                if k in seen:
                    self.assertEqual(seen[k][1], v, f"{f.name} conflicts with {seen[k][0]} on {k}")
                seen[k] = (f.name, v)

    def test_clean_non_git_archive_merge_verify_and_driver_families(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            arch = root / "archive"
            (arch / "kernel" / "config" / "hardware").mkdir(parents=True)
            (arch / "kernel" / "boot").mkdir(parents=True)
            self.assertFalse((arch / ".git").exists())

            shutil.copy2(CFG_DIR / "wcos.config", arch / "kernel" / "config" / "wcos.config")
            shutil.copy2(CFG_DIR / "merge_hardware_config.py", arch / "kernel" / "config" / "merge_hardware_config.py")
            shutil.copy2(VERIFY_SH, arch / "kernel" / "boot" / "verify-config.sh")
            for f in (CFG_DIR / "hardware").glob("*.config"):
                shutil.copy2(f, arch / "kernel" / "config" / "hardware" / f.name)

            merged = root / "merged.config"
            r_chk = subprocess.run(
                [
                    sys.executable,
                    str(arch / "kernel" / "config" / "merge_hardware_config.py"),
                    "--check",
                    "--base", str(arch / "kernel" / "config" / "wcos.config"),
                    "--hardware-dir", str(arch / "kernel" / "config" / "hardware"),
                ],
                capture_output=True, text=True, env=_clean_env(), timeout=20,
            )
            self.assertEqual(r_chk.returncode, 0, r_chk.stdout + r_chk.stderr)

            r_mrg = subprocess.run(
                [
                    sys.executable,
                    str(arch / "kernel" / "config" / "merge_hardware_config.py"),
                    "--merge",
                    "--base", str(arch / "kernel" / "config" / "wcos.config"),
                    "--hardware-dir", str(arch / "kernel" / "config" / "hardware"),
                    "--out", str(merged),
                ],
                capture_output=True, text=True, env=_clean_env(), timeout=20,
            )
            self.assertEqual(r_mrg.returncode, 0, r_mrg.stdout + r_mrg.stderr)
            self.assertTrue(merged.is_file())

            # Simulate x86_64_defconfig's CONFIG_INTEGRITY=y so verify-config.sh validates full LSM + fragment parity
            built_cfg = root / "built.config"
            built_cfg.write_text(merged.read_text(encoding="utf-8") + "\nCONFIG_INTEGRITY=y\n", encoding="utf-8")
            r_ver = subprocess.run(
                ["bash", str(arch / "kernel" / "boot" / "verify-config.sh"), str(built_cfg)],
                capture_output=True, text=True, env=_clean_env(), timeout=20,
            )
            self.assertEqual(r_ver.returncode, 0, r_ver.stdout + r_ver.stderr)
            self.assertIn("verify-config: 0 missing", r_ver.stdout)

            merged_syms, merged_dups = _parse_kconfig(merged)
            self.assertEqual(merged_dups, [], f"merged config has conflicts: {merged_dups}")

            for family, req_syms in REQUIRED_DRIVER_FAMILIES.items():
                for sym in req_syms:
                    self.assertIn(
                        merged_syms.get(sym), ("y", "m"),
                        f"driver family {family} missing or disabled symbol {sym}={merged_syms.get(sym)!r}",
                    )
            for sym in REQUIRED_SECURITY_BUILTINS:
                self.assertEqual(merged_syms.get(sym), "y", f"security builtin {sym} must be =y")


if __name__ == "__main__":
    unittest.main()
