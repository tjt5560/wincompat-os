#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract test: HARDWARE_DRIVER_MATRIX.md vs kernel config fragments & stage_firmware.py."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
MATRIX_DOC = REPO / "docs" / "kernel" / "HARDWARE_DRIVER_MATRIX.md"
BASE_CONFIG = REPO / "kernel" / "config" / "wcos.config"
HW_DIR = REPO / "kernel" / "config" / "hardware"
MERGE_SCRIPT = REPO / "kernel" / "config" / "merge_hardware_config.py"
STAGE_FW_SCRIPT = REPO / "kernel" / "systemd-image" / "stage_firmware.py"
BUILD_IMAGE_SCRIPT = REPO / "kernel" / "systemd-image" / "build-image.sh"
HW_REPORT_SCRIPT = REPO / "kernel" / "systemd-image" / "wcos_hw_report.py"

FORBIDDEN_NET_MODULES = {
    "urllib",
    "urllib.request",
    "http",
    "http.client",
    "socket",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "xmlrpc",
}

EXPECTED_DOMAIN_CONFIGS = {
    "gpu": (
        "CONFIG_DRM_SIMPLEDRM",
        "CONFIG_DRM_FBDEV_EMULATION",
        "CONFIG_DRM_AMDGPU",
        "CONFIG_DRM_RADEON",
        "CONFIG_DRM_I915",
        "CONFIG_DRM_XE",
        "CONFIG_DRM_NOUVEAU",
    ),
    "wifi": (
        "CONFIG_IWLWIFI",
        "CONFIG_RTW88",
        "CONFIG_RTW89",
        "CONFIG_MT76_CORE",
        "CONFIG_ATH10K",
        "CONFIG_ATH11K",
        "CONFIG_ATH12K",
        "CONFIG_BRCMFMAC",
    ),
    "bluetooth": (
        "CONFIG_BT_HCIBTUSB",
        "CONFIG_BT_INTEL",
        "CONFIG_BT_RTL",
        "CONFIG_BT_MTK",
        "CONFIG_BT_QCA",
        "CONFIG_BT_RFCOMM",
        "CONFIG_BT_BNEP",
        "CONFIG_BT_HIDP",
        "CONFIG_RFKILL",
    ),
    "ethernet": (
        "CONFIG_E1000E",
        "CONFIG_IGB",
        "CONFIG_IGC",
        "CONFIG_IXGBE",
        "CONFIG_R8169",
        "CONFIG_AQTION",
        "CONFIG_USB_RTL8152",
        "CONFIG_USB_NET_AX88179_178A",
        "CONFIG_USB_NET_CDCETHER",
        "CONFIG_USB_NET_RNDIS_HOST",
    ),
    "storage_buses": (
        "CONFIG_BLK_DEV_NVME",
        "CONFIG_SATA_AHCI",
        "CONFIG_VMD",
        "CONFIG_USB4",
        "CONFIG_USB_XHCI_PCI",
        "CONFIG_USB_UAS",
        "CONFIG_USB_STORAGE",
        "CONFIG_TYPEC",
        "CONFIG_UCSI_ACPI",
        "CONFIG_MMC_SDHCI_PCI",
        "CONFIG_MMC_SDHCI_ACPI",
        "CONFIG_MMC_REALTEK_PCI",
        "CONFIG_MMC_REALTEK_USB",
    ),
    "audio": (
        "CONFIG_SND_HDA_INTEL",
        "CONFIG_SND_SOC_SOF_PCI",
        "CONFIG_SND_SOC_AMD_ACP",
        "CONFIG_SND_USB_AUDIO",
    ),
    "input_gaming_webcam": (
        "CONFIG_HID_GENERIC",
        "CONFIG_USB_HID",
        "CONFIG_I2C_HID_ACPI",
        "CONFIG_HID_MULTITOUCH",
        "CONFIG_MOUSE_ELAN_I2C",
        "CONFIG_JOYSTICK_XPAD",
        "CONFIG_HID_PLAYSTATION",
        "CONFIG_HID_NINTENDO",
        "CONFIG_HID_SONY",
        "CONFIG_HID_STEAM",
        "CONFIG_INPUT_UINPUT",
        "CONFIG_HIDRAW",
        "CONFIG_USB_VIDEO_CLASS",
    ),
    "acpi_power_printers": (
        "CONFIG_X86_INTEL_PSTATE",
        "CONFIG_X86_AMD_PSTATE",
        "CONFIG_SENSORS_CORETEMP",
        "CONFIG_SENSORS_K10TEMP",
        "CONFIG_USB_PRINTER",
    ),
}


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _parse_config_map(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^(CONFIG_[A-Z0-9_]+)=(.+)$", line.strip())
        if m:
            out[m.group(1)] = m.group(2)
    return out


class TestHardwareDriverMatrixAndFirmwareDriftAudit(unittest.TestCase):
    def test_matrix_doc_fragments_and_configs_have_zero_drift(self) -> None:
        doc_text = MATRIX_DOC.read_text(encoding="utf-8")
        doc_fragments = sorted(set(re.findall(r"\b\d\d-[a-z0-9-]+\.config\b", doc_text)))
        actual_fragments = sorted(p.name for p in HW_DIR.glob("*.config"))
        self.assertEqual(len(actual_fragments), 8)
        self.assertEqual(doc_fragments, actual_fragments)

        merged = _parse_config_map(BASE_CONFIG)
        for frag in sorted(HW_DIR.glob("*.config")):
            merged.update(_parse_config_map(frag))

        for tok in sorted(set(re.findall(r"\bCONFIG_[A-Z0-9_]+\b", doc_text))):
            self.assertIn(tok, merged, f"documented {tok} missing from wcos.config + hardware fragments")
            self.assertIn(merged[tok], ("y", "m"), f"documented {tok} not enabled: {merged[tok]!r}")

        for domain, symbols in EXPECTED_DOMAIN_CONFIGS.items():
            for sym in symbols:
                self.assertIn(sym, merged, f"{domain} symbol {sym} missing from config fragments")
                self.assertIn(merged[sym], ("y", "m"), f"{domain} symbol {sym} disabled: {merged[sym]!r}")

    def test_firmware_license_dest_consistent_across_doc_and_code(self) -> None:
        doc_text = MATRIX_DOC.read_text(encoding="utf-8")
        self.assertIn("/usr/share/licenses/wcos-firmware/", doc_text)
        self.assertNotIn("/usr/share/doc/wcos-firmware", doc_text)
        self.assertIn('"licenses" / "wcos-firmware"', STAGE_FW_SCRIPT.read_text(encoding="utf-8"))
        self.assertIn("/usr/share/licenses/wcos-firmware", BUILD_IMAGE_SCRIPT.read_text(encoding="utf-8"))
        self.assertIn("/usr/share/licenses/wcos-firmware", HW_REPORT_SCRIPT.read_text(encoding="utf-8"))

    def test_merge_hardware_config_live_check_and_duplicate_rejection(self) -> None:
        res = subprocess.run(
            [sys.executable, str(MERGE_SCRIPT), "--check", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self.assertTrue(data["ok"])
        self.assertEqual(data["stats"]["fragment_count"], 8)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dup_dir = root / "hw"
            dup_dir.mkdir()
            (dup_dir / "00-dup.config").write_text(
                "CONFIG_USB_NET_DRIVERS=y\nCONFIG_USB_NET_DRIVERS=y\n",
                encoding="utf-8",
            )
            bad = subprocess.run(
                [
                    sys.executable,
                    str(MERGE_SCRIPT),
                    "--base",
                    str(BASE_CONFIG),
                    "--hardware-dir",
                    str(dup_dir),
                    "--check",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("duplicate key", bad.stderr)

    def test_stage_firmware_supports_ethernet_rtl_nic_and_strict_cli_boundaries(self) -> None:
        src = STAGE_FW_SCRIPT.read_text(encoding="utf-8")
        self.assertIn("os.umask(0o077)", src)
        self.assertIn("O_NOCTTY", src)
        self.assertIn('OPTIONAL_CATEGORIES = ("ethernet",)', src)

        # Empty/whitespace CLI paths must fail closed instead of coercing to Path(".")
        for bad_arg in ("", "   "):
            bad = subprocess.run(
                [sys.executable, str(STAGE_FW_SCRIPT), "verify", "--firmware-dir", bad_arg],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(bad.returncode, 0)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fw_dir = root / "fw"
            rootfs = root / "rootfs"
            (fw_dir / "lib" / "firmware" / "amdgpu").mkdir(parents=True)
            (fw_dir / "lib" / "firmware" / "iwlwifi").mkdir(parents=True)
            (fw_dir / "lib" / "firmware" / "intel").mkdir(parents=True)
            (fw_dir / "lib" / "firmware" / "intel" / "sof").mkdir(parents=True)
            (fw_dir / "lib" / "firmware" / "rtl_nic").mkdir(parents=True)
            (fw_dir / "licenses").mkdir(parents=True)
            rootfs.mkdir()

            (fw_dir / "WHENCE").write_text("Driver: test\n", encoding="utf-8")
            (fw_dir / "licenses" / "LICENCE.test").write_text("Redistributable\n", encoding="utf-8")

            sample_blobs = {
                "gpu": "amdgpu/gc_11_0_0_pfp.bin.zst",
                "wifi": "iwlwifi/iwlwifi-ty-a0-gf-a0-89.ucode.zst",
                "bluetooth": "intel/ibt-0040-0041.sfi.zst",
                "sof_audio": "intel/sof/sof-adl.ri.zst",
                "ethernet": "rtl_nic/rtl8125b-2.fw.zst",
            }
            categories: dict[str, list[dict[str, object]]] = {}
            for cat, rel in sample_blobs.items():
                payload = f"wcos-test-blob-{cat}\n".encode("utf-8")
                blob_path = fw_dir / "lib" / "firmware" / rel
                blob_path.write_bytes(payload)
                categories[cat] = [
                    {
                        "path": rel,
                        "sha256": _sha256_bytes(payload),
                        "license_file": "licenses/LICENCE.test",
                        "redistributable": True,
                    }
                ]

            manifest = {
                "schema": "wcos-firmware-bundle-v1",
                "offline_only": True,
                "telemetry_enabled": False,
                "upstream_tag": "20261201",
                "upstream_source": "linux-firmware (test fixture)",
                "whence_file": "WHENCE",
                "categories": categories,
            }
            (fw_dir / "FIRMWARE_MANIFEST.json").write_text(
                json.dumps(manifest, indent=2) + "\n",
                encoding="utf-8",
            )

            stg = subprocess.run(
                [
                    sys.executable,
                    str(STAGE_FW_SCRIPT),
                    "stage",
                    "--firmware-dir",
                    str(fw_dir),
                    "--rootfs",
                    str(rootfs),
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(stg.returncode, 0, stg.stderr)
            out = json.loads(stg.stdout)
            self.assertEqual(out["category_counts"]["ethernet"], 1)
            self.assertEqual(out["blob_count"], 5)
            self.assertTrue((rootfs / "usr" / "lib" / "firmware" / "rtl_nic" / "rtl8125b-2.fw.zst").is_file())
            self.assertTrue(
                (rootfs / "usr" / "share" / "licenses" / "wcos-firmware" / "FIRMWARE_MANIFEST.json").is_file()
            )

    def test_zero_network_imports_in_audited_python_modules(self) -> None:
        for path in (MERGE_SCRIPT, STAGE_FW_SCRIPT):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name, FORBIDDEN_NET_MODULES)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module, FORBIDDEN_NET_MODULES)


if __name__ == "__main__":
    unittest.main()
