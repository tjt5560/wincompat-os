#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract tests for P7-DRV hardware driver matrix, fragments, and merge tool."""
from __future__ import annotations

import ast
import json
import pathlib
import py_compile
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
DOC_PATH = ROOT / "docs" / "kernel" / "HARDWARE_DRIVER_MATRIX.md"
HW_DIR = ROOT / "kernel" / "config" / "hardware"
MERGE_SCRIPT = ROOT / "kernel" / "config" / "merge_hardware_config.py"
WCOS_CONFIG = ROOT / "kernel" / "config" / "wcos.config"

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

FORBIDDEN_NET_IMPORTS = {
    "urllib",
    "urllib3",
    "http",
    "requests",
    "socket",
    "ssl",
    "ftplib",
    "smtplib",
    "httpx",
    "aiohttp",
}


class HardwareDriverMatrixAndFragmentsContractTests(unittest.TestCase):
    def test_matrix_doc_covers_all_required_hardware_domains_and_links(self) -> None:
        self.assertTrue(DOC_PATH.is_file() and not DOC_PATH.is_symlink())
        text = DOC_PATH.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", text)

        required_tokens = (
            "P7-DRV",
            "amdgpu",
            "radeon",
            "i915",
            "xe",
            "nouveau",
            "systemd-sysext",
            "gpu-hardware.config",
            "iwlwifi",
            "rtw88",
            "rtw89",
            "mt76",
            "ath10k",
            "ath11k",
            "ath12k",
            "brcmfmac",
            "btusb",
            "e1000e",
            "igc",
            "igb",
            "r8169",
            "Aquantia",
            "nvme",
            "ahci",
            "vmd",
            "usb4",
            "snd_hda_intel",
            "firmware-sof-signed",
            "snd_usb_audio",
            "xpad",
            "hid-playstation",
            "hid-nintendo",
            "elan_i2c",
            "Synaptics",
            "uvcvideo",
            "IPP",
            "CUPS",
            "ACPI",
            "linux-firmware",
        )
        for token in required_tokens:
            self.assertIn(token, text, f"HARDWARE_DRIVER_MATRIX.md missing token {token!r}")

        # Verify all relative Markdown links resolve inside the repo.
        for match in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", text):
            target = match.group(1).split("#", 1)[0]
            if not target or "://" in target:
                continue
            resolved = (DOC_PATH.parent / target).resolve()
            self.assertTrue(
                resolved.exists() and str(resolved).startswith(str(ROOT.resolve())),
                f"broken relative link in HARDWARE_DRIVER_MATRIX.md: {target}",
            )

    def test_hardware_fragments_inventory_spdx_and_key_drivers(self) -> None:
        self.assertTrue(HW_DIR.is_dir())
        actual = tuple(sorted(p.name for p in HW_DIR.iterdir() if p.suffix == ".config"))
        self.assertEqual(actual, EXPECTED_FRAGMENTS)

        all_text = []
        for name in EXPECTED_FRAGMENTS:
            p = HW_DIR / name
            self.assertTrue(p.is_file() and not p.is_symlink())
            content = p.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", content[:200], f"missing SPDX in {name}")
            all_text.append(content)
        combined = "\n".join(all_text)

        for expected_opt in (
            "CONFIG_DRM_AMDGPU=m",
            "CONFIG_DRM_RADEON=m",
            "CONFIG_DRM_I915=m",
            "CONFIG_DRM_XE=m",
            "CONFIG_DRM_NOUVEAU=m",
            "CONFIG_IWLWIFI=m",
            "CONFIG_SERIAL_DEV_BUS=y",
            "CONFIG_RTW88=m",
            "CONFIG_RTW89=m",
            "CONFIG_RTW89_8852AE=m",
            "CONFIG_USB_USBNET=m",
            "CONFIG_MT76_CORE=m",
            "CONFIG_ATH10K=m",
            "CONFIG_ATH11K=m",
            "CONFIG_ATH12K=m",
            "CONFIG_BRCMFMAC=m",
            "CONFIG_BT_HCIBTUSB=m",
            "CONFIG_E1000E=m",
            "CONFIG_IGC=m",
            "CONFIG_IGB=m",
            "CONFIG_R8169=m",
            "CONFIG_AQTION=m",
            "CONFIG_BLK_DEV_NVME=y",
            "CONFIG_SATA_AHCI=y",
            "CONFIG_VMD=y",
            "CONFIG_USB4=m",
            "CONFIG_MMC_SDHCI_PCI=m",
            "CONFIG_SND_HDA_INTEL=m",
            "CONFIG_SND_SOC_SOF_PCI=m",
            "CONFIG_SND_USB_AUDIO=m",
            "CONFIG_JOYSTICK_XPAD=m",
            "CONFIG_LEDS_CLASS_MULTICOLOR=y",
            "CONFIG_HID_PLAYSTATION=m",
            "CONFIG_HID_NINTENDO=m",
            "CONFIG_MOUSE_ELAN_I2C=m",
            "CONFIG_USB_VIDEO_CLASS=m",
            "CONFIG_USB_PRINTER=m",
            "CONFIG_ACPI_BATTERY=y",
            "CONFIG_SUSPEND=y",
        ):
            self.assertIn(expected_opt, combined, f"missing driver option {expected_opt}")

    def test_merge_cli_list_check_and_merge_keep_wcos_config_intact(self) -> None:
        base_before = WCOS_CONFIG.read_bytes()

        help_res = subprocess.run(
            [sys.executable, str(MERGE_SCRIPT), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(help_res.returncode, 0, help_res.stderr)

        list_res = subprocess.run(
            [sys.executable, str(MERGE_SCRIPT), "--list", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(list_res.returncode, 0, list_res.stderr)
        list_data = json.loads(list_res.stdout)
        self.assertEqual(tuple(list_data["fragments"]), EXPECTED_FRAGMENTS)

        check_res = subprocess.run(
            [sys.executable, str(MERGE_SCRIPT), "--check", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(check_res.returncode, 0, check_res.stdout + check_res.stderr)
        check_data = json.loads(check_res.stdout)
        self.assertTrue(check_data["ok"])
        self.assertEqual(check_data["stats"]["fragment_count"], len(EXPECTED_FRAGMENTS))
        self.assertGreater(check_data["stats"]["module_options"], 40)

        with tempfile.TemporaryDirectory() as tmp:
            out_path = pathlib.Path(tmp) / "wcos-baremetal.config"
            merge_res = subprocess.run(
                [sys.executable, str(MERGE_SCRIPT), "--merge", "--out", str(out_path), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(merge_res.returncode, 0, merge_res.stdout + merge_res.stderr)
            merged_text = out_path.read_text(encoding="utf-8")
            self.assertIn("CONFIG_DRM_VIRTIO_GPU=y", merged_text)
            self.assertIn("CONFIG_DRM_BOCHS=y", merged_text)
            self.assertIn("CONFIG_DRM_AMDGPU=m", merged_text)
            self.assertIn("CONFIG_DRM_NOUVEAU=m", merged_text)
            self.assertIn("CONFIG_IWLWIFI=m", merged_text)

        self.assertEqual(WCOS_CONFIG.read_bytes(), base_before, "wcos.config must never be modified")

    def test_merge_cli_fails_closed_on_conflicts_and_unsafe_overrides(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = pathlib.Path(tmp)
            # Case 1: attempting to weaken protected QEMU built-in
            (tmp_dir / "01-bad.config").write_text(
                "# SPDX-License-Identifier: MPL-2.0\nCONFIG_DRM_VIRTIO_GPU=m\n",
                encoding="utf-8",
            )
            res = subprocess.run(
                [sys.executable, str(MERGE_SCRIPT), "--check", "--hardware-dir", str(tmp_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("CONFIG_DRM_VIRTIO_GPU", res.stderr)

            # Case 2: attempting to build nouveau in (=y instead of =m)
            (tmp_dir / "01-bad.config").write_text(
                "# SPDX-License-Identifier: MPL-2.0\nCONFIG_DRM_NOUVEAU=y\n",
                encoding="utf-8",
            )
            res2 = subprocess.run(
                [sys.executable, str(MERGE_SCRIPT), "--check", "--hardware-dir", str(tmp_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res2.returncode, 0)
            self.assertIn("CONFIG_DRM_NOUVEAU", res2.stderr)

            # Case 3: refusing to overwrite base wcos.config
            res3 = subprocess.run(
                [sys.executable, str(MERGE_SCRIPT), "--merge", "--out", str(WCOS_CONFIG)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res3.returncode, 2)

    def test_spdx_py_compile_and_zero_network_ast(self) -> None:
        py_files = [MERGE_SCRIPT, pathlib.Path(__file__).resolve()]
        for p in py_files:
            src = p.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:300], f"missing SPDX in {p.name}")
            py_compile.compile(str(p), doraise=True)
            tree = ast.parse(src, filename=str(p))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, f"forbidden import {top} in {p.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".", 1)[0]
                    self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, f"forbidden import {top} in {p.name}")


if __name__ == "__main__":
    unittest.main()
