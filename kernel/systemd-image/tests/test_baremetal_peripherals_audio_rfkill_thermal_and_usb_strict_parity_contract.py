# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only bare-metal peripheral & subsystem edge-case strict-parity contract test.

Covers unfamiliar bare-metal PC edge cases across:
  - Audio (ALSA / PipeWire sysfs & /dev/snd): headless/no-audio desktops vs multi-card
    numeric ordering (card0..card10) with driver resolution and zero serial leakage.
  - Wi-Fi / Bluetooth rfkill: desktops without wireless hardware vs hard/soft-blocked
    laptop radios (rfkill0..rfkill10) with zero MAC/name PII leakage.
  - Power & Thermal: missing /sys/class/thermal & /sys/class/power_supply on desktops,
    symlinked power_supply refusal in wcos_sleep_check, corrupt non-integer thermal_zone
    temps, and zero battery serial_number/manufacturer leakage.
  - USB peripheral discovery: Linux root hubs (1d6b) vs external peripherals, interface-level
    bInterfaceClass extraction when bDeviceClass == 00, and zero USB serial leakage.
  - wcos_hw_report.py summary preflight_status + SSID/BSSID/hostname PII scrubbing and
    wcos_system_check.py reading hw_report["sections"] + details["peripherals"].

Offline, host-only, zero network, zero QEMU.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
IMG_DIR = REPO_ROOT / "kernel" / "systemd-image"
SYSCHECK_PY = IMG_DIR / "wcos_system_check.py"
HW_REPORT_PY = IMG_DIR / "wcos_hw_report.py"
SLEEP_CHECK_PY = IMG_DIR / "wcos_sleep_check.py"
THIS_TEST = Path(__file__).resolve()

NETWORK_MODULES = frozenset(
    {
        "aiohttp",
        "asyncio",
        "ftplib",
        "http",
        "httpx",
        "imaplib",
        "poplib",
        "requests",
        "smtplib",
        "socket",
        "ssl",
        "urllib",
        "urllib3",
        "xmlrpc",
    }
)


def _load_mod(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _make_healthy_base_hw(root: Path) -> tuple[Path, Path, Path, Path]:
    sysfs = root / "sys"
    proc = root / "proc"
    dev = root / "dev"
    fw = root / "firmware"
    for d in (sysfs, proc, dev, fw):
        d.mkdir(parents=True, exist_ok=True)

    (proc / "meminfo").write_text("MemTotal:       16777216 kB\n", encoding="utf-8")
    (proc / "cpuinfo").write_text(
        "processor\t: 0\n"
        "model name\t: Generic x86_64 Baremetal CPU\n"
        "flags\t\t: fpu lm sse sse2 sse4_2 popcnt cx16 lahf_lm ssse3 sse4_1\n\n"
        "processor\t: 1\n"
        "model name\t: Generic x86_64 Baremetal CPU\n"
        "flags\t\t: fpu lm sse sse2 sse4_2 popcnt cx16 lahf_lm ssse3 sse4_1\n",
        encoding="utf-8",
    )
    (proc / "modules").write_text(
        "amdgpu 1000 1 - Live 0x0\nsnd_hda_intel 2000 1 - Live 0x0\niwlwifi 3000 1 - Live 0x0\n",
        encoding="utf-8",
    )
    (sysfs / "firmware" / "efi").mkdir(parents=True, exist_ok=True)
    (sysfs / "power").mkdir(parents=True, exist_ok=True)
    (sysfs / "power" / "state").write_text("freeze mem\n", encoding="utf-8")
    (sysfs / "power" / "mem_sleep").write_text("s2idle [deep]\n", encoding="utf-8")

    # Healthy AMD GPU + connected DRM output
    gpu = sysfs / "bus" / "pci" / "devices" / "0000:03:00.0"
    gpu.mkdir(parents=True, exist_ok=True)
    (gpu / "class").write_text("0x030000\n", encoding="utf-8")
    (gpu / "vendor").write_text("0x1002\n", encoding="utf-8")
    (gpu / "device").write_text("0x73df\n", encoding="utf-8")
    drv_amd = root / "drv" / "amdgpu"
    drv_amd.mkdir(parents=True, exist_ok=True)
    (gpu / "driver").symlink_to(drv_amd)

    (sysfs / "class" / "drm" / "card0").mkdir(parents=True, exist_ok=True)
    drm_out = sysfs / "class" / "drm" / "card0-DP-1"
    drm_out.mkdir(parents=True, exist_ok=True)
    (drm_out / "status").write_text("connected\n", encoding="utf-8")
    (drm_out / "enabled").write_text("enabled\n", encoding="utf-8")
    (drm_out / "modes").write_text("1920x1080\n", encoding="utf-8")
    (dev / "dri").mkdir(parents=True, exist_ok=True)
    (dev / "dri" / "card0").write_text("", encoding="utf-8")
    (dev / "dri" / "renderD128").write_text("", encoding="utf-8")
    (fw / "amdgpu-test.bin.zst").write_bytes(b"fw")
    return sysfs, proc, dev, fw


class TestBaremetalPeripheralsStrictParityContract(unittest.TestCase):
    def test_headless_desktop_missing_audio_rfkill_thermal_and_power_supply(self) -> None:
        sc = _load_mod(SYSCHECK_PY, "wcos_sc_headless_test")
        sl = _load_mod(SLEEP_CHECK_PY, "wcos_sl_headless_test")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sysfs = root / "sys"
            dev = root / "dev"
            sysfs.mkdir()
            dev.mkdir()

            periph = sc.inspect_peripherals(sysfs_root=sysfs, dev_root=dev)
            self.assertFalse(periph["audio"]["present"])
            self.assertEqual(periph["audio"]["card_count"], 0)
            self.assertFalse(periph["audio"]["dev_snd_present"])
            self.assertFalse(periph["rfkill"]["present"])
            self.assertEqual(periph["rfkill"]["radio_count"], 0)
            self.assertEqual(periph["rfkill"]["hard_blocked_count"], 0)
            self.assertFalse(periph["thermal"]["present"])
            self.assertEqual(periph["thermal"]["zone_count"], 0)
            self.assertFalse(periph["power_supply"]["present"])
            self.assertFalse(periph["power_supply"]["has_battery"])
            self.assertIsNone(periph["power_supply"]["ac_online"])

            # Symlinked /sys/class/power_supply must be ignored safely by sleep_check too
            (sysfs / "class").mkdir(parents=True, exist_ok=True)
            fake_ps = root / "fake_ps"
            (fake_ps / "BAT0").mkdir(parents=True, exist_ok=True)
            (fake_ps / "BAT0" / "type").write_text("Battery\n", encoding="utf-8")
            (sysfs / "class" / "power_supply").symlink_to(fake_ps)
            sleep_res = sl.probe_sleep_readiness(sysfs_root=sysfs)
            self.assertFalse(sleep_res["has_battery"])

    def test_populated_audio_rfkill_thermal_power_usb_ordering_and_zero_pii(self) -> None:
        sc = _load_mod(SYSCHECK_PY, "wcos_sc_populated_test")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sysfs, proc, dev, fw = _make_healthy_base_hw(root)

            # Audio cards out of lexical order (card0, card1, card10) + /dev/snd
            drv_hda = root / "drv" / "snd_hda_intel"
            drv_sof = root / "drv" / "snd_sof_pci_intel_tgl"
            drv_hda.mkdir(parents=True, exist_ok=True)
            drv_sof.mkdir(parents=True, exist_ok=True)
            for cname, cid, drv in (("card10", "USBHeadset", None), ("card0", "PCH", drv_hda), ("card1", "sofhdadsp", drv_sof)):
                cdir = sysfs / "class" / "sound" / cname
                (cdir / "device").mkdir(parents=True, exist_ok=True)
                (cdir / "id").write_text(f"{cid}\n", encoding="utf-8")
                (cdir / "serial").write_text("SN-AUDIO-SECRET-111\n", encoding="utf-8")
                if drv is not None:
                    (cdir / "device" / "driver").symlink_to(drv)
            snd_dev = dev / "snd"
            snd_dev.mkdir(parents=True, exist_ok=True)
            (snd_dev / "controlC0").write_text("", encoding="utf-8")
            (snd_dev / "controlC1").write_text("", encoding="utf-8")
            (snd_dev / "pcmC0D0p").write_text("", encoding="utf-8")

            # rfkill radios (rfkill0 hard-blocked wlan, rfkill1 soft-blocked bt, rfkill10 unblocked wlan)
            for rname, rtype, soft, hard, pii_name in (
                ("rfkill10", "wlan", "0", "0", "phy10-aa:bb:cc:dd:ee:01"),
                ("rfkill0", "wlan", "0", "1", "phy0-aa:bb:cc:dd:ee:02"),
                ("rfkill1", "bluetooth", "1", "0", "hci0-aa:bb:cc:dd:ee:03"),
            ):
                rdir = sysfs / "class" / "rfkill" / rname
                rdir.mkdir(parents=True, exist_ok=True)
                (rdir / "type").write_text(f"{rtype}\n", encoding="utf-8")
                (rdir / "soft").write_text(f"{soft}\n", encoding="utf-8")
                (rdir / "hard").write_text(f"{hard}\n", encoding="utf-8")
                (rdir / "name").write_text(f"{pii_name}\n", encoding="utf-8")

            # Thermal zones (including corrupt non-integer temp)
            for zname, ztype, ztemp in (
                ("thermal_zone10", "acpitz", "41000"),
                ("thermal_zone0", "x86_pkg_temp", "54200"),
                ("thermal_zone1", "iwlwifi_1", "N/A"),
            ):
                zdir = sysfs / "class" / "thermal" / zname
                zdir.mkdir(parents=True, exist_ok=True)
                (zdir / "type").write_text(f"{ztype}\n", encoding="utf-8")
                (zdir / "temp").write_text(f"{ztemp}\n", encoding="utf-8")

            # Power supplies (AC0 + BAT0 with secret serial/manufacturer that must NOT be read)
            ac0 = sysfs / "class" / "power_supply" / "AC0"
            ac0.mkdir(parents=True, exist_ok=True)
            (ac0 / "type").write_text("Mains\n", encoding="utf-8")
            (ac0 / "online").write_text("1\n", encoding="utf-8")
            bat0 = sysfs / "class" / "power_supply" / "BAT0"
            bat0.mkdir(parents=True, exist_ok=True)
            (bat0 / "type").write_text("Battery\n", encoding="utf-8")
            (bat0 / "status").write_text("Discharging\n", encoding="utf-8")
            (bat0 / "serial_number").write_text("BAT-SN-SECRET-777\n", encoding="utf-8")
            (bat0 / "manufacturer").write_text("PrivateOEMCorp\n", encoding="utf-8")

            # USB devices: Linux root hub (1d6b) + gamepad/headset composite + flash drive
            hub = sysfs / "bus" / "usb" / "devices" / "usb1"
            hub.mkdir(parents=True, exist_ok=True)
            (hub / "idVendor").write_text("1d6b\n", encoding="utf-8")
            (hub / "idProduct").write_text("0003\n", encoding="utf-8")
            (hub / "bDeviceClass").write_text("09\n", encoding="utf-8")

            pad = sysfs / "bus" / "usb" / "devices" / "1-2"
            (pad / "1-2:1.0").mkdir(parents=True, exist_ok=True)
            (pad / "1-2:1.1").mkdir(parents=True, exist_ok=True)
            (pad / "idVendor").write_text("045e\n", encoding="utf-8")
            (pad / "idProduct").write_text("0b12\n", encoding="utf-8")
            (pad / "bDeviceClass").write_text("00\n", encoding="utf-8")
            (pad / "1-2:1.0" / "bInterfaceClass").write_text("03\n", encoding="utf-8")
            (pad / "1-2:1.1" / "bInterfaceClass").write_text("01\n", encoding="utf-8")
            (pad / "serial").write_text("USB-SN-SECRET-999\n", encoding="utf-8")

            stick = sysfs / "bus" / "usb" / "devices" / "1-3"
            (stick / "1-3:1.0").mkdir(parents=True, exist_ok=True)
            (stick / "idVendor").write_text("0781\n", encoding="utf-8")
            (stick / "idProduct").write_text("5583\n", encoding="utf-8")
            (stick / "bDeviceClass").write_text("00\n", encoding="utf-8")
            (stick / "1-3:1.0" / "bInterfaceClass").write_text("08\n", encoding="utf-8")

            # dmesg with rfkill + thermal errors and PII
            dmesg_file = root / "dmesg.log"
            dmesg_file.write_text(
                "[  1.0] rfkill: wlan0 hard blocked ssid=\"HomeNet-Secret\" mac aa:bb:cc:dd:ee:ff\n"
                "[  2.0] thermal_zone0: critical temperature reached on hostname=secret-laptop-42\n",
                encoding="utf-8",
            )

            out_dir = root / "out"
            res = sc.run_system_check(
                out_dir=out_dir,
                timestamp_utc="20261225T105500Z",
                sysfs_root=sysfs,
                proc_root=proc,
                dev_root=dev,
                firmware_root=fw,
                dmesg_file=dmesg_file,
                allow_live_dmesg=False,
            )
            rep = res["report"]

            # Verify stacked hw_report["sections"] + preflight_status bug is fixed
            expected_hw_status = rep["details"]["hw_report"]["sections"]["hwcheck"]["preflight_status"]
            self.assertIn(expected_hw_status, ("pass", "warn"))
            self.assertEqual(rep["checks"]["hw_preflight"]["status"], expected_hw_status)
            self.assertIn(f"overall={expected_hw_status}", rep["checks"]["hw_preflight"]["summary"])
            self.assertEqual(rep["checks"]["sleep_check"]["status"], "pass")
            self.assertEqual(rep["checks"]["display_caps"]["status"], "pass")
            self.assertIn("outputs=1", rep["checks"]["display_caps"]["summary"])

            # Verify peripherals
            periph = rep["details"]["peripherals"]
            self.assertEqual([c["card"] for c in periph["audio"]["cards"]], ["card0", "card1", "card10"])
            self.assertEqual(periph["audio"]["cards"][0]["driver"], "snd_hda_intel")
            self.assertEqual(periph["audio"]["control_count"], 2)
            self.assertEqual(periph["audio"]["pcm_count"], 1)

            self.assertEqual([r["index"] for r in periph["rfkill"]["radios"]], ["rfkill0", "rfkill1", "rfkill10"])
            self.assertEqual(periph["rfkill"]["hard_blocked_count"], 1)
            self.assertEqual(periph["rfkill"]["soft_blocked_count"], 1)

            self.assertEqual([z["zone"] for z in periph["thermal"]["zones"]], ["thermal_zone0", "thermal_zone1", "thermal_zone10"])
            self.assertEqual(periph["thermal"]["zones"][0]["temp_c"], 54.2)
            self.assertIsNone(periph["thermal"]["zones"][1]["temp_c"])
            self.assertEqual(periph["thermal"]["zones"][2]["temp_c"], 41.0)

            self.assertTrue(periph["power_supply"]["has_battery"])
            self.assertEqual(periph["power_supply"]["battery_count"], 1)
            self.assertTrue(periph["power_supply"]["ac_online"])

            # Verify USB peripheral enrichment
            mod_fw = rep["details"]["modules_and_firmware"]
            self.assertEqual(mod_fw["usb_device_count"], 3)
            self.assertEqual(mod_fw["external_usb_device_count"], 2)
            by_vid = {d["vendor"]: d for d in mod_fw["usb_devices"]}
            self.assertTrue(by_vid["1d6b"]["is_root_hub"])
            self.assertEqual(by_vid["045e"]["interface_classes"], ["01", "03"])
            self.assertEqual(by_vid["0781"]["interface_classes"], ["08"])

            # Verify dmesg power_thermal + rfkill categorization
            by_sub = rep["details"]["dmesg_errors"]["by_subsystem"]
            self.assertEqual(len(by_sub["network"]), 1)
            self.assertEqual(len(by_sub["power_thermal"]), 1)

            # Zero PII anywhere in report.json or summary.txt
            bundle = Path(res["bundle_dir"])
            combined = (bundle / "report.json").read_text(encoding="utf-8") + (bundle / "summary.txt").read_text(encoding="utf-8")
            for forbidden in (
                "SN-AUDIO-SECRET-111",
                "BAT-SN-SECRET-777",
                "PrivateOEMCorp",
                "USB-SN-SECRET-999",
                "HomeNet-Secret",
                "secret-laptop-42",
                "aa:bb:cc:dd:ee:01",
                "aa:bb:cc:dd:ee:02",
                "aa:bb:cc:dd:ee:03",
                "aa:bb:cc:dd:ee:ff",
            ):
                self.assertNotIn(forbidden, combined, f"PII leaked: {forbidden}")

    def test_hw_report_summary_preflight_status_and_ssid_hostname_pii_scrub(self) -> None:
        hr = _load_mod(HW_REPORT_PY, "wcos_hr_periph_test")
        scrubbed = hr.scrub_value(
            {
                "ssid": "MyPrivateWiFi",
                "bssid": "11:22:33:44:55:66",
                "wwid": "nvme.1234-5678",
                "note": 'connected ssid="OfficeWiFi-5G" hostname=workstation-77 path=/run/media/jdoe/WCOS',
            }
        )
        self.assertEqual(scrubbed["ssid"], "<redacted>")
        self.assertEqual(scrubbed["bssid"], "<redacted>")
        self.assertEqual(scrubbed["wwid"], "<redacted>")
        self.assertNotIn("OfficeWiFi-5G", scrubbed["note"])
        self.assertNotIn("workstation-77", scrubbed["note"])
        self.assertNotIn("jdoe", scrubbed["note"])

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sysfs, proc, dev, _fw = _make_healthy_base_hw(root)
            res = subprocess.run(
                [
                    sys.executable,
                    str(HW_REPORT_PY),
                    "--sysfs", str(sysfs),
                    "--proc", str(proc),
                    "--dev", str(dev),
                    "--esp", str(root / "no-esp"),
                    "--cmdline", "root=PARTUUID=4f68bce3-0000-4000-8000-0000000000a1",
                    "--summary",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=20,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertNotIn("hwcheck_overall=unknown", res.stdout)
            self.assertNotIn("hwcheck_overall=fail", res.stdout)
            self.assertTrue(
                "hwcheck_overall=pass" in res.stdout or "hwcheck_overall=warn" in res.stdout,
                res.stdout,
            )

    def test_spdx_zero_network_and_zero_shell_true(self) -> None:
        for path in (SYSCHECK_PY, HW_REPORT_PY, SLEEP_CHECK_PY, THIS_TEST):
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 SPDX in {path}")
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], NETWORK_MODULES, f"network import in {path}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], NETWORK_MODULES, f"network import in {path}")
                elif isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            self.fail(f"shell=True forbidden in {path}")


if __name__ == "__main__":
    unittest.main()
