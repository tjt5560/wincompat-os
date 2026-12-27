#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Offline P7-DRV bare-metal probe-fixture & hardware-matrix cross-check contract.

Exercises wcos-hwcheck.py, wcos_system_check.py, merge_hardware_config.py, and
kernel/config/hardware/00..70-*.config against realistic synthetic bare-metal
PCI/USB/ACPI/DRM/audio/rfkill/firmware fixtures (AMD Radeon, Intel iGPU/Arc,
NVIDIA Turing+/Maxwell-Pascal/Fermi-Kepler fallback & sysext, Intel/Realtek
Wi-Fi & Ethernet, NVMe/SATA AHCI, HDA/SOF audio), verifying GPU-tier
classification, Kconfig coverage, PII scrubbing, and plain-language remediation
hints completely offline with zero QEMU and zero network.
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
HWCHECK_PATH = REPO_ROOT / "kernel" / "systemd-image" / "wcos-hwcheck.py"
SYSCHECK_PATH = REPO_ROOT / "kernel" / "systemd-image" / "wcos_system_check.py"
MERGE_CFG_PATH = REPO_ROOT / "kernel" / "config" / "merge_hardware_config.py"
HW_CFG_DIR = REPO_ROOT / "kernel" / "config" / "hardware"

V2_CPUINFO = (
    "processor\t: 0\n"
    "flags\t\t: fpu lm cx16 lahf_lm popcnt pni ssse3 sse4_1 sse4_2 avx2 svm\n\n"
    "processor\t: 1\n"
    "flags\t\t: fpu lm cx16 lahf_lm popcnt pni ssse3 sse4_1 sse4_2 avx2 svm\n"
)
PRE_V2_CPUINFO = (
    "processor\t: 0\n"
    "flags\t\t: fpu lm pni\n"
)
MEMINFO_16G = "MemTotal:       16777216 kB\nMemAvailable:   12000000 kB\n"


def _load_module(path: Path, name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"failed to load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _parse_kconfig_file(path: Path) -> dict[str, str]:
    symbols: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            symbols[k.strip()] = v.strip()
    return symbols


def _build_fixture(
    root: Path,
    *,
    cpuinfo: str = V2_CPUINFO,
    meminfo: str = MEMINFO_16G,
    loaded_modules: tuple[str, ...] = (),
    pci_devices: tuple[dict[str, str | None], ...] = (),
    drm_cards: tuple[str, ...] = ("card0",),
    render_nodes: tuple[str, ...] = ("renderD128",),
    audio_cards: tuple[tuple[str, str, str], ...] = (),
    usb_devices: tuple[tuple[str, str, str, str], ...] = (),
    rfkill_states: tuple[tuple[str, str, int, int], ...] = (),
    acpi_sleep: str = "s2idle [deep]\n",
    acpi_battery: bool = False,
    firmware_files: tuple[str, ...] = ("amdgpu/navi21_sos.bin.zst",),
    dmesg_lines: tuple[str, ...] = (),
) -> dict[str, Path]:
    sysfs = root / "sys"
    proc = root / "proc"
    dev = root / "dev"
    fw = root / "firmware"
    out = root / "out"
    for d in (sysfs, proc, dev, fw, out):
        d.mkdir(parents=True, exist_ok=True)

    (proc / "cpuinfo").write_text(cpuinfo, encoding="utf-8")
    (proc / "meminfo").write_text(meminfo, encoding="utf-8")
    (proc / "modules").write_text(
        "".join(f"{m} 16384 1 - Live 0x0000000000000000\n" for m in loaded_modules),
        encoding="utf-8",
    )

    # UEFI + TPM2 + evdev input
    efivars = sysfs / "firmware" / "efi" / "efivars"
    efivars.mkdir(parents=True, exist_ok=True)
    (efivars / "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c").write_bytes(b"\x06\x00\x00\x00\x00")
    tpm_dir = sysfs / "class" / "tpm" / "tpm0"
    tpm_dir.mkdir(parents=True, exist_ok=True)
    (tpm_dir / "tpm_version_major").write_text("2\n", encoding="utf-8")
    (dev / "tpmrm0").write_text("", encoding="utf-8")
    (dev / "input").mkdir(parents=True, exist_ok=True)
    (dev / "input" / "event0").write_text("", encoding="utf-8")

    # ACPI sleep & optional battery/thermal
    power_dir = sysfs / "power"
    power_dir.mkdir(parents=True, exist_ok=True)
    (power_dir / "state").write_text("freeze mem disk\n", encoding="utf-8")
    (power_dir / "mem_sleep").write_text(acpi_sleep, encoding="utf-8")
    if acpi_battery:
        bat = sysfs / "class" / "power_supply" / "BAT0"
        bat.mkdir(parents=True, exist_ok=True)
        (bat / "type").write_text("Battery\n", encoding="utf-8")
        (bat / "status").write_text("Discharging\n", encoding="utf-8")
        (bat / "capacity").write_text("84\n", encoding="utf-8")
        tz = sysfs / "class" / "thermal" / "thermal_zone0"
        tz.mkdir(parents=True, exist_ok=True)
        (tz / "type").write_text("acpitz\n", encoding="utf-8")
        (tz / "temp").write_text("47000\n", encoding="utf-8")

    # PCI devices + driver symlinks
    pci_root = sysfs / "bus" / "pci" / "devices"
    drv_root = sysfs / "bus" / "pci" / "drivers"
    pci_root.mkdir(parents=True, exist_ok=True)
    drv_root.mkdir(parents=True, exist_ok=True)
    for item in pci_devices:
        slot = str(item["slot"])
        dev_dir = pci_root / slot
        dev_dir.mkdir(parents=True, exist_ok=True)
        (dev_dir / "class").write_text(f"{item['class']}\n", encoding="utf-8")
        (dev_dir / "vendor").write_text(f"{item['vendor']}\n", encoding="utf-8")
        (dev_dir / "device").write_text(f"{item['device']}\n", encoding="utf-8")
        drv = item.get("driver")
        if drv:
            dpath = drv_root / str(drv)
            dpath.mkdir(parents=True, exist_ok=True)
            os.symlink(dpath, dev_dir / "driver")
            (dev_dir / "uevent").write_text(f"DRIVER={drv}\n", encoding="utf-8")

    # DRM cards & render nodes
    drm_root = sysfs / "class" / "drm"
    drm_root.mkdir(parents=True, exist_ok=True)
    for c in drm_cards:
        (drm_root / c).mkdir(parents=True, exist_ok=True)
        conn = drm_root / f"{c}-DP-1"
        conn.mkdir(parents=True, exist_ok=True)
        (conn / "status").write_text("connected\n", encoding="utf-8")
        (conn / "modes").write_text("1920x1080\n", encoding="utf-8")
    for r in render_nodes:
        (drm_root / r).mkdir(parents=True, exist_ok=True)

    # Audio cards
    sound_root = sysfs / "class" / "sound"
    sound_root.mkdir(parents=True, exist_ok=True)
    for card_name, card_id, drv in audio_cards:
        cdir = sound_root / card_name
        (cdir / "device").mkdir(parents=True, exist_ok=True)
        (cdir / "id").write_text(f"{card_id}\n", encoding="utf-8")
        if drv:
            dpath = drv_root / drv
            dpath.mkdir(parents=True, exist_ok=True)
            os.symlink(dpath, cdir / "device" / "driver")

    # USB devices
    usb_root = sysfs / "bus" / "usb" / "devices"
    usb_root.mkdir(parents=True, exist_ok=True)
    for u_name, vid, pid, icls in usb_devices:
        udir = usb_root / u_name
        (udir / f"{u_name}:1.0").mkdir(parents=True, exist_ok=True)
        (udir / "idVendor").write_text(f"{vid}\n", encoding="utf-8")
        (udir / "idProduct").write_text(f"{pid}\n", encoding="utf-8")
        (udir / "bDeviceClass").write_text("00\n", encoding="utf-8")
        (udir / f"{u_name}:1.0" / "bInterfaceClass").write_text(f"{icls}\n", encoding="utf-8")

    # rfkill radios
    if rfkill_states:
        rf_root = sysfs / "class" / "rfkill"
        rf_root.mkdir(parents=True, exist_ok=True)
        for rf_name, rf_type, soft, hard in rfkill_states:
            rdir = rf_root / rf_name
            rdir.mkdir(parents=True, exist_ok=True)
            (rdir / "type").write_text(f"{rf_type}\n", encoding="utf-8")
            (rdir / "soft").write_text(f"{soft}\n", encoding="utf-8")
            (rdir / "hard").write_text(f"{hard}\n", encoding="utf-8")

    # Offline firmware blobs
    for rel in firmware_files:
        fp = fw / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_bytes(b"WCOS-SYNTHETIC-FW")

    dmesg_path = root / "dmesg.log"
    dmesg_path.write_text("\n".join(dmesg_lines) + ("\n" if dmesg_lines else ""), encoding="utf-8")

    return {
        "sysfs": sysfs,
        "proc": proc,
        "dev": dev,
        "fw": fw,
        "out": out,
        "dmesg": dmesg_path,
    }


class TestP7DrvBaremetalProbeFixturesAndMatrixCrosscheckContract(unittest.TestCase):
    """Verify bare-metal hardware probes, GPU tiers, Kconfig coverage, and remediation hints."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.hwcheck = _load_module(HWCHECK_PATH, "wcos_hwcheck_p7drv_contract")
        cls.syscheck = _load_module(SYSCHECK_PATH, "wcos_system_check_p7drv_contract")

    def _run_both(self, fx: dict[str, Path], ts: str) -> tuple[dict[str, Any], dict[str, Any], str]:
        hw = self.hwcheck.run_preflight(
            sysfs_dir=fx["sysfs"],
            proc_dir=fx["proc"],
            dev_dir=fx["dev"],
            disk_path=fx["out"],
            min_ram_mib=3584,
            min_disk_gib=64.0,
            disk_total_gib=256.0,
            disk_free_gib=180.0,
        )
        stub_hook = fx["out"] / "stub_hook.py"
        stub_hook.write_text('import json; print(json.dumps({"status": "pass"}))\n', encoding="utf-8")
        res = self.syscheck.run_system_check(
            out_dir=fx["out"],
            timestamp_utc=ts,
            sysfs_root=fx["sysfs"],
            proc_root=fx["proc"],
            dev_root=fx["dev"],
            firmware_root=fx["fw"],
            dmesg_file=fx["dmesg"],
            allow_live_dmesg=False,
            compat_hook=stub_hook,
            security_hook=stub_hook,
        )
        summary_txt = (Path(res["bundle_dir"]) / "summary.txt").read_text(encoding="utf-8")
        return hw, res["report"], summary_txt

    def test_amd_radeon_desktop_fixture_full_tier_all_bound_and_clean(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _build_fixture(
                Path(td),
                loaded_modules=("amdgpu", "igc", "nvme", "snd_hda_intel", "xpad"),
                pci_devices=(
                    {"slot": "0000:03:00.0", "class": "0x030000", "vendor": "0x1002", "device": "0x73ff", "driver": "amdgpu"},
                    {"slot": "0000:06:00.0", "class": "0x020000", "vendor": "0x8086", "device": "0x15f3", "driver": "igc"},
                    {"slot": "0000:01:00.0", "class": "0x010802", "vendor": "0x144d", "device": "0xa80a", "driver": "nvme"},
                    {"slot": "0000:08:00.6", "class": "0x040300", "vendor": "0x1022", "device": "0x15e3", "driver": "snd_hda_intel"},
                ),
                audio_cards=(("card0", "HD-Audio Generic", "snd_hda_intel"),),
                usb_devices=(("1-2", "045e", "028e", "ff"),),
                firmware_files=("amdgpu/dimgrey_cavefish_sos.bin.zst",),
            )
            hw, report, summary = self._run_both(fx, "20261227T032500Z")

        self.assertEqual(hw["preflight_status"], "pass")
        self.assertEqual(hw["gpus"]["best_tier"], "Full")
        self.assertEqual(hw["gpus"]["devices"][0]["family"], "amd-amdgpu")
        self.assertEqual(hw["gpus"]["devices"][0]["driver_default"], "amdgpu")
        self.assertFalse(hw["gpus"]["simpledrm_fallback"])

        mod_fw = report["details"]["modules_and_firmware"]
        subsystems = {d["subsystem"] for d in mod_fw["pci_devices"]}
        self.assertEqual(subsystems, {"gpu", "network", "storage", "audio"})
        self.assertEqual(mod_fw["unbound_pci_devices"], [])
        self.assertEqual(mod_fw["status"], "pass")
        self.assertEqual(report["remediation_hints"], [])
        self.assertNotIn("Remediation Hints:", summary)

    def test_intel_igpu_and_arc_laptop_with_wifi_sof_audio_and_rfkill_hint(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _build_fixture(
                Path(td),
                loaded_modules=("i915", "iwlwifi", "snd_sof_pci", "nvme"),
                pci_devices=(
                    {"slot": "0000:00:02.0", "class": "0x030000", "vendor": "0x8086", "device": "0x9a49", "driver": "i915"},
                    {"slot": "0000:00:14.3", "class": "0x028000", "vendor": "0x8086", "device": "0x2725", "driver": "iwlwifi"},
                    {"slot": "0000:00:1f.3", "class": "0x040100", "vendor": "0x8086", "device": "0x51c8", "driver": "snd_sof_pci"},
                    {"slot": "0000:01:00.0", "class": "0x010802", "vendor": "0x8086", "device": "0xf1a8", "driver": "nvme"},
                ),
                audio_cards=(("card0", "sof-hda-dsp", "snd_sof_pci"),),
                rfkill_states=(("rfkill0", "wlan", 1, 0),),
                acpi_battery=True,
                firmware_files=("i915/tgl_dmc_ver2_12.bin.zst", "iwlwifi-ty-a0-gf-a0-89.ucode.zst"),
            )
            hw, report, summary = self._run_both(fx, "20261227T032501Z")

        self.assertEqual(hw["gpus"]["best_tier"], "Full")
        self.assertEqual(hw["gpus"]["devices"][0]["family"], "intel-i915")
        arc_cls = self.hwcheck.classify_pci_gpu(0x8086, 0x56A0, "xe")
        self.assertEqual(arc_cls["family"], "intel-xe")
        self.assertEqual(arc_cls["driver_default"], "xe")
        self.assertEqual(arc_cls["tier"], "Full")

        rf_hints = [h for h in report["remediation_hints"] if h["subsystem"] == "network"]
        self.assertTrue(rf_hints, f"expected rfkill remediation hint, got {report['remediation_hints']}")
        self.assertIn("rfkill", rf_hints[0]["hint"].lower())
        self.assertIn("Remediation Hints:", summary)

    def test_nvidia_turing_and_pascal_sysext_hints_unbound_rtw89_and_dmesg_firmware(self) -> None:
        # 1. NVIDIA Turing+ on nouveau fallback + Realtek r8169 + SATA AHCI
        with tempfile.TemporaryDirectory() as td:
            fx = _build_fixture(
                Path(td),
                loaded_modules=("nouveau", "r8169", "ahci", "snd_hda_intel"),
                pci_devices=(
                    {"slot": "0000:01:00.0", "class": "0x030000", "vendor": "0x10de", "device": "0x2204", "driver": "nouveau"},
                    {"slot": "0000:03:00.0", "class": "0x020000", "vendor": "0x10ec", "device": "0x8168", "driver": "r8169"},
                    {"slot": "0000:00:17.0", "class": "0x010601", "vendor": "0x8086", "device": "0xa352", "driver": "ahci"},
                    {"slot": "0000:00:1f.3", "class": "0x040300", "vendor": "0x8086", "device": "0xa348", "driver": "snd_hda_intel"},
                ),
                audio_cards=(("card0", "PCH", "snd_hda_intel"),),
            )
            hw_turing, rep_turing, sum_turing = self._run_both(fx, "20261227T032502Z")

        self.assertEqual(hw_turing["gpus"]["devices"][0]["family"], "nvidia-turing-plus")
        self.assertEqual(hw_turing["gpus"]["devices"][0]["optional_package"], "nvidia-open-wcos")
        self.assertEqual(hw_turing["gpus"]["best_tier"], "Full")
        gpu_hints = [h["hint"] for h in rep_turing["remediation_hints"] if h["subsystem"] == "gpu"]
        self.assertTrue(any("nvidia-open-wcos" in h and "nouveau" in h for h in gpu_hints), gpu_hints)
        self.assertIn("nvidia-open-wcos", sum_turing)

        # 2. NVIDIA Pascal + unbound Realtek Wi-Fi (rtw89) + unbound storage + missing firmware in dmesg with PII
        with tempfile.TemporaryDirectory() as td:
            fx2 = _build_fixture(
                Path(td),
                loaded_modules=("nouveau",),
                pci_devices=(
                    {"slot": "0000:01:00.0", "class": "0x030000", "vendor": "0x10de", "device": "0x1b80", "driver": "nouveau"},
                    {"slot": "0000:04:00.0", "class": "0x028000", "vendor": "0x10ec", "device": "0xb852", "driver": None},
                    {"slot": "0000:05:00.0", "class": "0x010802", "vendor": "0x144d", "device": "0xa808", "driver": None},
                ),
                dmesg_lines=(
                    "[ 2.10] rtw89_8852be 0000:04:00.0: Direct firmware load for rtw89/rtw8852b_fw.bin failed with error -2",
                    "[ 2.11] rtw89: debug path /home/alice/fw.bin ip 192.168.1.42 mac aa:bb:cc:dd:ee:ff",
                ),
            )
            hw_pas, rep_pas, sum_pas = self._run_both(fx2, "20261227T032503Z")

        self.assertEqual(hw_pas["gpus"]["devices"][0]["family"], "nvidia-maxwell-pascal-volta")
        self.assertEqual(hw_pas["gpus"]["devices"][0]["optional_package"], "nvidia-580-wcos")
        self.assertEqual(rep_pas["checks"]["modules_and_firmware"]["status"], "warn")
        hint_map = {h["subsystem"]: h["hint"] for h in rep_pas["remediation_hints"]}
        self.assertIn("nvidia-580-wcos", hint_map.get("gpu", ""))
        self.assertIn("0x10ec:0xb852", hint_map.get("network", ""))
        self.assertIn("0x144d:0xa808", hint_map.get("storage", ""))
        self.assertIn("firmware", hint_map)
        # PII must be scrubbed everywhere in both report.json and summary.txt
        dumped = json.dumps(rep_pas) + "\n" + sum_pas
        for secret in ("alice", "192.168.1.42", "aa:bb:cc:dd:ee:ff"):
            self.assertNotIn(secret, dumped.lower())

    def test_hybrid_gpu_and_legacy_simpledrm_fallback_hints(self) -> None:
        # Hybrid laptop: Intel i915 + NVIDIA Turing+
        with tempfile.TemporaryDirectory() as td:
            fx_hyb = _build_fixture(
                Path(td),
                loaded_modules=("i915", "nouveau"),
                pci_devices=(
                    {"slot": "0000:00:02.0", "class": "0x030000", "vendor": "0x8086", "device": "0x9a49", "driver": "i915"},
                    {"slot": "0000:01:00.0", "class": "0x030200", "vendor": "0x10de", "device": "0x25a0", "driver": "nouveau"},
                ),
            )
            hw_hyb, rep_hyb, _ = self._run_both(fx_hyb, "20261227T032504Z")

        self.assertTrue(hw_hyb["gpus"]["hybrid_gpu"])
        self.assertEqual(hw_hyb["gpus"]["best_tier"], "Full")
        self.assertTrue(any("nvidia-open-wcos" in h["hint"] for h in rep_hyb["remediation_hints"]))

        # Legacy pre-GCN AMD Radeon + simpledrm fallback (no renderD128) + non-v2 CPU
        with tempfile.TemporaryDirectory() as td:
            fx_leg = _build_fixture(
                Path(td),
                cpuinfo=PRE_V2_CPUINFO,
                pci_devices=(
                    {"slot": "0000:01:00.0", "class": "0x030000", "vendor": "0x1002", "device": "0x9501", "driver": "radeon"},
                ),
                drm_cards=("card0",),
                render_nodes=(),
            )
            hw_leg, rep_leg, sum_leg = self._run_both(fx_leg, "20261227T032505Z")

        self.assertEqual(hw_leg["gpus"]["devices"][0]["tier"], "Desktop-only")
        self.assertTrue(hw_leg["gpus"]["simpledrm_fallback"])
        self.assertEqual(hw_leg["cpu"]["status"], "warn")
        gpu_hints = " ".join(h["hint"] for h in rep_leg["remediation_hints"] if h["subsystem"] == "gpu")
        self.assertIn("simpledrm", gpu_hints.lower())
        self.assertIn("desktop-only", gpu_hints.lower())
        self.assertTrue(any(h["subsystem"] == "cpu" and "x86-64-v2" in h["hint"] for h in rep_leg["remediation_hints"]))
        self.assertIn("Remediation Hints:", sum_leg)

    def test_kconfig_hardware_fragments_00_to_70_and_merge_coverage(self) -> None:
        expected_by_fragment: dict[str, dict[str, str]] = {
            "00-base-modules-firmware.config": {
                "CONFIG_MODULES": "y",
                "CONFIG_MODULE_COMPRESS_ZSTD": "y",
                "CONFIG_FW_LOADER_COMPRESS_ZSTD": "y",
                "CONFIG_DRM_SIMPLEDRM": "y",
            },
            "10-gpu.config": {
                "CONFIG_DRM_AMDGPU": "m",
                "CONFIG_DRM_RADEON": "m",
                "CONFIG_DRM_I915": "m",
                "CONFIG_DRM_XE": "m",
                "CONFIG_DRM_NOUVEAU": "m",
            },
            "20-wifi-bluetooth.config": {
                "CONFIG_RFKILL": "m",
                "CONFIG_IWLWIFI": "m",
                "CONFIG_RTW88": "m",
                "CONFIG_RTW89": "m",
                "CONFIG_MT7921E": "m",
                "CONFIG_ATH11K_PCI": "m",
                "CONFIG_BRCMFMAC": "m",
                "CONFIG_BT_HCIBTUSB": "m",
            },
            "30-ethernet.config": {
                "CONFIG_E1000E": "m",
                "CONFIG_IGB": "m",
                "CONFIG_IGC": "m",
                "CONFIG_R8169": "m",
                "CONFIG_USB_RTL8152": "m",
            },
            "40-storage-buses.config": {
                "CONFIG_NVME_CORE": "y",
                "CONFIG_BLK_DEV_NVME": "y",
                "CONFIG_SATA_AHCI": "y",
                "CONFIG_VMD": "y",
                "CONFIG_USB_XHCI_PCI": "y",
            },
            "50-audio.config": {
                "CONFIG_SND_HDA_INTEL": "m",
                "CONFIG_SND_HDA_CODEC_REALTEK": "m",
                "CONFIG_SND_HDA_CODEC_HDMI": "m",
                "CONFIG_SND_SOC_SOF_PCI": "m",
                "CONFIG_SND_SOC_AMD_ACP": "m",
                "CONFIG_SND_USB_AUDIO": "m",
            },
            "60-input-gaming-webcam.config": {
                "CONFIG_HID_GENERIC": "y",
                "CONFIG_INPUT_EVDEV": "y",
                "CONFIG_I2C_HID_ACPI": "m",
                "CONFIG_JOYSTICK_XPAD": "m",
                "CONFIG_USB_VIDEO_CLASS": "m",
            },
            "70-acpi-power-printers.config": {
                "CONFIG_ACPI": "y",
                "CONFIG_ACPI_BATTERY": "y",
                "CONFIG_ACPI_THERMAL": "y",
                "CONFIG_SUSPEND": "y",
                "CONFIG_X86_INTEL_PSTATE": "y",
                "CONFIG_X86_AMD_PSTATE": "y",
            },
        }

        actual_frags = sorted(p.name for p in HW_CFG_DIR.glob("*.config"))
        self.assertEqual(actual_frags, sorted(expected_by_fragment.keys()))

        all_expected: dict[str, str] = {}
        for fname, reqs in expected_by_fragment.items():
            parsed = _parse_kconfig_file(HW_CFG_DIR / fname)
            for sym, val in reqs.items():
                self.assertEqual(
                    parsed.get(sym),
                    val,
                    msg=f"{fname}: expected {sym}={val}, got {parsed.get(sym)!r}",
                )
                all_expected[sym] = val

        # Cross-check live merge via merge_hardware_config.py into a temporary file.
        with tempfile.TemporaryDirectory() as td:
            merged_out = Path(td) / "merged.config"
            proc = subprocess.run(
                [sys.executable, str(MERGE_CFG_PATH), "--merge", "--out", str(merged_out)],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, msg=f"merge failed: {proc.stderr}")
            merged = _parse_kconfig_file(merged_out)
            for sym, val in all_expected.items():
                self.assertEqual(
                    merged.get(sym),
                    val,
                    msg=f"merged config drifted on {sym}: expected {val}, got {merged.get(sym)!r}",
                )


if __name__ == "__main__":
    unittest.main()
