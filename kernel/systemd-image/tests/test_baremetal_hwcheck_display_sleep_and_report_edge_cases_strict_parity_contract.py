#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract test for bare-metal hybrid GPU, display, sleep, and zero-PII hw-report edge cases."""

from __future__ import annotations

import ast
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
HWCHECK_PATH = REPO / "kernel/systemd-image/wcos-hwcheck.py"
HWREPORT_PATH = REPO / "kernel/systemd-image/wcos_hw_report.py"
DISPLAY_PATH = REPO / "kernel/systemd-image/wcos_display_caps.py"
SLEEP_PATH = REPO / "kernel/systemd-image/wcos_sleep_check.py"


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestBaremetalHwcheckDisplaySleepAndReportEdgeCases(unittest.TestCase):
    def test_zero_network_imports_and_spdx(self) -> None:
        for p in (Path(__file__), HWCHECK_PATH, HWREPORT_PATH, DISPLAY_PATH, SLEEP_PATH):
            src = p.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src, f"missing SPDX in {p}")
            tree = ast.parse(src, filename=str(p))
            forbidden = {"urllib", "urllib.request", "http", "http.client", "socket", "requests", "httpx"}
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name, forbidden)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module, forbidden)

    def test_hybrid_igpu_dgpu_card_ordering_simpledrm_and_unknown_pci(self) -> None:
        hwcheck = _load(HWCHECK_PATH, "wcos_hwcheck_bm_test")
        with tempfile.TemporaryDirectory() as td:
            sysfs = Path(td)
            pci = sysfs / "bus/pci/devices"
            drm = sysfs / "class/drm"
            pci.mkdir(parents=True)
            drm.mkdir(parents=True)

            # Hybrid Intel iGPU + AMD dGPU + unknown unclaimed vendor
            for slot, ven, dev, drv in (
                ("0000:00:02.0", "0x8086", "0x9a49", "i915"),
                ("0000:01:00.0", "0x1002", "0x73df", "amdgpu"),
                ("0000:02:00.0", "0xdead", "0xbeef", None),
            ):
                d = pci / slot
                d.mkdir()
                (d / "class").write_text("0x030000\n", encoding="utf-8")
                (d / "vendor").write_text(f"{ven}\n", encoding="utf-8")
                (d / "device").write_text(f"{dev}\n", encoding="utf-8")
                if drv:
                    (d / "uevent").write_text(f"DRIVER={drv}\n", encoding="utf-8")

            # Verify numeric DRM card ordering (card0, card1, card2, card10) and missing render nodes -> simpledrm_fallback
            for name in ("card10", "card2", "card0", "card1"):
                (drm / name).mkdir()

            res = hwcheck.inspect_gpus(sysfs)
            self.assertEqual(res["drm_cards"], ["card0", "card1", "card2", "card10"])
            self.assertEqual(res["render_nodes"], [])
            self.assertTrue(res["hybrid_gpu"])
            self.assertTrue(res["simpledrm_fallback"])
            unknown = [g for g in res["devices"] if g["vendor_id"] == "0xdead"][0]
            self.assertEqual(unknown["driver_default"], "simpledrm")
            self.assertIsNone(unknown["bound_driver"])

            # Add render nodes -> simpledrm_fallback becomes False
            (drm / "renderD129").mkdir()
            (drm / "renderD128").mkdir()
            res2 = hwcheck.inspect_gpus(sysfs)
            self.assertEqual(res2["render_nodes"], ["renderD128", "renderD129"])
            self.assertFalse(res2["simpledrm_fallback"])

    def test_display_caps_hybrid_multi_card_and_virtual_simpledrm_fallback(self) -> None:
        disp = _load(DISPLAY_PATH, "wcos_display_caps_bm_test")
        with tempfile.TemporaryDirectory() as td:
            drm = Path(td)
            # Hybrid laptop eDP on card0 + external DP on card1 + disconnected HDMI + virtual simpledrm output
            c0 = drm / "card0-eDP-1"
            c0.mkdir()
            (c0 / "status").write_text("connected\n", encoding="utf-8")
            (c0 / "modes").write_text("1920x1080\n1280x720\n", encoding="utf-8")
            (c0 / "vrr_capable").write_text("1\n", encoding="utf-8")
            (c0 / "max_bpc").write_text("8\n", encoding="utf-8")

            c1 = drm / "card1-DP-1"
            c1.mkdir()
            (c1 / "status").write_text("connected\n", encoding="utf-8")
            (c1 / "modes").write_text("2560x1440\n", encoding="utf-8")
            (c1 / "vrr_capable").write_text("0\n", encoding="utf-8")
            (c1 / "max_bpc").write_text("10\n", encoding="utf-8")
            (c1 / "hdr_output_metadata").write_text("supported\n", encoding="utf-8")

            disc = drm / "card1-HDMI-A-1"
            disc.mkdir()
            (disc / "status").write_text("disconnected\n", encoding="utf-8")

            virt = drm / "card0-Virtual-1"
            virt.mkdir()
            (virt / "status").write_text("connected\n", encoding="utf-8")
            (virt / "modes").write_text("1280x800\n", encoding="utf-8")
            (virt / "vrr_capable").write_text("1\n", encoding="utf-8")

            caps = disp.probe_displays(drm)
            self.assertEqual(caps["safe_default"], "sdr-fixed")
            self.assertEqual(caps["connected_count"], 3)
            by_conn = {o["connector"]: o for o in caps["outputs"]}
            self.assertNotIn("card1-HDMI-A-1", by_conn)
            self.assertTrue(by_conn["card0-eDP-1"]["vrr_capable"])
            self.assertTrue(by_conn["card1-DP-1"]["hdr_capable"])
            self.assertEqual(by_conn["card1-DP-1"]["recommended_hdr"], "off")
            self.assertTrue(by_conn["card0-Virtual-1"]["virtual_display"])
            self.assertFalse(by_conn["card0-Virtual-1"]["vrr_capable"])
            self.assertEqual(by_conn["card0-Virtual-1"]["fallback_reason"], "virtual-or-basic-display")

    def test_sleep_check_desktop_no_battery_s0ix_laptop_and_missing_mem_sleep(self) -> None:
        sleep = _load(SLEEP_PATH, "wcos_sleep_check_bm_test")
        # 1. Desktop PC with NO /sys/class/power_supply and missing /sys/power/mem_sleep (freeze-only)
        with tempfile.TemporaryDirectory() as td:
            sysfs = Path(td)
            (sysfs / "power").mkdir(parents=True)
            (sysfs / "power/state").write_text("freeze\n", encoding="utf-8")
            (sysfs / "firmware/acpi").mkdir(parents=True)
            (sysfs / "firmware/acpi/pm_profile").write_text("1\n", encoding="utf-8")

            res = sleep.probe_sleep_readiness(sysfs)
            self.assertFalse(res["has_battery"])
            self.assertEqual(res["pm_profile"], "desktop")
            self.assertEqual(res["mem_sleep_modes"], [])
            self.assertEqual(res["recommended_mode"], "freeze")
            self.assertEqual(res["status"], "degraded")

        # 2. Laptop with Battery + s2idle-only + no S0ix residency counter
        with tempfile.TemporaryDirectory() as td:
            sysfs = Path(td)
            (sysfs / "power").mkdir(parents=True)
            (sysfs / "power/state").write_text("freeze mem\n", encoding="utf-8")
            (sysfs / "power/mem_sleep").write_text("[s2idle]\n", encoding="utf-8")
            (sysfs / "firmware/acpi").mkdir(parents=True)
            (sysfs / "firmware/acpi/pm_profile").write_text("2\n", encoding="utf-8")
            (sysfs / "class/power_supply/BAT0").mkdir(parents=True)
            (sysfs / "class/power_supply/BAT0/type").write_text("Battery\n", encoding="utf-8")

            res = sleep.probe_sleep_readiness(sysfs)
            self.assertTrue(res["has_battery"])
            self.assertEqual(res["pm_profile"], "mobile")
            self.assertEqual(res["recommended_mode"], "s2idle")
            self.assertEqual(res["active_mem_sleep"], "s2idle")
            self.assertEqual(res["status"], "ready")
            self.assertTrue(any("s2idle" in w for w in res["warnings"]))

    def test_hw_report_zero_pii_scrubbing_for_serials_uuids_macs_hostnames_and_media_paths(self) -> None:
        hwr = _load(HWREPORT_PATH, "wcos_hw_report_bm_test")
        sample = {
            "dmi": {
                "product_serial": "SN-99887766",
                "board_uuid": "123e4567-e89b-12d3-a456-426614174000",
                "product_uuid": "98765432-e89b-12d3-a456-426614174999",
                "hostname": "unfamiliar-laptop-01",
                "mac_address": "aa:bb:cc:dd:ee:ff",
            },
            "notes": (
                "Host unfamiliar-laptop-01 MAC aa:bb:cc:dd:ee:ff "
                "UUID 123e4567-e89b-12d3-a456-426614174000 "
                "serial=SN-99887766 mounted at /run/media/tester42/WCOS-USB"
            ),
        }
        scrubbed = hwr.scrub_value(sample, extra_tokens=("unfamiliar-laptop-01", "tester42"))
        dumped = json.dumps(scrubbed, sort_keys=True)
        for secret in (
            "SN-99887766",
            "123e4567-e89b-12d3-a456-426614174000",
            "98765432-e89b-12d3-a456-426614174999",
            "unfamiliar-laptop-01",
            "aa:bb:cc:dd:ee:ff",
            "tester42",
        ):
            self.assertNotIn(secret, dumped, f"PII leaked in scrubbed report: {secret}")


if __name__ == "__main__":
    unittest.main()
