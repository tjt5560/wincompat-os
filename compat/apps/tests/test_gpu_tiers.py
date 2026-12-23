#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host unit tests for GPU-tier Compatibility Center metadata & wcos-hwcheck alignment."""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
GPU_TIERS_PATH = ROOT / "compat/apps/gpu_tiers.py"
HWCHECK_PATH = ROOT / "kernel/systemd-image/wcos-hwcheck.py"


def _load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


gt = _load_module("wcos_gpu_tiers_test", GPU_TIERS_PATH)
hw = _load_module("wcos_hwcheck_test", HWCHECK_PATH)


class GpuTierAlignmentTests(unittest.TestCase):
    def test_matches_wcos_hwcheck_tier_rank_exactly(self):
        self.assertEqual(
            {t["tier"]: t["rank"] for t in gt.GPU_TIERS},
            hw.TIER_RANK,
        )
        # Catalog must be ordered from highest rank to lowest.
        ranks = [t["rank"] for t in gt.gpu_tiers_catalog()]
        self.assertEqual(ranks, sorted(ranks, reverse=True))

    def test_every_wcos_hwcheck_pci_classification_maps_to_known_tier(self):
        samples = [
            (0x1AF4, 0x1050, "virtio-pci", "virtual-kms"),
            (0x1234, 0x1111, "bochs-drm", "virtual-basic"),
            (0x8086, 0x56A0, "xe", "Full"),          # Intel Arc
            (0x8086, 0x9A49, "i915", "Full"),        # Intel Xe-LP
            (0x1002, 0x15BF, "amdgpu", "Full"),      # AMD Ryzen RDNA3 APU (9abd9d2)
            (0x1002, 0x67DF, "amdgpu", "Full"),      # AMD Polaris
            (0x1002, 0x6500, "radeon", "Desktop-only"),  # Pre-GCN AMD
            (0x10DE, 0x2684, "nouveau", "Full"),     # NVIDIA RTX 4090 (Turing+)
            (0x10DE, 0x1B80, "nouveau", "Full"),     # NVIDIA GTX 1080 (Pascal)
            (0x10DE, 0x1180, "nouveau", "Desktop-only"),  # NVIDIA Kepler
            (0x10DE, 0x0640, "nouveau", "Desktop-only"),  # NVIDIA Tesla
            (0x10DE, 0x0040, "nouveau", "Desktop-only"),  # Unclassified NVIDIA
            (0x9999, 0x0001, None, "Unsupported"),
        ]
        for ven, dev, drv, expected_tier in samples:
            classified = hw.classify_pci_gpu(ven, dev, drv)
            self.assertEqual(classified["tier"], expected_tier)
            info = gt.tier_info(classified["tier"])
            self.assertEqual(info["tier"], expected_tier)
            self.assertTrue(info["fallback_note"])

    def test_unknown_or_corrupt_tier_fails_closed_to_unsupported(self):
        for bad in (None, "", "Ultra", 42, ["Full"]):
            info = gt.tier_info(bad)
            self.assertEqual(info["tier"], "Unsupported")
            self.assertFalse(info["vulkan_dxvk"])
            self.assertEqual(info["d3d_backend"], "software")


class AppGpuMetadataTests(unittest.TestCase):
    def test_defaults_by_app_kind(self):
        console = gt.gpu_metadata_for_app({"id": "c1", "kind": "console"})
        self.assertEqual(console, {"min_gpu_tier": "none", "d3d_backend": "none", "gpu_fallback_note": ""})

        installer = gt.gpu_metadata_for_app({"id": "i1", "kind": "installer"})
        self.assertEqual(installer, {"min_gpu_tier": "none", "d3d_backend": "none", "gpu_fallback_note": ""})

        gui = gt.gpu_metadata_for_app({"id": "g1", "kind": "gui"})
        self.assertEqual(gui["min_gpu_tier"], "Desktop-only")
        self.assertEqual(gui["d3d_backend"], "wined3d")
        self.assertIn("WineD3D", gui["gpu_fallback_note"])

    def test_explicit_full_dxvk_app_and_invalid_values_refused(self):
        dxvk = gt.gpu_metadata_for_app({"id": "game1", "kind": "gui", "gpu_tier": "Full"})
        self.assertEqual(dxvk["min_gpu_tier"], "Full")
        self.assertEqual(dxvk["d3d_backend"], "dxvk")
        self.assertIn("DXVK", dxvk["gpu_fallback_note"])
        self.assertIn("WineD3D", dxvk["gpu_fallback_note"])

        for bad in (
            {"id": "b1", "kind": "gui", "gpu_tier": "Turbo"},
            {"id": "b2", "kind": "gui", "d3d_backend": "metal"},
            {"id": "b3", "kind": "console", "gpu_tier": "none", "d3d_backend": "wined3d"},
            {"id": "b4", "kind": "gui", "gpu_tier": "Desktop-only", "d3d_backend": "dxvk"},
            {"id": "b5", "kind": "gui", "gpu_fallback_note": "bad\x00note"},
        ):
            with self.assertRaises(ValueError):
                gt.gpu_metadata_for_app(bad)

    def test_classify_app_for_gpu_tier_matrix(self):
        dxvk_meta = gt.gpu_metadata_for_app({"id": "d3d", "kind": "gui", "gpu_tier": "Full"})
        gui_meta = gt.gpu_metadata_for_app({"id": "npp", "kind": "gui"})
        cli_meta = gt.gpu_metadata_for_app({"id": "7zr", "kind": "console"})

        # Console works even on Unsupported
        r = gt.classify_app_for_gpu_tier(cli_meta, "Unsupported")
        self.assertTrue(r["compatible"])
        self.assertEqual(r["effective_backend"], "none")
        self.assertFalse(r["fallback_active"])

        # 2D GUI runs normally on Full, virtual-kms, Desktop-only; software fallback on Unsupported
        for t in ("Full", "virtual-kms", "Desktop-only"):
            r = gt.classify_app_for_gpu_tier(gui_meta, t)
            self.assertTrue(r["compatible"])
            self.assertEqual(r["effective_backend"], "wined3d")
            self.assertFalse(r["fallback_active"])
        r = gt.classify_app_for_gpu_tier(gui_meta, "Unsupported")
        self.assertFalse(r["compatible"])
        self.assertEqual(r["effective_backend"], "software")
        self.assertTrue(r["fallback_active"])

        # DXVK app on Full AMD/Intel -> dxvk, no fallback
        r = gt.classify_app_for_gpu_tier(dxvk_meta, "Full", active_driver="amdgpu")
        self.assertTrue(r["compatible"])
        self.assertEqual(r["effective_backend"], "dxvk")
        self.assertFalse(r["fallback_active"])

        # DXVK app on Full NVIDIA still on nouveau -> WineD3D fallback naming optional package
        r = gt.classify_app_for_gpu_tier(
            dxvk_meta, "Full", active_driver="nouveau", optional_package="nvidia-open-wcos"
        )
        self.assertTrue(r["compatible"])
        self.assertEqual(r["effective_backend"], "wined3d")
        self.assertTrue(r["fallback_active"])
        self.assertIn("nvidia-open-wcos", r["user_note"])

        # DXVK app on Desktop-only -> WineD3D fallback active
        r = gt.classify_app_for_gpu_tier(dxvk_meta, "Desktop-only", active_driver="radeon")
        self.assertTrue(r["compatible"])
        self.assertEqual(r["effective_backend"], "wined3d")
        self.assertTrue(r["fallback_active"])
        self.assertIn("WineD3D", r["user_note"])

        # DXVK app on Unsupported / unknown -> incompatible software fallback
        r = gt.classify_app_for_gpu_tier(dxvk_meta, "bogus-tier")
        self.assertFalse(r["compatible"])
        self.assertEqual(r["detected_tier"], "Unsupported")
        self.assertEqual(r["effective_backend"], "software")
        self.assertTrue(r["fallback_active"])


class HwcheckReportReaderTests(unittest.TestCase):
    def test_reads_valid_hwcheck_json(self):
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "wcos-hwcheck.json"
            p.write_text(
                json.dumps({
                    "gpus": {
                        "best_tier": "Full",
                        "devices": [
                            {
                                "tier": "Full",
                                "driver_default": "nouveau",
                                "driver_active": "nouveau",
                                "optional_package": "nvidia-open-wcos",
                            }
                        ],
                    }
                }),
                encoding="utf-8",
            )
            parsed = gt.read_hwcheck_report(p)
            self.assertEqual(parsed["best_tier"], "Full")
            self.assertEqual(parsed["active_driver"], "nouveau")
            self.assertEqual(parsed["optional_package"], "nvidia-open-wcos")

    def test_refuses_symlink_fifo_dir_oversized_and_corrupt_json(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            real = td_path / "real.json"
            real.write_text('{"gpus": {"best_tier": "Full", "devices": []}}', encoding="utf-8")

            link = td_path / "link.json"
            link.symlink_to(real)
            with self.assertRaises(OSError):
                gt.read_hwcheck_report(link)

            fifo = td_path / "pipe.json"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                gt.read_hwcheck_report(fifo)

            with self.assertRaises(ValueError):
                gt.read_hwcheck_report(td_path)

            big = td_path / "big.json"
            big.write_bytes(b" " * 2048)
            with self.assertRaises(ValueError):
                gt.read_hwcheck_report(big, max_bytes=1024)

            bad = td_path / "bad.json"
            bad.write_text("{not json", encoding="utf-8")
            with self.assertRaises(ValueError):
                gt.read_hwcheck_report(bad)

            missing_gpus = td_path / "nogpu.json"
            missing_gpus.write_text('{"cpu": {}}', encoding="utf-8")
            with self.assertRaises(ValueError):
                gt.read_hwcheck_report(missing_gpus)


if __name__ == "__main__":
    unittest.main()
