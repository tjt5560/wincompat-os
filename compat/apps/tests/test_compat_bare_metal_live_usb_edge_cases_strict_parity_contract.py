#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict-parity contract for bare-metal Live USB compat edge cases.

Covers compat_system_check.py, live_compat_check.py, gpu_tiers.py, and
wayland_readiness.py under unfamiliar bare-metal Live USB conditions:
  - Hybrid iGPU + dGPU (e.g. NVIDIA nouveau dGPU listed before AMD/Intel Full iGPU)
  - Missing Vulkan / hardware DRI nodes and software-renderer fallback
  - Mount paths containing spaces and non-ASCII UTF-8 characters
  - Non-directory ancestor fail-closed refusal
  - Zero PII / username / hostname / MAC / IP / hardware-serial leakage in outputs
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
COMPAT_SYSCHK = REPO_ROOT / "compat" / "apps" / "compat_system_check.py"
LIVE_COMPAT = REPO_ROOT / "compat" / "launcher" / "live_compat_check.py"
GPU_TIERS = REPO_ROOT / "compat" / "apps" / "gpu_tiers.py"
WAYLAND_READINESS = REPO_ROOT / "compat" / "apps" / "wayland_readiness.py"
SELF_PATH = pathlib.Path(__file__).resolve()

FORBIDDEN_NET_IMPORTS = frozenset(
    {"urllib", "urllib3", "http", "requests", "socket", "ftplib", "smtplib", "aiohttp", "httpx"}
)


def _load_mod(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestCompatBareMetalLiveUsbEdgeCasesStrictParityContract(unittest.TestCase):
    def setUp(self) -> None:
        self.gpu_tiers = _load_mod("_bm_gpu_tiers", GPU_TIERS)
        self.syschk = _load_mod("_bm_compat_syschk", COMPAT_SYSCHK)
        self.live_compat = _load_mod("_bm_live_compat", LIVE_COMPAT)
        self.wayland = _load_mod("_bm_wayland", WAYLAND_READINESS)

    def test_hybrid_igpu_dgpu_prefers_non_nouveau_full_gpu(self) -> None:
        # NVIDIA nouveau dGPU appears FIRST, AMD Full iGPU appears SECOND.
        hybrid_doc = {
            "schema_version": 1,
            "gpus": {
                "best_tier": "Full",
                "devices": [
                    {
                        "pci_slot": "0000:01:00.0",
                        "vendor": "0x10de",
                        "device": "0x25a0",
                        "tier": "Full",
                        "driver_active": "nouveau",
                        "driver_default": "nouveau",
                        "optional_package": "nvidia-driver",
                        "serial": "SN-HYBRID-SECRET-998877",
                    },
                    {
                        "pci_slot": "0000:05:00.0",
                        "vendor": "0x1002",
                        "device": "0x15bf",
                        "tier": "Full",
                        "driver_active": "amdgpu",
                        "driver_default": "amdgpu",
                        "optional_package": None,
                    },
                ],
            },
        }
        nouveau_only_doc = {
            "schema_version": 1,
            "gpus": {
                "best_tier": "Full",
                "devices": [
                    {
                        "pci_slot": "0000:01:00.0",
                        "vendor": "0x10de",
                        "device": "0x25a0",
                        "tier": "Full",
                        "driver_active": "nouveau",
                        "driver_default": "nouveau",
                        "optional_package": "nvidia-driver",
                    },
                ],
            },
        }
        with tempfile.TemporaryDirectory(prefix="wcos-bm-hybrid-") as td:
            hyb_p = pathlib.Path(td) / "hybrid.json"
            hyb_p.write_text(json.dumps(hybrid_doc), encoding="utf-8")
            nouv_p = pathlib.Path(td) / "nouveau.json"
            nouv_p.write_text(json.dumps(nouveau_only_doc), encoding="utf-8")

            gt_hyb = self.gpu_tiers.read_hwcheck_report(hyb_p)
            self.assertEqual(gt_hyb["best_tier"], "Full")
            self.assertEqual(gt_hyb["active_driver"], "amdgpu")
            self.assertIsNone(gt_hyb["optional_package"])
            self.assertTrue(gt_hyb["hybrid_gpu"])
            self.assertEqual(gt_hyb["gpu_count"], 2)

            cls_hyb = self.gpu_tiers.classify_app_for_gpu_tier(
                {"min_gpu_tier": "Full"},
                gt_hyb["best_tier"],
                active_driver=gt_hyb["active_driver"],
                optional_package=gt_hyb["optional_package"],
            )
            self.assertTrue(cls_hyb["compatible"])
            self.assertEqual(cls_hyb["effective_backend"], "dxvk")
            self.assertFalse(cls_hyb["fallback_active"])

            d3d_hyb_p = pathlib.Path(td) / "d3d_hybrid.json"
            d3d_hyb_p.write_text(
                json.dumps(
                    {
                        "tier": "Full",
                        "gpus": [
                            {"vendor": "0x10de", "tier": "Full", "driver": "nouveau", "serial": "SN-HYBRID-SECRET-998877"},
                            {"vendor": "0x1002", "tier": "Full", "driver": "amdgpu"},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            d3d_nouv_p = pathlib.Path(td) / "d3d_nouveau.json"
            d3d_nouv_p.write_text(
                json.dumps(
                    {
                        "tier": "Full",
                        "gpus": [{"vendor": "0x10de", "tier": "Full", "driver": "nouveau"}],
                    }
                ),
                encoding="utf-8",
            )
            sc_hyb = self.syschk._check_gpu_tier(hwcheck_report=str(d3d_hyb_p))
            self.assertEqual(sc_hyb["status"], "pass")
            self.assertEqual(sc_hyb["details"]["recommended_backend"], "dxvk")
            self.assertFalse(sc_hyb["details"]["nouveau_only"])
            self.assertTrue(sc_hyb["details"]["hybrid_gpu"])
            self.assertEqual(sc_hyb["details"]["gpu_count"], 2)
            # Hardware serial from raw hwcheck must never leak into output
            self.assertNotIn("SN-HYBRID-SECRET-998877", json.dumps(sc_hyb))

            sc_nouv = self.syschk._check_gpu_tier(hwcheck_report=str(d3d_nouv_p))
            self.assertEqual(sc_nouv["status"], "warn")
            self.assertEqual(sc_nouv["details"]["recommended_backend"], "wined3d")
            self.assertTrue(sc_nouv["details"]["nouveau_only"])
            self.assertFalse(sc_nouv["details"]["hybrid_gpu"])

    def test_missing_vulkan_dri_and_software_fallback(self) -> None:
        unsupported_doc = {
            "schema_version": 1,
            "gpus": {"best_tier": "Unsupported", "devices": []},
        }
        with tempfile.TemporaryDirectory(prefix="wcos-bm-sw-") as td:
            root = pathlib.Path(td)
            unsup_p = root / "unsupported.json"
            unsup_p.write_text(json.dumps(unsupported_doc), encoding="utf-8")

            gt = self.gpu_tiers.read_hwcheck_report(unsup_p)
            self.assertEqual(gt["best_tier"], "Unsupported")
            self.assertFalse(gt["hybrid_gpu"])
            self.assertEqual(gt["gpu_count"], 0)
            cls = self.gpu_tiers.classify_app_for_gpu_tier({"min_gpu_tier": "Desktop-only"}, gt["best_tier"])
            self.assertEqual(cls["effective_backend"], "software")
            self.assertTrue(cls["fallback_active"])

            d3d_unsup_p = root / "d3d_unsupported.json"
            d3d_unsup_p.write_text(json.dumps({"tier": "Unsupported", "gpus": []}), encoding="utf-8")
            sc = self.syschk._check_gpu_tier(hwcheck_report=str(d3d_unsup_p))
            self.assertEqual(sc["status"], "warn")
            self.assertEqual(sc["details"]["recommended_backend"], "wined3d-sw")

            # Synthetic rootfs with software DRI (kms_swrast_dri.so) & software Vulkan (lvp_icd),
            # but zero hardware DRI/Vulkan nodes.
            rootfs = root / "rootfs-sw"
            (rootfs / "usr/lib/x86_64-linux-gnu/dri").mkdir(parents=True)
            (rootfs / "usr/lib/x86_64-linux-gnu/dri/kms_swrast_dri.so").write_bytes(b"")
            (rootfs / "usr/share/vulkan/icd.d").mkdir(parents=True)
            (rootfs / "usr/share/vulkan/icd.d/lvp_icd.x86_64.json").write_text("{}", encoding="utf-8")

            wr = self.wayland.audit_rootfs(rootfs)
            self.assertIn("bare_metal_fallback", wr)
            self.assertTrue(wr["bare_metal_fallback"]["software_dri_amd64"])
            self.assertTrue(wr["bare_metal_fallback"]["software_vulkan_icd"])
            self.assertEqual(wr["bare_metal_fallback"]["hardware_vulkan_icd_count"], 0)
            self.assertFalse(wr["ready_for_wayland_p0"])

    def test_mount_paths_with_spaces_non_ascii_and_non_dir_ancestor_refusal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-bm-paths-") as td:
            spaced = pathlib.Path(td) / "WCOS Live USB — Vérification 1"
            spaced.mkdir(parents=True)

            # 1. gpu_tiers on spaced non-ASCII mount path
            hw = spaced / "hwcheck report.json"
            hw.write_text(
                json.dumps({"gpus": {"best_tier": "Desktop-only", "devices": [{"tier": "Desktop-only", "vendor": "0x8086", "driver_active": "i915"}]}}),
                encoding="utf-8",
            )
            gt = self.gpu_tiers.read_hwcheck_report(hw)
            self.assertEqual(gt["best_tier"], "Desktop-only")

            # 2. compat_system_check --out into spaced non-ASCII mount path
            d3d_hw = spaced / "d3d hwcheck report.json"
            d3d_hw.write_text(json.dumps({"tier": "Desktop-only", "gpus": [{"vendor": "0x8086", "tier": "Desktop-only", "driver": "i915"}]}), encoding="utf-8")
            out_json = spaced / "compat system check.json"
            rc = self.syschk.main(["--json", "--hwcheck-report", str(d3d_hw), "--out", str(out_json)])
            self.assertIn(rc, (0, 1))
            self.assertTrue(out_json.is_file())
            self.assertEqual(stat.S_IMODE(os.lstat(out_json).st_mode), 0o600)

            # 3. live_compat_check on spaced non-ASCII work dir + binfmt conf
            binfmt_copy = spaced / "wcos-wine.binfmt.conf"
            binfmt_copy.write_text(
                (REPO_ROOT / "kernel/systemd-image/wine/wcos-wine.binfmt.conf").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            self.assertTrue(self.live_compat.verify_binfmt_config(binfmt_copy)["ok"])
            self.assertTrue(self.live_compat.verify_offline_firstboot_fixture(spaced / "fb")["ok"])

            # 4. wayland_readiness on spaced non-ASCII rootfs directory
            wr = self.wayland.audit_rootfs(spaced)
            self.assertEqual(wr["target_kind"], "directory")

            # 5. Non-directory ancestor refusal across all 4 modules
            reg = spaced / "not_a_dir.txt"
            reg.write_text("x", encoding="utf-8")
            bad = reg / "child.json"
            with self.assertRaises(ValueError):
                self.gpu_tiers.read_hwcheck_report(bad)
            with self.assertRaises(ValueError):
                self.syschk._assert_safe_path(bad, "bad")
            with self.assertRaises(ValueError):
                self.live_compat._check_safe_path_boundary(bad, "bad")
            with self.assertRaises(ValueError):
                self.wayland._assert_safe_host_path(bad, "bad")

    def test_pii_redaction_and_zero_leakage(self) -> None:
        self.assertEqual(
            self.syschk._redact_path("/home/alice/Desktop/report.json"),
            "~/Desktop/report.json",
        )
        self.assertEqual(
            self.syschk._redact_path("/run/media/alice/WCOS USB/report.json"),
            "/run/media/<user>/WCOS USB/report.json",
        )
        self.assertEqual(
            self.syschk._redact_path("/media/alice/WCOS USB/report.json"),
            "/media/<user>/WCOS USB/report.json",
        )
        res = self.live_compat.run_all_checks()
        self.assertTrue(res["ok"], f"live_compat_check failed: {res['errors']}")
        blob = json.dumps(res)
        self.assertNotIn("/home/", blob)
        self.assertNotIn("/run/media/", blob)
        self.assertNotIn("C:\\Users\\", blob)

    def test_self_spdx_and_zero_network_ast(self) -> None:
        src = SELF_PATH.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src.splitlines()[:5] and "\n".join(src.splitlines()[:5]))
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)


if __name__ == "__main__":
    unittest.main()
