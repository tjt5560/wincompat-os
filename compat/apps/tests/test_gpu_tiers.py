#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host unit tests for GPU-tier Compatibility Center metadata & wcos-hwcheck alignment."""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import contextlib
import io
import tempfile
import tomllib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
GPU_TIERS_PATH = ROOT / "compat/apps/gpu_tiers.py"
HWCHECK_PATH = ROOT / "kernel/systemd-image/wcos-hwcheck.py"
DESKTOP_META_PATH = ROOT / "compat/apps/desktop_metadata.py"
GEN_CENTER_PATH = ROOT / "compat/apps/gen_compat_center.py"
CORPUS_TOML_PATH = ROOT / "compat/apps/corpus.toml"
COMPAT_CENTER_JSON_PATH = ROOT / "compat/apps/compat_center.json"
COMPAT_STATUS_MD_PATH = ROOT / "docs/compat/COMPATIBILITY_STATUS.md"


def _load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


gt = _load_module("wcos_gpu_tiers_test", GPU_TIERS_PATH)
hw = _load_module("wcos_hwcheck_test", HWCHECK_PATH)
dm = _load_module("wcos_desktop_meta_test", DESKTOP_META_PATH)
gc = _load_module("wcos_gen_compat_center_test", GEN_CENTER_PATH)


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



class CorpusConsistencyAndStalenessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.corpus = tomllib.loads(CORPUS_TOML_PATH.read_text(encoding="utf-8"))
        cls.cc_text = COMPAT_CENTER_JSON_PATH.read_text(encoding="utf-8")
        cls.cc_doc = json.loads(cls.cc_text)
        cls.status_md = COMPAT_STATUS_MD_PATH.read_text(encoding="utf-8")

    def test_committed_compat_center_json_and_md_are_not_stale(self):
        # Regenerated outputs must match committed files byte-for-byte.
        fresh_json = gc.desktop_data(self.corpus)
        self.assertEqual(self.cc_text, fresh_json)
        fresh_md = gc.generate(self.corpus, COMPAT_STATUS_MD_PATH)
        self.assertEqual(self.status_md, fresh_md)

        buf_out, buf_err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
            rc = gc.main(["--check"])
        self.assertEqual(rc, 0, f"gen_compat_center --check failed: {buf_out.getvalue()} {buf_err.getvalue()}")

        # Any drift in compat_center.json must fail --check fail-closed (exit 1).
        with tempfile.TemporaryDirectory(prefix="wcos-cc-stale-") as td:
            drifted = json.loads(self.cc_text)
            drifted["apps"][0]["d3d_backend"] = "dxvk"
            drifted_path = pathlib.Path(td) / "compat_center.json"
            drifted_path.write_text(json.dumps(drifted, indent=1) + "\n", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc_bad = gc.main(["--check", "--data", str(drifted_path)])
            self.assertEqual(rc_bad, 1)

    def test_all_24_pinned_apps_match_gpu_tiers_and_desktop_metadata_end_to_end(self):
        corpus_apps = {e["id"]: e for sec in ("app", "bundle") for e in self.corpus.get(sec, [])}
        cc_apps = {a["id"]: a for a in self.cc_doc.get("apps", [])}
        self.assertEqual(len(corpus_apps), 24)
        self.assertEqual(set(corpus_apps.keys()), set(cc_apps.keys()))

        # Top-level gpu_tiers catalog must match gpu_tiers.py and wcos-hwcheck.py.
        self.assertEqual(self.cc_doc.get("gpu_tiers"), gt.gpu_tiers_catalog())
        audit = dm.audit_corpus_metadata(COMPAT_CENTER_JSON_PATH)
        self.assertTrue(audit["ok"], audit["problems"])
        self.assertEqual(audit["apps_checked"], 24)
        self.assertEqual(audit["gpu_tiers_checked"], len(hw.TIER_RANK))

        for aid, corpus_entry in corpus_apps.items():
            cc_app = cc_apps[aid]
            expected_gpu = gt.gpu_metadata_for_app(corpus_entry)
            dm_gpu = dm.gpu_metadata_for_desktop_app(cc_app)
            self.assertEqual(
                {
                    "min_gpu_tier": cc_app["min_gpu_tier"],
                    "d3d_backend": cc_app["d3d_backend"],
                    "gpu_fallback_note": cc_app["gpu_fallback_note"],
                },
                expected_gpu,
                f"{aid}: compat_center.json drifted from gpu_tiers.py",
            )
            self.assertEqual(dm_gpu, expected_gpu, f"{aid}: desktop_metadata drifted from gpu_tiers.py")

            hints = dm.window_hints_for_app(cc_app)
            self.assertEqual(hints["startup_wm_class"], cc_app["startup_wm_class"])
            self.assertEqual(hints["min_gpu_tier"], expected_gpu["min_gpu_tier"])
            self.assertEqual(hints["d3d_backend"], expected_gpu["d3d_backend"])
            self.assertEqual(hints["gpu_fallback_note"], expected_gpu["gpu_fallback_note"])

            rendered = dm.render_desktop_entry(cc_app, f"/opt/wcos/apps/{aid}/{cc_app['exe']}")
            self.assertEqual(dm.validate_desktop_entry(rendered, cc_apps), [], f"{aid}: invalid desktop entry")
            if expected_gpu["min_gpu_tier"] != "none":
                self.assertIn(f"X-WCOS-Min-GPU-Tier={expected_gpu['min_gpu_tier']}", rendered)
                self.assertIn(f"X-WCOS-D3D-Backend={expected_gpu['d3d_backend']}", rendered)
            else:
                self.assertNotIn("X-WCOS-Min-GPU-Tier=", rendered)
                self.assertNotIn("X-WCOS-D3D-Backend=", rendered)

            for host_tier in hw.TIER_RANK:
                verdict = gt.classify_app_for_gpu_tier(cc_app, host_tier)
                self.assertIsInstance(verdict["compatible"], bool)
                self.assertIsInstance(verdict["fallback_active"], bool)
                self.assertIn(verdict["effective_backend"], set(gt.VALID_D3D_BACKENDS) | {"software"})

    def test_explicit_full_dxvk_corpus_entry_roundtrips_and_invalid_fails_closed(self):
        synthetic = {
            "app": [
                {
                    "id": "demo-d3d11-1.0",
                    "name": "Demo D3D11",
                    "version": "1.0",
                    "kind": "gui",
                    "arch": "x64",
                    "category": "Graphics",
                    "license": "MIT",
                    "exe": "demo.exe",
                    "gpu_tier": "Full",
                    "status": "tested",
                }
            ]
        }
        raw = gc.desktop_data(synthetic)
        parsed = json.loads(raw)
        self.assertEqual(len(parsed["apps"]), 1)
        app = parsed["apps"][0]
        self.assertEqual(app["min_gpu_tier"], "Full")
        self.assertEqual(app["d3d_backend"], "dxvk")
        self.assertIn("DXVK", app["gpu_fallback_note"])

        with tempfile.TemporaryDirectory(prefix="wcos-dxvk-cc-") as td:
            cc_path = pathlib.Path(td) / "compat_center.json"
            cc_path.write_text(raw, encoding="utf-8")
            rep = dm.audit_corpus_metadata(cc_path)
            self.assertTrue(rep["ok"], rep["problems"])
            self.assertEqual(rep["gpu_tier_counts"], {"Full": 1})

        rendered = dm.render_desktop_entry(app, "/opt/wcos/apps/demo-d3d11-1.0/demo.exe")
        self.assertIn("X-WCOS-Min-GPU-Tier=Full", rendered)
        self.assertIn("X-WCOS-D3D-Backend=dxvk", rendered)
        self.assertEqual(dm.validate_desktop_entry(rendered, {app["id"]: app}), [])

        # Invalid gpu_tier in corpus must fail closed in gen_compat_center.desktop_data.
        bad_corpus = {"app": [{**synthetic["app"][0], "gpu_tier": "Turbo"}]}
        with self.assertRaises(ValueError):
            gc.desktop_data(bad_corpus)

    def test_drift_modes_in_compat_center_json_fail_closed_in_desktop_metadata_audit(self):
        mutations = [
            ("unknown-tier", lambda d: d["apps"][0].__setitem__("min_gpu_tier", "Ultra")),
            ("unknown-backend", lambda d: d["apps"][0].__setitem__("d3d_backend", "metal")),
            ("dxvk-on-desktop-only", lambda d: (
                d["apps"][0].__setitem__("min_gpu_tier", "Desktop-only"),
                d["apps"][0].__setitem__("d3d_backend", "dxvk"),
            )),
            ("control-char-note", lambda d: d["apps"][0].__setitem__("gpu_fallback_note", "bad\x07note")),
            ("missing-catalog", lambda d: d.pop("gpu_tiers", None)),
            ("truncated-catalog", lambda d: d.__setitem__("gpu_tiers", d["gpu_tiers"][:2])),
        ]
        with tempfile.TemporaryDirectory(prefix="wcos-cc-drift-") as td:
            for label, mutate in mutations:
                doc = json.loads(self.cc_text)
                mutate(doc)
                p = pathlib.Path(td) / f"{label}.json"
                p.write_text(json.dumps(doc), encoding="utf-8")
                rep = dm.audit_corpus_metadata(p)
                self.assertFalse(rep["ok"], f"{label} should have failed closed")
                self.assertTrue(rep["problems"], f"{label} reported no problems")

if __name__ == "__main__":
    unittest.main()
