#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only parity tests for GPU-tier compatibility, Wine Wayland readiness,
and PE corpus coverage documentation vs live compat/ code and metadata.

Verifies:
  1. docs/compat/GPU_TIER_COMPATIBILITY.md <-> kernel/systemd-image/wcos-hwcheck.py,
     compat/apps/gpu_tiers.py, compat/apps/compat_center.json, and compat/launcher/wcos_d3d.py
     (5 canonical GPU tiers, fail-closed hwcheck reads, NVIDIA nouveau fallback,
     DXVK override isolation, and honest verification state).
  2. docs/compat/WINE_WAYLAND_READINESS.md <-> compat/apps/wayland_readiness.py
     and live launcher/desktop readiness files.
  3. docs/compat/PE_COVERAGE_REPORT.md <-> compat/apps/corpus.toml and
     compat/peloader/tools/corpus_coverage.py (all 25 corpus entries, zero parse
     errors, schema name, and zero broken relative Markdown links).
  4. Static AST zero-network import check across this test and live compat modules.

Fast, host-only, zero network, no QEMU.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import re
import tempfile
import tomllib
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]

GPU_DOC = REPO_ROOT / "docs/compat/GPU_TIER_COMPATIBILITY.md"
WAYLAND_DOC = REPO_ROOT / "docs/compat/WINE_WAYLAND_READINESS.md"
PE_DOC = REPO_ROOT / "docs/compat/PE_COVERAGE_REPORT.md"

HWCHECK_MOD = REPO_ROOT / "kernel/systemd-image/wcos-hwcheck.py"
GPU_TIERS_MOD = REPO_ROOT / "compat/apps/gpu_tiers.py"
WCOS_D3D_MOD = REPO_ROOT / "compat/launcher/wcos_d3d.py"
WAYLAND_MOD = REPO_ROOT / "compat/apps/wayland_readiness.py"
CORPUS_COV_MOD = REPO_ROOT / "compat/peloader/tools/corpus_coverage.py"

CORPUS_TOML = REPO_ROOT / "compat/apps/corpus.toml"
COMPAT_CENTER_JSON = REPO_ROOT / "compat/apps/compat_center.json"

FORBIDDEN_NET_MODULES = {
    "http",
    "urllib",
    "socket",
    "requests",
    "aiohttp",
    "httpx",
    "ftplib",
    "smtplib",
    "ssl",
    "xmlrpc",
    "websocket",
    "websockets",
}

_MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _imported_roots(py_path: Path) -> set[str]:
    tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])
    return roots


class GpuTierWaylandAndPeCoverageParityTests(unittest.TestCase):
    def test_gpu_tier_doc_matches_hwcheck_gpu_tiers_and_compat_center(self) -> None:
        """GPU_TIER_COMPATIBILITY.md matches wcos-hwcheck TIER_RANK, gpu_tiers.py, and compat_center.json."""
        doc = GPU_DOC.read_text(encoding="utf-8")
        hwcheck = _load_module("wcos_hwcheck_parity", HWCHECK_MOD)
        gt = _load_module("wcos_gpu_tiers_parity", GPU_TIERS_MOD)
        center = json.loads(COMPAT_CENTER_JSON.read_text(encoding="utf-8"))
        corpus = tomllib.loads(CORPUS_TOML.read_text(encoding="utf-8"))

        # Five canonical tiers match wcos-hwcheck.py TIER_RANK 1:1.
        expected_ranks = {
            "Full": 4,
            "virtual-kms": 3,
            "Desktop-only": 2,
            "virtual-basic": 1,
            "Unsupported": 0,
        }
        self.assertEqual(dict(hwcheck.TIER_RANK), expected_ranks)
        self.assertEqual({t["tier"]: t["rank"] for t in gt.GPU_TIERS}, expected_ranks)
        self.assertEqual(gt.MAX_HWCHECK_BYTES, 1024 * 1024)
        self.assertEqual(tuple(gt.VALID_APP_MIN_TIERS), ("none", "Desktop-only", "Full"))
        self.assertEqual(tuple(gt.VALID_D3D_BACKENDS), ("none", "wined3d", "dxvk"))

        # Every tier and rank appears in GPU_TIER_COMPATIBILITY.md.
        for tier_name, rank in expected_ranks.items():
            self.assertIn(f"**`{tier_name}`**", doc)
            self.assertIn(f"| {rank} |", doc)

        # Fail-closed unknown tier -> Unsupported.
        for bad in (None, "", "bogus-tier", 42):
            self.assertEqual(gt.tier_info(bad)["tier"], "Unsupported")
            self.assertEqual(gt.tier_info(bad)["d3d_backend"], "software")

        # compat_center.json embeds exact gpu_tiers catalog and honest per-app metadata.
        self.assertEqual(
            [(t["tier"], t["rank"], t["d3d_backend"], t["vulkan_dxvk"]) for t in center["gpu_tiers"]],
            [(t["tier"], t["rank"], t["d3d_backend"], t["vulkan_dxvk"]) for t in gt.GPU_TIERS],
        )
        apps = center["apps"]
        self.assertEqual(len(apps), len(corpus.get("app", [])) + len(corpus.get("bundle", [])))
        self.assertIn("All 24 pinned corpus apps", doc)
        self.assertIn("No app in `corpus.toml` claims a verified DXVK pass today", doc)
        for app in apps:
            self.assertIn(app["min_gpu_tier"], ("none", "Desktop-only"))
            self.assertIn(app["d3d_backend"], ("none", "wined3d"))
            if app["min_gpu_tier"] == "none":
                self.assertEqual(app["gpu_fallback_note"], "")

    def test_gpu_tier_doc_matches_wcos_d3d_fail_closed_selection_and_diagnostics(self) -> None:
        """GPU_TIER_COMPATIBILITY.md section 5 matches wcos_d3d.py fail-closed rules and diagnostics."""
        doc = GPU_DOC.read_text(encoding="utf-8")
        d3d = _load_module("wcos_d3d_parity", WCOS_D3D_MOD)

        self.assertEqual(d3d.DEFAULT_HWCHECK_PATH, "/run/wcos-hwcheck.json")
        self.assertEqual(d3d.MAX_REPORT_BYTES, 1024 * 1024)
        for env_var in ("WINEDLLOVERRIDES", "WCOS_D3D_BACKEND", "WCOS_GPU_TIER", "WCOS_HWCHECK_PATH"):
            self.assertIn(env_var, d3d.D3D_ENV_VARS)
            self.assertIn(f"`{env_var}`", doc)

        expected_reasons = (
            "not_required",
            "dxvk_active",
            "wined3d_default",
            "tier_below_dxvk",
            "nouveau_fallback",
            "tier_software_fallback",
            "hwcheck_unavailable",
        )
        self.assertEqual(tuple(d3d.VALID_REASON_CODES), expected_reasons)
        for code in expected_reasons:
            self.assertIn(f"`{code}`", doc)

        expected_hwerrs = (
            d3d.HWERR_MISSING,
            d3d.HWERR_SYMLINK,
            d3d.HWERR_NOT_REGULAR,
            d3d.HWERR_OVERSIZED,
            d3d.HWERR_INVALID_JSON,
            d3d.HWERR_UNKNOWN_TIER,
            d3d.HWERR_IO_ERROR,
        )
        for err in expected_hwerrs:
            self.assertIn(f"`{err}`", doc)

        with tempfile.TemporaryDirectory(prefix="wcos-d3d-parity-") as td:
            root = Path(td)

            # 1) Missing hwcheck report fails closed to Unsupported / hwcheck_unavailable.
            res_missing = d3d.select_d3d_backend(
                app_meta={"min_gpu_tier": "Full", "d3d_backend": "dxvk"},
                hwcheck_path=root / "does-not-exist.json",
            )
            self.assertIs(res_missing["hwcheck_valid"], False)
            self.assertEqual(res_missing["hwcheck_error_code"], "missing")
            self.assertEqual(res_missing["host_tier"], "Unsupported")
            self.assertIs(res_missing["dxvk_overrides_enabled"], False)
            self.assertEqual(res_missing["reason_code"], "hwcheck_unavailable")

            # 2) Symlink hwcheck report fails closed with symlink_or_nofollow.
            target = root / "real.json"
            target.write_text(json.dumps({"tier": "Full"}), encoding="utf-8")
            link = root / "link.json"
            os.symlink(target, link)
            res_sym = d3d.select_d3d_backend(
                app_meta={"min_gpu_tier": "Full", "d3d_backend": "dxvk"},
                hwcheck_path=link,
            )
            self.assertIs(res_sym["hwcheck_valid"], False)
            self.assertEqual(res_sym["hwcheck_error_code"], "symlink_or_nofollow")
            self.assertIs(res_sym["dxvk_overrides_enabled"], False)

            # 3) Full-tier NVIDIA GPU bound to nouveau falls back to WineD3D (no DXVK).
            nv_report = root / "nv-nouveau.json"
            nv_report.write_text(
                json.dumps(
                    {
                        "tier": "Full",
                        "gpus": [
                            {
                                "vendor": "0x10de",
                                "tier": "Full",
                                "driver": "nouveau",
                                "driver_package": "nvidia-open-wcos",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            res_nv = d3d.select_d3d_backend(
                app_meta={"min_gpu_tier": "Full", "d3d_backend": "dxvk"},
                hwcheck_path=nv_report,
            )
            self.assertIs(res_nv["hwcheck_valid"], True)
            self.assertIsNone(res_nv["hwcheck_error_code"])
            self.assertEqual(res_nv["host_tier"], "Full")
            self.assertIs(res_nv["nouveau_fallback"], True)
            self.assertIs(res_nv["fallback_active"], True)
            self.assertEqual(res_nv["effective_backend"], "wined3d")
            self.assertIs(res_nv["dxvk_overrides_enabled"], False)
            self.assertEqual(res_nv["recommended_driver_pkg"], "nvidia-open-wcos")
            self.assertEqual(res_nv["reason_code"], "nouveau_fallback")

            # Single-line diagnostic format matches section 5.
            line = d3d.format_d3d_diagnostic_line(res_nv)
            for token in (
                "d3d=wined3d",
                "host_tier=Full",
                "requested=dxvk",
                "tier_met=false",
                "fallback=true",
                "reason_code=nouveau_fallback",
            ):
                self.assertIn(token, line)

    def test_wine_wayland_readiness_doc_matches_auditor_and_launcher_contracts(self) -> None:
        """WINE_WAYLAND_READINESS.md matches wayland_readiness.py driver/lib/compositor lists and checks."""
        doc = WAYLAND_DOC.read_text(encoding="utf-8")
        wr = _load_module("wcos_wayland_readiness_parity", WAYLAND_MOD)

        for token in (
            "compat/apps/wayland_readiness.py",
            "--json",
            "--require-wayland-ready",
            "winewayland.so",
            "winewayland.drv",
            "winex11.so",
            "winex11.drv",
            "winevulkan.so",
            "opengl32.so",
            "libEGL.so.1",
            "compat/apps/desktop/guest_npp.py",
            "compat/apps/tests/test_wayland_readiness.py",
            "compat/apps/tests/test_npp_desktop.py",
        ):
            self.assertIn(token, doc)

        # Referenced desktop/Wayland test and helper files exist in the repo.
        for rel in (
            "compat/apps/wayland_readiness.py",
            "compat/apps/desktop/guest_npp.py",
            "compat/apps/tests/test_wayland_readiness.py",
            "compat/apps/tests/test_npp_desktop.py",
        ):
            self.assertTrue((REPO_ROOT / rel).is_file(), f"missing referenced file: {rel}")

        # Auditor constants cover both amd64 and i386 Wine drivers, Wayland libs, and compositors.
        self.assertEqual(set(wr.WINE_DRIVERS.keys()), {"amd64", "i386"})
        self.assertEqual(len(wr.WINE_DRIVERS["amd64"]), 8)
        self.assertEqual(len(wr.WINE_DRIVERS["i386"]), 8)
        for arch in ("amd64", "i386"):
            self.assertIn("libwayland-client.so.0", wr.WAYLAND_LIBS[arch][1])
            self.assertIn("libwayland-egl.so.1", wr.WAYLAND_LIBS[arch][1])
            self.assertIn("libxkbcommon.so.0", wr.WAYLAND_LIBS[arch][1])
            self.assertIn("libxkbregistry.so.0", wr.WAYLAND_LIBS[arch][1])
            self.assertIn("libEGL.so.1", wr.GRAPHICS_LIBS[arch][1])
        self.assertEqual(tuple(wr.COMPOSITORS), ("labwc", "weston", "cage", "sway"))
        self.assertEqual(wr.EXT4_SUPER_MAGIC, b"\x53\xef")

        # Live launcher env check reports ready; empty synthetic rootfs fails closed.
        launcher_status = wr.check_launcher_env()
        self.assertIs(launcher_status.get("ok"), True)
        self.assertIs(launcher_status.get("sets_app_display"), True)

        with tempfile.TemporaryDirectory(prefix="wcos-wr-empty-") as td:
            audit = wr.audit_rootfs(Path(td))
            self.assertIs(audit.get("ready_for_wayland_p0"), False)
            self.assertIs(audit.get("ready_for_wayland_full"), False)
            self.assertTrue(audit.get("gaps"))

    def test_pe_coverage_report_matches_corpus_toml_and_peloader_tool(self) -> None:
        """PE_COVERAGE_REPORT.md matches corpus.toml (25 entries), corpus_coverage.py, and has valid links."""
        doc = PE_DOC.read_text(encoding="utf-8")
        cov = _load_module("wcos_corpus_cov_parity", CORPUS_COV_MOD)
        corpus = tomllib.loads(CORPUS_TOML.read_text(encoding="utf-8"))

        self.assertEqual(Path(cov.DEFAULT_REPORT).resolve(), PE_DOC.resolve())
        self.assertEqual(Path(cov.DEFAULT_CORPUS).resolve(), CORPUS_TOML.resolve())
        self.assertIn("compat/peloader/tools/corpus_coverage.py", doc)
        self.assertIn("wcos-peload/corpus-coverage-v1", doc)
        self.assertIn("118-function M0 shim", doc)

        expected_ids = (
            [e["id"] for e in corpus.get("app", [])]
            + [e["id"] for e in corpus.get("bundle", [])]
            + [e.get("id", e["file"]) for e in corpus.get("helper", [])]
        )
        total = len(expected_ids)
        self.assertEqual(total, 25)
        self.assertIn(f"- Entries parsed: {total}/{total} (skipped: 0, parse errors: 0)", doc)
        self.assertIn(f"| `kernel32.dll` | {total} |", doc)

        # Parse per-binary table rows and confirm every corpus entry is present with zero errors.
        row_re = re.compile(
            r"^\|\s*`([^`]+)`\s*\|\s*[^|]+\|\s*[^|]+\|\s*(PE32\+?)\s*\|\s*\d+/\d+\s*\([^)]+\)\s*\|\s*\d+\s*\|\s*\d+\s*\|\s*[^|]+\|\s*(none)\s*\|$"
        )
        found_ids: list[str] = []
        for line in doc.splitlines():
            m = row_re.match(line.strip())
            if m:
                found_ids.append(m.group(1))
        self.assertEqual(found_ids, expected_ids)

        # Zero broken relative Markdown links across all three docs.
        for doc_path in (GPU_DOC, WAYLAND_DOC, PE_DOC):
            text = doc_path.read_text(encoding="utf-8")
            for target in _MD_LINK_RE.findall(text):
                if target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                rel_path = target.split("#", 1)[0]
                if not rel_path:
                    continue
                resolved = (doc_path.parent / rel_path).resolve()
                self.assertTrue(
                    resolved.exists(),
                    f"broken relative link {target!r} in {doc_path.relative_to(REPO_ROOT)}",
                )

    def test_zero_network_imports_across_gpu_wayland_and_pe_coverage_modules(self) -> None:
        """Static AST check confirms zero network imports in this test and live compat modules."""
        for py_path in (
            Path(__file__).resolve(),
            GPU_TIERS_MOD,
            WCOS_D3D_MOD,
            WAYLAND_MOD,
            CORPUS_COV_MOD,
        ):
            imported = _imported_roots(py_path)
            bad = sorted(imported & FORBIDDEN_NET_MODULES)
            self.assertEqual(bad, [], f"{py_path.relative_to(REPO_ROOT)} imports network modules: {bad}")


if __name__ == "__main__":
    unittest.main()
