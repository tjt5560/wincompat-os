#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 6 host-only unit & contract tests for shell tooling and native Rust modules.

Covers:
  - shell/mockup/fonts.py (baseline font pinning & fail-closed problem reporting)
  - shell/spike/harness/scoring.py (ADR-0003 rubric weights, bands, stats, gating & tie-breaks)
  - shell/native/build.rs & .cargo/config.toml (gtk4-layer-shell link order & vendored offline build)
  - shell/native/src/{compat,compat_report,scroll,timing}.rs (schema, opt-in, motion & 60 fps contracts)

Host-only, zero network, no QEMU.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import pathlib
import re
import unittest
from unittest import mock

REPO = pathlib.Path(__file__).resolve().parents[3]

FORBIDDEN_NET_MODULES = frozenset(
    {
        "http",
        "urllib",
        "requests",
        "socket",
        "ssl",
        "ftplib",
        "smtplib",
        "xmlrpc",
        "aiohttp",
        "httpx",
        "websocket",
    }
)


def _load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _rust_prod_code(path: pathlib.Path) -> str:
    text = path.read_text(encoding="utf-8")
    return text.split("#[cfg(test)]", 1)[0]


def _ast_imported_roots(path: pathlib.Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".", 1)[0])
    return roots


class TestShellToolingAndNativeModulesContract(unittest.TestCase):
    def test_mockup_fonts_unit_and_contract(self) -> None:
        fonts = _load_module("wcos_mockup_fonts", REPO / "shell/mockup/fonts.py")

        expected_keys = {"Inter", "Arial", "DejaVu Sans", "monospace"}
        self.assertEqual(set(fonts.REQUIRED.keys()), expected_keys)
        self.assertEqual(fonts.REQUIRED["Arial"][0], "Arimo")
        self.assertEqual(fonts.REQUIRED["monospace"][0], "DejaVu Sans Mono")
        for name, (family, digest) in fonts.REQUIRED.items():
            self.assertTrue(family, f"empty family for {name}")
            self.assertRegex(digest, r"^[0-9a-f]{64}$", f"invalid sha256 for {name}")

        # All fonts exact match -> None (no problem).
        ok_match = lambda n: ([fonts.REQUIRED[n][0]], fonts.REQUIRED[n][1])
        self.assertIsNone(fonts.problem(match=ok_match))

        # Missing font family reported clearly.
        def missing_inter(n: str):
            fam, dig = fonts.REQUIRED[n]
            if n == "Inter":
                return (["Liberation Sans"], dig)
            return ([fam], dig)

        msg = fonts.problem(match=missing_inter)
        self.assertIsNotNone(msg)
        self.assertIn("missing fonts the baselines need", msg)
        self.assertIn("Inter (would use Liberation Sans)", msg)

        # Wrong SHA-256 reported clearly.
        def wrong_hash(n: str):
            fam, dig = fonts.REQUIRED[n]
            if n == "DejaVu Sans":
                return ([fam], "0" * 64)
            return ([fam], dig)

        msg = fonts.problem(match=wrong_hash)
        self.assertIsNotNone(msg)
        self.assertIn("different font files from the ones the baselines need", msg)
        self.assertIn("DejaVu Sans (sha256 000000000000", msg)

        # Unreadable font file (empty digest) reported as unreadable.
        def unreadable_mono(n: str):
            fam, dig = fonts.REQUIRED[n]
            if n == "monospace":
                return ([fam], "")
            return ([fam], dig)

        msg = fonts.problem(match=unreadable_mono)
        self.assertIsNotNone(msg)
        self.assertIn("DejaVu Sans Mono (sha256 unreadable", msg)

        # Missing fc-match binary fails closed with clear message.
        with mock.patch.object(fonts.shutil, "which", return_value=None):
            msg = fonts.problem()
            self.assertIsNotNone(msg)
            self.assertIn("fc-match", msg)

    def test_spike_scoring_unit_and_rubric_contract(self) -> None:
        scoring = _load_module("wcos_spike_scoring", REPO / "shell/spike/harness/scoring.py")

        expected_crits = {f"C{i}" for i in range(1, 15)}
        self.assertEqual(set(scoring.WEIGHTS.keys()), expected_crits)
        self.assertEqual(set(scoring.NAMES.keys()), expected_crits)
        self.assertEqual(sum(scoring.WEIGHTS.values()), 100)
        self.assertEqual(scoring.GATES, ["G1", "G2", "G3", "G4", "G5", "G6"])

        for crit, bands in scoring.BANDS.items():
            thresholds = [t for t, _ in bands]
            points = [p for _, p in bands]
            self.assertEqual(thresholds, sorted(thresholds), f"{crit} thresholds not ascending")
            self.assertEqual(points, sorted(points, reverse=True), f"{crit} points not descending")

        # Band scoring boundaries.
        self.assertEqual(scoring.band_points("C1", None), 0)
        self.assertEqual(scoring.band_points("C1", 300), 10)
        self.assertEqual(scoring.band_points("C1", 301), 7)
        self.assertEqual(scoring.band_points("C1", 2500), 1)
        self.assertEqual(scoring.band_points("C1", 2501), 0)

        # Stats helpers.
        self.assertIsNone(scoring.median([]))
        self.assertEqual(scoring.median([10, None, 2, 6]), 6)
        self.assertEqual(scoring.median([1, 2, 3, 4]), 2.5)
        self.assertIsNone(scoring.p95([]))
        self.assertEqual(scoring.p95(list(range(1, 21))), 19)
        s = scoring.summary([10, 20, None, 30])
        self.assertEqual(s, {"n": 3, "median": 20, "p95": 30, "min": 10, "max": 30})

        # Share & criterion clamping.
        self.assertEqual(scoring.share_points(None), 0)
        self.assertEqual(scoring.share_points(-0.5), 0)
        self.assertEqual(scoring.share_points(1.5), 10)
        self.assertEqual(scoring.share_points(0.75), 8)
        self.assertEqual(scoring.criterion_points("C8", {"rtl_points": 15}), (10, True))
        self.assertEqual(scoring.criterion_points("C8", {"rtl_points": -3}), (0, True))
        self.assertEqual(scoring.criterion_points("C8", {}), (0, False))
        with self.assertRaises(KeyError):
            scoring.criterion_points("C99", {})

        # Gating, eligibility & tie-break within 3 weighted points (a11y subtotal, then lower PSS).
        all_pass = {g: True for g in scoring.GATES}
        base_metrics = {
            "startup_ms_median": 250,
            "pss_mib_median": 55,
            "rss_mib_median": 80,
            "idle_cpu_pct_median": 0.1,
            "frame_p95_ms": 16.6,
            "search_p95_ms": 40,
            "atspi_share": 0.8,
            "rtl_points": 7,
            "ime_points": 7,
            "foreign_toplevel_points": 10,
            "scaling_share": 1.0,
            "footprint_mib": 20,
            "licence_points": 10,
            "maintenance_points": 8,
        }
        cand_a = scoring.score_candidate("cand-a", dict(base_metrics), all_pass)
        self.assertTrue(cand_a["eligible"])
        self.assertEqual(cand_a["untested_criteria"], [])
        self.assertEqual(cand_a["accessibility_subtotal"], 8 + 7 + 7)

        # cand_b has slightly lower total (within 3 pts) but higher accessibility subtotal -> wins tie-break.
        m_b = dict(base_metrics, atspi_share=1.0, rtl_points=10, ime_points=10, maintenance_points=3)
        cand_b = scoring.score_candidate("cand-b", m_b, all_pass)
        self.assertTrue(abs(cand_a["weighted_total"] - cand_b["weighted_total"]) <= 3.0)

        # cand_fail fails G4 -> ineligible.
        cand_fail = scoring.score_candidate("cand-fail", dict(base_metrics), {**all_pass, "G4": False})
        self.assertFalse(cand_fail["eligible"])
        self.assertEqual(cand_fail["gates_failed"], ["G4"])

        # cand_untested leaves G6 untested -> ineligible.
        cand_untested = scoring.score_candidate("cand-untested", dict(base_metrics), {g: True for g in scoring.GATES[:5]})
        self.assertFalse(cand_untested["eligible"])
        self.assertEqual(cand_untested["gates_untested"], ["G6"])

        ranked = scoring.rank([cand_a, cand_b, cand_fail, cand_untested])
        self.assertEqual(ranked["order"], ["cand-b", "cand-a"])
        self.assertEqual(
            ranked["ineligible"],
            {
                "cand-fail": {"failed": ["G4"], "untested": []},
                "cand-untested": {"failed": [], "untested": ["G6"]},
            },
        )

    def test_native_build_rs_and_cargo_config_contract(self) -> None:
        build_rs = (REPO / "shell/native/build.rs").read_text(encoding="utf-8")
        self.assertIn("cargo:rerun-if-changed=build.rs", build_rs)
        self.assertIn("cargo:rustc-link-lib=dylib=gtk4-layer-shell", build_rs)
        self.assertNotIn("Command::new", build_rs)

        cargo_cfg = (REPO / "shell/native/.cargo/config.toml").read_text(encoding="utf-8")
        self.assertIn('replace-with = "vendored-sources"', cargo_cfg)
        self.assertIn('directory = "vendor"', cargo_cfg)
        self.assertIn('rustflags = ["-l", "dylib=gtk4-layer-shell"]', cargo_cfg)

    def test_native_compat_compat_report_scroll_timing_contracts(self) -> None:
        # 1) compat.rs <-> compat/apps/compat_center.json
        compat_rs = _rust_prod_code(REPO / "shell/native/src/compat.rs")
        for token in (
            'pub const DATA_FILE: &str = "/usr/share/wcos/compat_center.json";',
            "pub const MAX_DATA_BYTES: u64 = 4 * 1024 * 1024;",
            "const FORMAT: i64 = 1;",
            'pub const NOT_TESTED: &str = "Not tested yet";',
            'pub const UNAVAILABLE: &str = "Compatibility information unavailable";',
            '"works" => Some(Status::Works)',
            '"works_with_issues" => Some(Status::WorksWithIssues)',
            '"unstable" => Some(Status::Unstable)',
            '"not_working" => Some(Status::NotWorking)',
            '"unknown" => Some(Status::Unknown)',
        ):
            self.assertIn(token, compat_rs)

        center = json.loads((REPO / "compat/apps/compat_center.json").read_text(encoding="utf-8"))
        self.assertEqual(center.get("format"), 1)
        valid_statuses = {"works", "works_with_issues", "unstable", "not_working", "unknown"}
        valid_tiers = {"Full", "virtual-kms", "Desktop-only", "virtual-basic", "Unsupported", "none"}
        valid_backends = {"dxvk", "wined3d", "software", "none"}
        self.assertGreaterEqual(len(center.get("apps", [])), 24)
        for app in center["apps"]:
            self.assertIn(app["status"], valid_statuses)
            self.assertIn(app.get("min_gpu_tier", "none"), valid_tiers)
            self.assertIn(app.get("d3d_backend", "none"), valid_backends)

        # 2) compat_report.rs <-> compat/apps/compat_report.py
        report_rs = _rust_prod_code(REPO / "shell/native/src/compat_report.rs")
        report_py = _load_module("wcos_compat_report", REPO / "compat/apps/compat_report.py")
        self.assertIn(f'pub const SCHEMA: &str = "{report_py.SCHEMA}";', report_rs)
        self.assertIn(f"pub const MAX_COMMENT_CHARS: usize = {report_py.MAX_COMMENT_CHARS};", report_rs)
        for st in sorted(report_py.ALLOWED_STATUSES):
            self.assertIn(f'"{st}"', report_rs)
        for tier in sorted(report_py.ALLOWED_GPU_TIERS):
            self.assertIn(f'"{tier}"', report_rs)
        for token in (
            "save_report_opt_in",
            "0o600",
            "/dev",
            "/proc",
            "/sys",
            "[REDACTED-PATH]",
            "[REDACTED-EMAIL]",
            "[REDACTED-IP]",
            "[REDACTED-SECRET]",
        ):
            self.assertIn(token, report_rs)

        # 3) scroll.rs & timing.rs
        scroll_rs = _rust_prod_code(REPO / "shell/native/src/scroll.rs")
        for token in (
            "pub fn apply_motion_setting(reduce_motion: bool)",
            "set_gtk_enable_animations(!reduce_motion)",
            "pub fn enable_smooth_scroll(",
            "set_kinetic_scrolling(true)",
            "set_overlay_scrolling(true)",
            "timing::is_enabled()",
        ):
            self.assertIn(token, scroll_rs)

        timing_rs = _rust_prod_code(REPO / "shell/native/src/timing.rs")
        for token in (
            "pub const FRAME_BUDGET_US: u64 = 16_667;",
            "pub const IDLE_GAP_US: u64 = 250_000;",
            "pub const MAX_SAMPLES: usize = 4096;",
            'std::env::var("WCOS_FRAME_TIMING").as_deref() == Ok("1")',
            "self.frames > 0 && self.avg_fps >= 55.0 && self.p95_us <= 20_000",
            "WCOS-FRAME-TIMING surface=",
        ):
            self.assertIn(token, timing_rs)

    def test_zero_network_and_spdx_static_checks(self) -> None:
        py_files = [
            pathlib.Path(__file__),
            REPO / "shell/mockup/fonts.py",
            REPO / "shell/spike/harness/scoring.py",
        ]
        rs_files = [
            REPO / "shell/native/build.rs",
            REPO / "shell/native/src/compat.rs",
            REPO / "shell/native/src/compat_report.rs",
            REPO / "shell/native/src/scroll.rs",
            REPO / "shell/native/src/timing.rs",
        ]

        for p in py_files + rs_files:
            head = "\n".join(p.read_text(encoding="utf-8").splitlines()[:3])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 header in {p}")

        for p in py_files:
            bad = _ast_imported_roots(p) & FORBIDDEN_NET_MODULES
            self.assertEqual(bad, set(), f"forbidden network imports in {p}: {bad}")

        for p in rs_files:
            prod = _rust_prod_code(p)
            self.assertNotIn("std::net", prod, f"std::net in {p}")
            self.assertIsNone(re.search(r"\bunsafe\s*\{", prod), f"unsafe block in {p}")
            for scheme in ("http://", "https://", "ws://", "wss://"):
                self.assertNotIn(scheme, prod, f"literal {scheme} in {p}")


if __name__ == "__main__":
    unittest.main()
