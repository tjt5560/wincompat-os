#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 6: theme authoring & performance budget documentation-to-code parity.

Host-only, offline, zero-network verification that:
1. `docs/shell/THEME_AUTHORING.md` schema fields, CSS tokens, and all 3 built-in palettes
   (`aurora`, `glass-silk`, `dusk-ridges`) match `shell/native/src/theme.rs` 1:1.
2. Contrast thresholds (`>= 4.5:1` text, `>= 3.0:1` UI), `64 KiB` pack cap, fallback rules
   (`load_community_theme_pack()`), reduced-motion CSS, and zero-network asset rules match
   `theme.rs` and `wallpaper.rs`.
3. Every locked cold-start latency, idle VmRSS, and idle CPU budget in
   `docs/shell/PHASE6_PERF_BUDGET.md` matches `shell/native/tests/test_perf_budget_live.py` 1:1.
4. Referenced validation scripts, virtualized scrolling (`GtkListView`), and software-rendering
   (`GSK_RENDERER=cairo`) guardrails stay aligned.
5. Static AST confirms zero network imports in both this test and `test_perf_budget_live.py`.
"""

from __future__ import annotations

import ast
import pathlib
import re
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
SHELL_SRC = REPO / "shell" / "native" / "src"
THEME_DOC = REPO / "docs" / "shell" / "THEME_AUTHORING.md"
PERF_DOC = REPO / "docs" / "shell" / "PHASE6_PERF_BUDGET.md"
PERF_GATE = REPO / "shell" / "native" / "tests" / "test_perf_budget_live.py"

FORBIDDEN_NET_IMPORTS = {
    "urllib",
    "http",
    "socket",
    "requests",
    "ftplib",
    "smtplib",
    "xmlrpc",
    "ssl",
    "aiohttp",
    "httpx",
}


def _extract_dict_assign(py_path: pathlib.Path, var_name: str) -> dict[str, float]:
    tree = ast.parse(py_path.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == var_name:
                    val = ast.literal_eval(node.value)
                    assert isinstance(val, dict)
                    return {str(k): float(v) for k, v in val.items()}
    raise AssertionError(f"{var_name} not found in {py_path}")


class TestThemeAuthoringAndPerfBudgetParity(unittest.TestCase):
    def test_theme_authoring_schema_and_builtin_palette_hex_parity(self) -> None:
        self.assertTrue(THEME_DOC.is_file(), "docs/shell/THEME_AUTHORING.md must exist")
        doc = THEME_DOC.read_text(encoding="utf-8")
        theme_rs = (SHELL_SRC / "theme.rs").read_text(encoding="utf-8")

        # All 7 documented schema fields and 6 CSS tokens must exist in both doc and theme.rs.
        for field in ("dark", "base", "raised", "text", "muted", "line", "accent"):
            self.assertIn(f"`{field}`", doc)
        for token in (
            "@wcos_base",
            "@wcos_raised",
            "@wcos_text",
            "@wcos_muted",
            "@wcos_line",
            "@wcos_accent",
        ):
            self.assertIn(token, doc)
            self.assertIn(token, theme_rs)

        # Parse the built-in reference palette table in THEME_AUTHORING.md and verify every hex
        # color appears in theme.rs in lowercase form.
        row_re = re.compile(
            r"^\|\s*`(aurora|glass-silk|dusk-ridges)`\s*\|[^|]+\|\s*`(true|false)`\s*\|"
            r"\s*`(#[0-9a-f]{6})`\s*\|\s*`(#[0-9a-f]{6})`\s*\|\s*`(#[0-9a-f]{6})`\s*\|"
            r"\s*`(#[0-9a-f]{6})`\s*\|\s*`(#[0-9a-f]{6})`\s*\|\s*`(#[0-9a-f]{6})`\s*\|",
            re.MULTILINE,
        )
        rows = row_re.findall(doc)
        self.assertEqual(
            [r[0] for r in rows],
            ["aurora", "glass-silk", "dusk-ridges"],
            "THEME_AUTHORING.md must list aurora, glass-silk, dusk-ridges in canonical order",
        )
        theme_rs_low = theme_rs.lower()
        for slug, dark_flag, *hex_colors in rows:
            if slug == "glass-silk":
                self.assertEqual(dark_flag, "false")
            else:
                self.assertEqual(dark_flag, "true")
            for color in hex_colors:
                self.assertIn(
                    color,
                    theme_rs_low,
                    f"documented palette color {color} for {slug} missing from theme.rs",
                )

    def test_theme_authoring_contrast_fallback_and_zero_network_rules(self) -> None:
        doc = THEME_DOC.read_text(encoding="utf-8")
        theme_rs = (SHELL_SRC / "theme.rs").read_text(encoding="utf-8")
        wallpaper_rs = (SHELL_SRC / "wallpaper.rs").read_text(encoding="utf-8")

        for doc_marker in (
            "SPDX-License-Identifier: MPL-2.0",
            ">= 4.5:1",
            ">= 3.0:1",
            "> 64 KiB",
            "theme::load_community_theme_pack()",
            "transition: none",
        ):
            self.assertIn(doc_marker, doc, f"THEME_AUTHORING.md missing {doc_marker!r}")

        for rs_marker in (
            "pub const MAX_THEME_PACK_BYTES: u64 = 64 * 1024;",
            "pub fn load_community_theme_pack(",
            "contrast_ratio(fg, under) < 4.5",
            "contrast_ratio(accent_rgb, under) < 3.0",
            "transition: none;",
        ):
            self.assertIn(rs_marker, theme_rs, f"theme.rs missing {rs_marker!r}")

        # Zero network URLs or external @import in theme doc, theme.rs, or wallpaper.rs.
        for label, text in (
            ("THEME_AUTHORING.md", doc),
            ("theme.rs", theme_rs),
            ("wallpaper.rs", wallpaper_rs),
        ):
            low = text.lower()
            for bad in ("http://", "https://", "ws://", "wss://", "@import"):
                self.assertNotIn(bad, low, f"{label} must not contain {bad!r}")

        # Every repo file path referenced in THEME_AUTHORING.md must exist.
        for rel in (
            "shell/native/src/theme.rs",
            "shell/native/src/wallpaper.rs",
            "shell/native/tests/test_theme_pack_validation.py",
            "testing/smoke/shell_quiet.py",
            "testing/privacy/privacy_lint.py",
        ):
            self.assertIn(rel, doc)
            self.assertTrue((REPO / rel).is_file(), f"referenced path missing: {rel}")

    def test_perf_budget_doc_matches_live_gate_thresholds(self) -> None:
        self.assertTrue(PERF_DOC.is_file(), "docs/shell/PHASE6_PERF_BUDGET.md must exist")
        self.assertTrue(PERF_GATE.is_file(), "test_perf_budget_live.py must exist")
        doc = PERF_DOC.read_text(encoding="utf-8")

        live_cold = _extract_dict_assign(PERF_GATE, "BUDGET_COLD_START_MS")
        live_rss = _extract_dict_assign(PERF_GATE, "BUDGET_IDLE_RSS_MIB")
        live_cpu = _extract_dict_assign(PERF_GATE, "BUDGET_IDLE_CPU_PCT")

        surface_labels = {
            "Taskbar (cold start)": "taskbar",
            "Start menu": "start",
            "Settings (Personalization)": "settings",
            "Compatibility Center": "compat_center",
            "Security Status": "security_status",
            "Files (cold start)": "files",
        }
        for label, key in surface_labels.items():
            m = re.search(
                rf"^\|\s*{re.escape(label)}\s*\|[^|]+\|[^|]+\|\s*<=\s*(\d+(?:\.\d+)?)\s*ms\s*\|",
                doc,
                re.MULTILINE,
            )
            self.assertIsNotNone(m, f"missing latency budget row for {label}")
            self.assertEqual(
                float(m.group(1)),
                live_cold[key],
                f"cold-start budget drift for {label} ({key})",
            )

        for proc in ("wcos-shell", "wcos-explorer"):
            m = re.search(
                rf"^\|\s*`{re.escape(proc)}`\s*\|[^|]+\|\s*<=\s*(\d+(?:\.\d+)?)\s*MiB\s*\|"
                rf"[^|]+\|\s*<=\s*(\d+(?:\.\d+)?)\s*%\s*\|",
                doc,
                re.MULTILINE,
            )
            self.assertIsNotNone(m, f"missing idle RSS/CPU row for {proc}")
            self.assertEqual(float(m.group(1)), live_rss[proc], f"RSS budget drift for {proc}")
            self.assertEqual(float(m.group(2)), live_cpu[proc], f"CPU budget drift for {proc}")

    def test_perf_budget_software_rendering_and_scroll_frame_invariants(self) -> None:
        doc = PERF_DOC.read_text(encoding="utf-8")
        gate = PERF_GATE.read_text(encoding="utf-8")
        start_rs = (SHELL_SRC / "start.rs").read_text(encoding="utf-8")

        for marker in (
            "GSK_RENDERER=cairo",
            "WLR_BACKENDS=headless",
            "WLR_RENDERER=pixman",
            "shell/native/tests/test_perf_budget_live.py",
            "AF_INET",
        ):
            self.assertIn(marker, doc, f"PHASE6_PERF_BUDGET.md missing {marker!r}")

        self.assertIn("WARN_RE", gate)
        self.assertIn("NET_RE", gate)
        # Start list stays virtualized via GtkListView for smooth scrolling without widget bloat.
        self.assertIn("gtk::ListView", start_rs)

    def test_zero_network_imports(self) -> None:
        for path in (pathlib.Path(__file__), PERF_GATE):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)


if __name__ == "__main__":
    unittest.main()
