#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for shell docs, perf budget, theme authoring, notices, and vendored crates.

Complements ``test_theme_authoring_and_perf_budget_parity.py`` and
``test_shell_readmes_notices_and_spike_parity.py`` by verifying:
  - 1:1 vendored crate bijection between ``shell/native/Cargo.lock``,
    ``shell/native/vendor/*``, ``shell/native/.cargo/config.toml``, and
    ``shell/native/THIRD_PARTY_NOTICES.md``, plus zero networking crates in ``Cargo.lock``
  - Independent WCAG 2.1 AA contrast math on all 9 documented color pairs for all 3
    built-in palettes in ``docs/shell/THEME_AUTHORING.md`` and live CSS token usage in
    ``shell/native/src/theme.rs``
  - Numerical budget headroom across all latency/RSS/CPU tables in
    ``docs/shell/PHASE6_PERF_BUDGET.md`` paired with ``shell/native/src/timing.rs`` and
    ``shell/M1_SPEC.md`` invariants
  - Repo file-path & relative-link resolution across ``PHASE6_PERF_BUDGET.md``,
    ``THEME_AUTHORING.md``, and ``THIRD_PARTY_NOTICES.md``
  - ``MPL-2.0`` SPDX headers and AST zero-network guarantees

Host-only, zero network, no QEMU.
"""

from __future__ import annotations

import ast
import re
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SHELL_DIR = REPO_ROOT / "shell"
NATIVE_DIR = SHELL_DIR / "native"

PERF_DOC = REPO_ROOT / "docs" / "shell" / "PHASE6_PERF_BUDGET.md"
THEME_DOC = REPO_ROOT / "docs" / "shell" / "THEME_AUTHORING.md"
M1_SPEC = SHELL_DIR / "M1_SPEC.md"
TIMING_RS = NATIVE_DIR / "src" / "timing.rs"
THEME_RS = NATIVE_DIR / "src" / "theme.rs"
NOTICES_MD = NATIVE_DIR / "THIRD_PARTY_NOTICES.md"
CARGO_LOCK = NATIVE_DIR / "Cargo.lock"
CARGO_CONFIG = NATIVE_DIR / ".cargo" / "config.toml"
VENDOR_DIR = NATIVE_DIR / "vendor"

FORBIDDEN_NET_CRATES = frozenset(
    {
        "reqwest",
        "hyper",
        "ureq",
        "curl",
        "surf",
        "isahc",
        "tokio",
        "mio",
        "socket2",
        "rustls",
        "native-tls",
        "openssl",
        "tungstenite",
    }
)

FORBIDDEN_PY_NET_IMPORTS = frozenset(
    {
        "urllib",
        "urllib3",
        "requests",
        "http",
        "httpx",
        "aiohttp",
        "socket",
        "ssl",
        "ftplib",
        "smtplib",
        "xmlrpc",
        "websocket",
    }
)


def _hex_to_rgb(hex_color: str) -> tuple[float, float, float]:
    h = hex_color.lstrip("#")
    return (int(h[0:2], 16) / 255.0, int(h[2:4], 16) / 255.0, int(h[4:6], 16) / 255.0)


def _blend(fg: tuple[float, float, float], bg: tuple[float, float, float], alpha: float) -> tuple[float, float, float]:
    return (
        fg[0] * alpha + bg[0] * (1.0 - alpha),
        fg[1] * alpha + bg[1] * (1.0 - alpha),
        fg[2] * alpha + bg[2] * (1.0 - alpha),
    )


def _rel_luminance(rgb: tuple[float, float, float]) -> float:
    def lin(c: float) -> float:
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4

    r, g, b = (lin(c) for c in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _contrast_ratio(c1: tuple[float, float, float], c2: tuple[float, float, float]) -> float:
    l1, l2 = _rel_luminance(c1), _rel_luminance(c2)
    hi, lo = max(l1, l2), min(l1, l2)
    return (hi + 0.05) / (lo + 0.05)


def _imported_roots(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".", 1)[0])
    return roots


class TestShellDocsPerfBudgetAndThemeAuthoringContract(unittest.TestCase):
    def test_cargo_lock_vendor_config_and_third_party_notices_bijection(self) -> None:
        """Cargo.lock external crates match shell/native/vendor/* 1:1 with zero net crates."""
        cfg = tomllib.loads(CARGO_CONFIG.read_text(encoding="utf-8"))
        self.assertEqual(cfg["source"]["crates-io"]["replace-with"], "vendored-sources")
        self.assertEqual(cfg["source"]["vendored-sources"]["directory"], "vendor")

        lock = tomllib.loads(CARGO_LOCK.read_text(encoding="utf-8"))
        packages = lock.get("package", [])
        self.assertGreater(len(packages), 1)

        root_pkgs = [p for p in packages if "source" not in p]
        ext_pkgs = [p for p in packages if "source" in p]
        self.assertEqual([p["name"] for p in root_pkgs], ["wcos-shell"])

        # Zero networking/HTTP crates anywhere in the shell dependency graph
        crate_names = {p["name"] for p in packages}
        bad_crates = crate_names & FORBIDDEN_NET_CRATES
        self.assertEqual(bad_crates, set(), f"Forbidden network crates in Cargo.lock: {bad_crates}")

        expected_vendor = sorted(f"{p['name']}-{p['version']}" for p in ext_pkgs)
        actual_vendor = sorted(d.name for d in VENDOR_DIR.iterdir() if d.is_dir())
        self.assertEqual(
            actual_vendor,
            expected_vendor,
            "shell/native/vendor/ must match Cargo.lock external packages 1:1",
        )

        for dname in actual_vendor:
            cdir = VENDOR_DIR / dname
            self.assertTrue((cdir / "Cargo.toml").is_file(), f"Missing Cargo.toml in vendor/{dname}")
            self.assertTrue(
                (cdir / ".cargo-checksum.json").is_file(),
                f"Missing .cargo-checksum.json in vendor/{dname}",
            )

        # Every crate+version heading in THIRD_PARTY_NOTICES.md must be pinned in Cargo.lock & vendor/
        notices = NOTICES_MD.read_text(encoding="utf-8")
        cited = re.findall(r"\b([a-z][a-z0-9_-]*)\s+(\d+\.\d+\.\d+)\b", notices)
        self.assertGreaterEqual(len(cited), 6)
        vendor_set = set(actual_vendor)
        for name, version in cited:
            self.assertIn(f"{name}-{version}", vendor_set, f"Notice cites unvendored crate {name} {version}")

    def test_theme_authoring_wcag_aa_contrast_and_css_token_parity(self) -> None:
        """All 3 built-in palettes in THEME_AUTHORING.md pass WCAG 2.1 AA and match theme.rs tokens."""
        doc = THEME_DOC.read_text(encoding="utf-8")
        row_re = re.compile(
            r"^\|\s*`(aurora|glass-silk|dusk-ridges)`\s*\|[^|]+\|\s*`(true|false)`\s*\|"
            r"\s*`(#[0-9a-f]{6})`\s*\|\s*`(#[0-9a-f]{6})`\s*\|\s*`(#[0-9a-f]{6})`\s*\|"
            r"\s*`(#[0-9a-f]{6})`\s*\|\s*`(#[0-9a-f]{6})`\s*\|\s*`(#[0-9a-f]{6})`\s*\|$",
            re.MULTILINE,
        )
        rows = row_re.findall(doc)
        self.assertEqual([r[0] for r in rows], ["aurora", "glass-silk", "dusk-ridges"])

        for theme_id, _dark, base_h, raised_h, text_h, muted_h, line_h, accent_h in rows:
            base = _hex_to_rgb(base_h)
            raised = _hex_to_rgb(raised_h)
            text = _hex_to_rgb(text_h)
            muted = _hex_to_rgb(muted_h)
            line = _hex_to_rgb(line_h)
            accent = _hex_to_rgb(accent_h)
            selected_bg = _blend(accent, base, 0.20)

            for label, fg, bg in (
                ("text/base", text, base),
                ("text/raised", text, raised),
                ("text/selected", text, selected_bg),
                ("muted/base", muted, base),
                ("muted/raised", muted, raised),
            ):
                ratio = _contrast_ratio(fg, bg)
                self.assertGreaterEqual(ratio, 4.5, f"{theme_id} {label} contrast {ratio:.2f} < 4.5")

            for label, fg, bg in (
                ("accent/base", accent, base),
                ("accent/raised", accent, raised),
                ("line/base", line, base),
                ("line/raised", line, raised),
            ):
                ratio = _contrast_ratio(fg, bg)
                self.assertGreaterEqual(ratio, 3.0, f"{theme_id} {label} contrast {ratio:.2f} < 3.0")

        theme_rs = THEME_RS.read_text(encoding="utf-8")
        for token in (
            "@wcos_base",
            "@wcos_raised",
            "@wcos_text",
            "@wcos_muted",
            "@wcos_line",
            "@wcos_accent",
            "transition: none",
            "load_community_theme_pack",
        ):
            self.assertIn(token, theme_rs, f"theme.rs missing {token!r}")

    def test_perf_budget_tables_timing_rs_and_m1_spec_parity(self) -> None:
        """All measured ceilings in PHASE6_PERF_BUDGET.md sit strictly under locked budgets and match timing.rs/M1_SPEC."""
        perf = PERF_DOC.read_text(encoding="utf-8")

        # 6 cold-start latency rows: measured high < locked budget
        lat_rows = re.findall(
            r"^\|\s*([^|]+?)\s*\|\s*`(wcos-(?:shell|explorer))`\s*\|\s*(\d+)[–-](\d+)\s*ms\s*\|\s*<=\s*(\d+)\s*ms\s*\|$",
            perf,
            re.MULTILINE,
        )
        self.assertEqual(len(lat_rows), 6, f"Expected 6 latency rows in PHASE6_PERF_BUDGET.md, got {len(lat_rows)}")
        for surface, _binary, lo_s, hi_s, budget_s in lat_rows:
            lo, hi, budget = int(lo_s), int(hi_s), int(budget_s)
            self.assertLessEqual(lo, hi, f"Inverted measured range for {surface}")
            self.assertLess(hi, budget, f"Measured latency {hi} ms >= budget {budget} ms for {surface}")

        # 2 steady-state idle RSS & CPU rows: measured high < locked budget
        rss_rows = re.findall(
            r"^\|\s*`(wcos-(?:shell|explorer))`\s*\|\s*([\d.]+)[–-]([\d.]+)\s*MiB\s*\|\s*<=\s*([\d.]+)\s*MiB\s*\|\s*([\d.]+)%\s*\|\s*<=\s*([\d.]+)%\s*\|$",
            perf,
            re.MULTILINE,
        )
        self.assertEqual(len(rss_rows), 2, f"Expected 2 RSS/CPU rows in PHASE6_PERF_BUDGET.md, got {len(rss_rows)}")
        for proc, lo_s, hi_s, rss_b_s, cpu_s, cpu_b_s in rss_rows:
            self.assertLessEqual(float(lo_s), float(hi_s))
            self.assertLess(float(hi_s), float(rss_b_s), f"Measured RSS >= budget for {proc}")
            self.assertLess(float(cpu_s), float(cpu_b_s), f"Measured CPU >= budget for {proc}")

        # timing.rs invariants (pure Rust, no unsafe, no GTK, no network)
        timing = TIMING_RS.read_text(encoding="utf-8")
        for needle in (
            "pub const FRAME_BUDGET_US: u64 = 16_667;",
            "pub const IDLE_GAP_US: u64 = 250_000;",
            "pub const MAX_SAMPLES: usize = 4096;",
            '"WCOS_FRAME_TIMING"',
            "self.avg_fps >= 55.0 && self.p95_us <= 20_000",
            "WCOS-FRAME-TIMING surface=",
        ):
            self.assertIn(needle, timing, f"timing.rs missing {needle!r}")
        for forbidden in ("unsafe {", "unsafe fn", "std::net", "gtk4::"):
            self.assertNotIn(forbidden, timing, f"timing.rs must not contain {forbidden!r}")

        # M1_SPEC.md core quiet-shell / clean-room / 4-edge / Start-search contract
        m1 = M1_SPEC.read_text(encoding="utf-8").lower()
        for keyword in ("taskbar", "start", "network", "ads", "microsoft"):
            self.assertIn(keyword, m1, f"shell/M1_SPEC.md missing expected section/keyword {keyword!r}")

    def test_doc_file_references_and_relative_links_exist(self) -> None:
        """All repo paths and relative markdown links cited in shell docs and notices exist on disk."""
        for rel_path in (
            "shell/native/tests/test_perf_budget_live.py",
            "shell/native/src/theme.rs",
            "shell/native/src/wallpaper.rs",
            "shell/native/tests/test_theme_pack_validation.py",
            "testing/smoke/shell_quiet.py",
            "testing/privacy/privacy_lint.py",
            "docs/LICENSE_ALLOWLIST.md",
            "shell/native/vendor/futures-channel-0.3.34/src/mpsc/queue.rs",
        ):
            self.assertTrue((REPO_ROOT / rel_path).is_file(), f"Cited repo file missing: {rel_path}")

        # Verify markdown relative links in all 3 docs resolve on disk
        link_re = re.compile(r"\[[^\]]+\]\(([^)#]+)\)")
        for doc_path in (PERF_DOC, THEME_DOC, NOTICES_MD):
            for target in link_re.findall(doc_path.read_text(encoding="utf-8")):
                if target.startswith(("http://", "https://")):
                    continue
                resolved = (doc_path.parent / target).resolve()
                self.assertTrue(resolved.exists(), f"Broken link {target!r} in {doc_path.relative_to(REPO_ROOT)}")

    def test_spdx_headers_and_zero_network_invariants(self) -> None:
        """Rust sources and this test carry MPL-2.0 SPDX headers and zero network imports/URLs."""
        for path in (TIMING_RS, THEME_RS, Path(__file__)):
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                head,
                f"Missing MPL-2.0 SPDX header in {path.relative_to(REPO_ROOT)}",
            )

        bad_imports = _imported_roots(Path(__file__)) & FORBIDDEN_PY_NET_IMPORTS
        self.assertEqual(bad_imports, set(), f"Forbidden network imports in test module: {bad_imports}")

        for path in (PERF_DOC, THEME_DOC, TIMING_RS, THEME_RS):
            lower = path.read_text(encoding="utf-8").lower()
            for scheme in ("http://", "https://", "ws://", "wss://"):
                self.assertNotIn(scheme, lower, f"Forbidden URL scheme {scheme!r} in {path.relative_to(REPO_ROOT)}")


if __name__ == "__main__":
    unittest.main()
