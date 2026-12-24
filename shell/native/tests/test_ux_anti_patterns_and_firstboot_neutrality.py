#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 6 (OS_UX_LESSONS Sections 5-6 & ADR-0006 #8): UX anti-patterns & first-boot neutrality.

Host-only, offline, zero-network verification that:
1. Shell UI production sources contain no ads, nags, upsells, bundled trials, or forced cloud
   account prompts (`docs/research/OS_UX_LESSONS.md` Sections 5-6).
2. First-boot search provider choice is strictly neutral and alphabetical with no pre-selected
   engine (`SearchProvider::None` default, ADR-0006 #8).
3. First-boot OOBE uses a local account only (rejecting email/@), keeps all data-sharing off by
   default, keeps anonymous update checks separate from telemetry, runs once without nagging, and
   triggers zero unsolicited login popups.
4. `docs/research/OS_UX_LESSONS.md` Sections 5-6 and preserved shell layout options (4 taskbar
   edges, single Settings app, 3 built-in themes) stay aligned.
5. Static AST confirms zero network imports and `shell/native/Cargo.toml` pulls no network crates.
"""

from __future__ import annotations

import ast
import pathlib
import re
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
SHELL_SRC = REPO / "shell" / "native" / "src"
SHELL_CARGO = REPO / "shell" / "native" / "Cargo.toml"
LABWC_MENU = REPO / "shell" / "session" / "labwc" / "menu.xml"
UX_LESSONS_DOC = REPO / "docs" / "research" / "OS_UX_LESSONS.md"
SHELL_QUIET_PY = REPO / "testing" / "smoke" / "shell_quiet.py"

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

FORBIDDEN_UX_STRINGS = (
    "sponsored",
    "promoted app",
    "upsell",
    "buy now",
    "free trial",
    "upgrade to pro",
    "sign in to continue",
    "create a cloud account",
    "link your microsoft",
    "recommended apps",
    "bundled trial",
)

FORBIDDEN_RUST_NET_CRATES = (
    "reqwest",
    "ureq",
    "hyper",
    "surf",
    "curl",
    "attohttpc",
    "tokio-tungstenite",
)


def _strip_rust_tests_and_comments(src: str) -> str:
    prod = src.split("#[cfg(test)]", 1)[0]
    lines = []
    for line in prod.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("//"):
            continue
        lines.append(line)
    return "\n".join(lines)


class TestUxAntiPatternsAndFirstbootNeutrality(unittest.TestCase):
    def test_no_ads_nags_upsells_or_forced_cloud_prompts_in_shell_ui(self) -> None:
        rs_files = sorted(SHELL_SRC.glob("*.rs"))
        self.assertGreaterEqual(len(rs_files), 15, "expected native shell Rust source files")

        for path in rs_files:
            prod = _strip_rust_tests_and_comments(path.read_text(encoding="utf-8")).lower()
            for phrase in FORBIDDEN_UX_STRINGS:
                self.assertNotIn(
                    phrase,
                    prod,
                    f"forbidden UX anti-pattern {phrase!r} found in {path.name}",
                )

        if LABWC_MENU.is_file():
            menu = LABWC_MENU.read_text(encoding="utf-8").lower()
            for phrase in FORBIDDEN_UX_STRINGS:
                self.assertNotIn(phrase, menu, f"forbidden UX anti-pattern {phrase!r} in menu.xml")

        quiet_src = SHELL_QUIET_PY.read_text(encoding="utf-8")
        self.assertIn("AD = re.compile", quiet_src)
        self.assertIn("WEB = re.compile", quiet_src)

    def test_neutral_firstboot_search_choice_no_preselected_engine(self) -> None:
        sp_rs = (SHELL_SRC / "search_provider.rs").read_text(encoding="utf-8")
        oobe_rs = (SHELL_SRC / "oobe.rs").read_text(encoding="utf-8")
        settings_rs = (SHELL_SRC / "settings.rs").read_text(encoding="utf-8")

        # Default search provider must be None (no pre-selected engine).
        self.assertRegex(
            sp_rs,
            r"#\[default\]\s*None,",
            "SearchProvider::None must be the #[default] variant",
        )
        self.assertIn("search_provider: SearchProvider::None", settings_rs)

        # Built-in providers must be strictly alphabetical by id and display name.
        prod_sp = sp_rs.split("#[cfg(test)]", 1)[0]
        ids = re.findall(r'id:\s*"([^"]+)"', prod_sp)
        names = re.findall(r'name:\s*"([^"]+)"', prod_sp)
        self.assertGreaterEqual(len(ids), 6, "expected neutral list of built-in search providers")
        self.assertEqual(ids, sorted(ids), "BUILTIN_PROVIDERS ids must be strictly alphabetical")
        self.assertEqual(
            [n.lower() for n in names],
            sorted(n.lower() for n in names),
            "BUILTIN_PROVIDERS names must be strictly alphabetical",
        )

        # OOBE search step must offer "Decide later" / "None" and never pre-select a provider.
        self.assertIn("Decide later", oobe_rs)
        self.assertIn("None, search this computer only", oobe_rs)
        self.assertIn("BUILTIN_PROVIDERS", oobe_rs)

    def test_no_forced_online_account_or_unsolicited_login_popups(self) -> None:
        oobe_rs = (SHELL_SRC / "oobe.rs").read_text(encoding="utf-8")

        # Local account only, email/@ rejected, all data-sharing off by default,
        # anonymous update checks separate and opt-out.
        for marker in (
            "diagnostic_reports: false,",
            "security_cloud_lookups: false,",
            "location_services: false,",
            "anonymous_update_checks: true,",
            "oobe_completed: false,",
            "account_type = local",
            "if s.contains('@')",
            "no email address or online account",
            "pub const MAX_OOBE_SCREENS: usize = 5;",
            "pub const MAX_OOBE_CLICKS: u32 = 6;",
            "pub const MAX_DEFAULT_PATH_CLICKS: u32 = 4;",
        ):
            self.assertIn(marker, oobe_rs, f"missing OOBE neutrality/privacy guard: {marker}")

        # No unsolicited login/sign-in popups anywhere in native shell production code.
        for path in sorted(SHELL_SRC.glob("*.rs")):
            prod = _strip_rust_tests_and_comments(path.read_text(encoding="utf-8")).lower()
            for popup in (
                "sign in to your account",
                "log in to continue",
                "enter your email",
                "cloud login",
            ):
                self.assertNotIn(
                    popup,
                    prod,
                    f"unsolicited login prompt {popup!r} found in {path.name}",
                )

    def test_ux_lessons_sections_5_and_6_contract_and_layout_options_preserved(self) -> None:
        self.assertTrue(UX_LESSONS_DOC.is_file(), "docs/research/OS_UX_LESSONS.md must exist")
        doc = UX_LESSONS_DOC.read_text(encoding="utf-8")
        self.assertIn("## 5. What WCOS adopts and avoids", doc)
        self.assertIn("## 6. Anti-patterns WCOS commits to never ship", doc)

        sec6 = doc.split("## 6. Anti-patterns WCOS commits to never ship", 1)[1].split("## 7.", 1)[0]
        numbered = re.findall(r"(?m)^\d+\.\s+", sec6)
        self.assertGreaterEqual(len(numbered), 12, "Section 6 must list all 12 anti-patterns")

        # Preserved layout options: all 4 taskbar edges + 3 built-in themes + single Settings app.
        settings_rs = (SHELL_SRC / "settings.rs").read_text(encoding="utf-8")
        theme_rs = (SHELL_SRC / "theme.rs").read_text(encoding="utf-8")
        for edge in ("Bottom", "Top", "Left", "Right"):
            self.assertIn(edge, settings_rs)
        for theme in ("Aurora", "GlassSilk", "DuskRidges"):
            self.assertIn(theme, theme_rs)

    def test_zero_network_imports_and_no_shell_network_crates(self) -> None:
        tree = ast.parse(pathlib.Path(__file__).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)

        cargo_toml = SHELL_CARGO.read_text(encoding="utf-8").lower()
        for crate in FORBIDDEN_RUST_NET_CRATES:
            self.assertNotRegex(
                cargo_toml,
                rf"(?m)^\s*{re.escape(crate)}\s*=",
                f"shell/native/Cargo.toml must not depend on network crate {crate}",
            )


if __name__ == "__main__":
    unittest.main()
