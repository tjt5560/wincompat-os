#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Phase 6 parity test for shell/M1_SPEC.md, docs/adr/0003-shell-on-wayland.md,
and docs/decisions/D-0013..D-0016 against shell/ code and configs.

Verifies the native Wayland/GTK 4 shell contract, P1-P13 personalization defaults,
and optional/off-by-default local AI UX boundaries with zero network access and no QEMU.
"""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SHELL_DIR = REPO_ROOT / "shell"
SHELL_NATIVE = SHELL_DIR / "native"
SHELL_SRC = SHELL_NATIVE / "src"
SHELL_SESSION = SHELL_DIR / "session"
SHELL_MOCKUP = SHELL_DIR / "mockup"

DOC_M1 = SHELL_DIR / "M1_SPEC.md"
DOC_ADR0003 = REPO_ROOT / "docs" / "adr" / "0003-shell-on-wayland.md"
DOC_D0013 = REPO_ROOT / "docs" / "decisions" / "D-0013-local-ai-optional-package.md"
DOC_D0014 = REPO_ROOT / "docs" / "decisions" / "D-0014-installer-recommends-optional-packages.md"
DOC_D0015 = REPO_ROOT / "docs" / "decisions" / "D-0015-friendly-assistant-interface.md"
DOC_D0016 = REPO_ROOT / "docs" / "decisions" / "D-0016-live-usb-ai-off-by-default.md"

NETWORK_MODULES = frozenset(
    {
        "aiohttp",
        "ftplib",
        "http",
        "httpx",
        "requests",
        "smtplib",
        "socket",
        "ssl",
        "urllib",
    }
)

URL_SCHEME_RE = re.compile(r"\b(?:https?|wss?)://", re.IGNORECASE)
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


def _strip_rust_tests_and_comments(src: str) -> str:
    """Return production Rust source prior to #[cfg(test)] with // comments stripped."""
    prod = src.split("#[cfg(test)]", 1)[0]
    return "\n".join(line for line in prod.splitlines() if not line.lstrip().startswith("//"))


class TestShellM1Adr0003AndUxDecisionsParity(unittest.TestCase):
    def test_shell_m1_spec_components_and_p1_to_p13_parity(self) -> None:
        self.assertTrue(DOC_M1.is_file(), "missing shell/M1_SPEC.md")
        m1 = DOC_M1.read_text(encoding="utf-8")

        for expected in (
            "`wcos-panel`",
            "`wcos-start`",
            "`wcos-desktop`",
            "`wcos-explorer`",
            "ADR-0003 accepted with GTK 4",
            "No ads, suggestions or network calls from the shell",
            "The mockup is UX evidence, not product code.",
        ):
            self.assertIn(expected, m1, f"shell/M1_SPEC.md missing: {expected}")

        # Verify P1 through P13 rows are all present in section 6.
        for n in range(1, 14):
            self.assertRegex(
                m1,
                re.compile(rf"^\|\s*P{n}\s*\|", re.MULTILINE),
                f"shell/M1_SPEC.md missing criterion P{n}",
            )

        # P1-P3: all four screen edges in geometry.rs.
        geom_rs = (SHELL_SRC / "geometry.rs").read_text(encoding="utf-8")
        for edge in ("Bottom", "Top", "Left", "Right"):
            self.assertIn(edge, geom_rs, f"geometry.rs missing edge {edge}")

        # P4-P9: settings defaults & privacy/search toggles in settings.rs.
        settings_rs = (SHELL_SRC / "settings.rs").read_text(encoding="utf-8")
        for expected in (
            "taskbar: Edge::Bottom,",
            "combine_buttons: true,",
            "show_recommended: false,",
            "hide_recent_files: false,",
            "search_provider: SearchProvider::None,",
        ):
            self.assertIn(expected, settings_rs, f"settings.rs missing: {expected}")

        # P10 & Explorer components exist as native Rust modules.
        for mod in ("personalize.rs", "explorer.rs", "fsops.rs", "address.rs", "start.rs"):
            self.assertTrue((SHELL_SRC / mod).is_file(), f"missing native shell module: {mod}")

        # Keyboard bindings in labwc/rc.xml match M1 acceptance criterion 5.
        rc_xml = (SHELL_SESSION / "labwc" / "rc.xml").read_text(encoding="utf-8")
        for key in ('key="Super_L"', 'key="W-e"', 'key="A-Tab"', 'key="A-F4"'):
            self.assertIn(key, rc_xml, f"labwc/rc.xml missing M1 keybind: {key}")

        # Mockup screenshot baselines named in M1_SPEC exist.
        for img in ("screenshot-start-open.png", "screenshot-desktop.png"):
            self.assertTrue(
                (SHELL_MOCKUP / "baseline" / img).is_file(),
                f"missing mockup baseline: {img}",
            )

    def test_adr0003_wayland_gtk4_toolkit_parity(self) -> None:
        self.assertTrue(DOC_ADR0003.is_file(), "missing docs/adr/0003-shell-on-wayland.md")
        adr = DOC_ADR0003.read_text(encoding="utf-8")
        for expected in (
            "Status: **accepted**, Dec 22, 2026, with GTK 4 and gtk4-layer-shell",
            "final-20261222",
            "**84.6**",
            "**G4 fails**",
            "wlr-layer-shell",
            "wlr-foreign-toplevel-management",
            "LGPL-2.1+",
        ):
            self.assertIn(expected, adr, f"ADR-0003 missing: {expected}")

        cargo = (SHELL_NATIVE / "Cargo.toml").read_text(encoding="utf-8")
        for expected in (
            'gtk4 = { version = "=0.10.3", features = ["v4_18"] }',
            'gtk4-layer-shell = "=0.7.1"',
            'gdk4-wayland = { version = "=0.10.3", features = ["wayland_crate"] }',
            'wayland-client = "=0.31.15"',
            'wayland-protocols-wlr = { version = "=0.3.12", features = ["client"] }',
        ):
            self.assertIn(expected, cargo, f"Cargo.toml missing ADR-0003 dep: {expected}")

        cargo_lower = cargo.lower()
        for forbidden in ("iced", "slint", "webkit", "webview", "qt"):
            self.assertNotIn(forbidden, cargo_lower, f"unexpected rejected toolkit {forbidden!r} in Cargo.toml")

        toplevels_rs = (SHELL_SRC / "toplevels.rs").read_text(encoding="utf-8")
        self.assertIn("zwlr_foreign_toplevel_manager_v1", toplevels_rs)

        session_sh = (SHELL_SESSION / "wcos-desktop-session").read_text(encoding="utf-8")
        self.assertIn("unset DISPLAY XAUTHORITY", session_sh)
        self.assertIn("WAYLAND_DISPLAY", session_sh)

    def test_d0013_to_d0016_optional_ai_ux_defaults_parity(self) -> None:
        checks = (
            (DOC_D0013, "D-0013", ("not part of the base install", "off by default")),
            (DOC_D0014, "D-0014", ("Recommended for this PC", "never pre-selected", "nothing sent off the PC")),
            (DOC_D0015, "D-0015", ("friendly, built-in interface", "screen-reader support", "shell's design language")),
            (DOC_D0016, "D-0016", ("off by default when the live USB boots", "trust notice")),
        )
        for doc, did, phrases in checks:
            self.assertTrue(doc.is_file(), f"missing {doc}")
            text = doc.read_text(encoding="utf-8")
            self.assertIn(f"- id: {did}", text)
            self.assertIn("- owner: tjt5560", text)
            self.assertIn("- status: accepted", text)
            for phrase in phrases:
                self.assertIn(phrase, text, f"{did} missing expected clause: {phrase!r}")

        # Local-only hardware check module exists (D-0014).
        self.assertTrue((SHELL_SRC / "hwcheck.rs").is_file(), "missing shell/native/src/hwcheck.rs")

        # OOBE & install handoff have zero pre-selected AI packages or assistant toggles.
        for name in ("oobe.rs", "install_handoff.rs"):
            prod = _strip_rust_tests_and_comments((SHELL_SRC / name).read_text(encoding="utf-8")).lower()
            for token in ("ai_memory", "ai_assistant", "local_model", "wcos-ai"):
                self.assertNotIn(token, prod, f"unexpected AI token {token!r} in {name}")

        # Live session launcher starts only app-display and wcos-shell, never an AI daemon (D-0016).
        session_sh = (SHELL_SESSION / "wcos-desktop-session").read_text(encoding="utf-8").lower()
        for token in ("wcos-ai", "llama", "gguf", "assistant"):
            self.assertNotIn(token, session_sh, f"live session must not start AI service {token!r}")

    def test_markdown_relative_links_resolve(self) -> None:
        docs = (DOC_M1, DOC_ADR0003, DOC_D0013, DOC_D0014, DOC_D0015, DOC_D0016)
        for doc in docs:
            text = doc.read_text(encoding="utf-8")
            for target in MD_LINK_RE.findall(text):
                if target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                rel_path = target.split("#", 1)[0]
                if not rel_path:
                    continue
                resolved = (doc.parent / rel_path).resolve()
                self.assertTrue(
                    resolved.exists(),
                    f"broken relative link {target!r} in {doc.relative_to(REPO_ROOT)}",
                )

    def test_zero_network_static_checks(self) -> None:
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=__file__)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    self.assertNotIn(top, NETWORK_MODULES, f"network import forbidden: {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".", 1)[0]
                self.assertNotIn(top, NETWORK_MODULES, f"network import forbidden: {node.module}")

        for name in ("hwcheck.rs", "personalize.rs", "toplevels.rs", "geometry.rs"):
            prod = _strip_rust_tests_and_comments((SHELL_SRC / name).read_text(encoding="utf-8"))
            self.assertNotIn("std::net", prod, f"std::net forbidden in {name}")
            self.assertIsNone(
                URL_SCHEME_RE.search(prod),
                f"literal URL scheme found in production code of {name}",
            )


if __name__ == "__main__":
    unittest.main()
