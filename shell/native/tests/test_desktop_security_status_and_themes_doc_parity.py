#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 6: desktop security status (DN-0001 / F1-F17) & desktop themes doc parity.

Host-only, offline, zero-network verification that:
1. `docs/design-notes/DN-0001-desktop-security-status.md` matches `shell/native/src/security_status.rs`
   and `security_panel.rs` on D-Bus contract constants, bounds (`<= 8` entries/names, 30 s timeout),
   all 10 plain-language status strings, plain-text-only rendering (`set_use_markup(false)`), and
   absence of "You're protected".
2. `docs/security/DESKTOP_STATUS_TEST_CASES.md` documents all 17 Shell-owned desktop cases (F1-F17)
   and `shell/native/src/security_status.rs` carries matching unit test coverage.
3. `docs/design/DESKTOP_THEMES.md` matches `shell/native/src/{theme.rs,oobe.rs,personalize.rs,settings.rs}`
   on the 3 original themes (`Aurora` dark default, `Glass Silk` light, `Dusk Ridges` dark),
   custom local wallpaper support, and `reduce_motion`.
4. Static AST and source checks confirm zero network imports and zero remote URLs.
"""

from __future__ import annotations

import ast
import pathlib
import re
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
SHELL_SRC = REPO / "shell" / "native" / "src"
DN0001_DOC = REPO / "docs" / "design-notes" / "DN-0001-desktop-security-status.md"
CASES_DOC = REPO / "docs" / "security" / "DESKTOP_STATUS_TEST_CASES.md"
THEMES_DOC = REPO / "docs" / "design" / "DESKTOP_THEMES.md"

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


class TestDesktopSecurityStatusAndThemesDocParity(unittest.TestCase):
    def test_dn0001_security_status_contract_and_plain_language_copy_parity(self) -> None:
        self.assertTrue(DN0001_DOC.is_file(), "DN-0001-desktop-security-status.md must exist")
        dn = DN0001_DOC.read_text(encoding="utf-8")
        status_rs = (SHELL_SRC / "security_status.rs").read_text(encoding="utf-8")
        panel_rs = (SHELL_SRC / "security_panel.rs").read_text(encoding="utf-8")

        self.assertIn("- status: accepted", dn)

        # Contract identifiers and limits.
        for rs_token in (
            'pub const BUS_NAME: &str = "org.wcos.Security1";',
            'pub const OBJECT_PATH: &str = "/org/wcos/Security1";',
            'pub const INTERFACE: &str = "org.wcos.Security1";',
            'pub const METHOD_GET_STATUS: &str = "GetStatus";',
            'pub const SIGNAL_STATUS_CHANGED: &str = "StatusChanged";',
            "pub const CALL_TIMEOUT_MS: u64 = 30_000;",
            "const MAX_ENTRIES: usize = 8;",
            "const MAX_NAMES: usize = 8;",
        ):
            self.assertIn(rs_token, status_rs, f"missing DN-0001 constant in security_status.rs: {rs_token}")

        # Exact plain-language copy parity between DN-0001 and security_status.rs.
        expected_copy = (
            ("MSG_STARTING", "Scanner starting. Windows apps wait until it's ready."),
            ("MSG_READY", "Scanner ready. Windows apps are checked before they start."),
            ("MSG_BLOCKED", "Scanner problem. Windows apps can't start."),
            ("MSG_UNAVAILABLE", "Security status unavailable."),
            ("MSG_BUILTIN_DEFS", "Built-in definitions"),
            ("MSG_OUT_OF_DATE", "Out of date"),
            ("MSG_AGE_UNKNOWN", "Age unknown"),
            ("MSG_NOTHING_DETECTED", "Nothing detected so far"),
            ("MSG_HISTORY_UNAVAILABLE", "Detection history unavailable"),
            ("MSG_OLDER_DROPPED", "Some older detections aren't shown"),
        )
        for const_name, text in expected_copy:
            self.assertIn(text, dn, f"DN-0001 missing documented copy: {text!r}")
            self.assertIn(
                f'pub const {const_name}: &str = "{text}";',
                status_rs,
                f"security_status.rs drifted on {const_name}",
            )

        # Plain text only (no markup) and never claims "You're protected".
        self.assertIn("l.set_use_markup(false);", panel_rs)
        self.assertNotIn("you're protected", status_rs.lower())
        self.assertNotIn("you're protected", panel_rs.lower())
        # Local 60-second timer for F11 "Out of date" without a new D-Bus call.
        self.assertIn("Duration::from_secs(60)", panel_rs)

    def test_desktop_status_test_cases_f1_to_f17_coverage_parity(self) -> None:
        self.assertTrue(CASES_DOC.is_file(), "DESKTOP_STATUS_TEST_CASES.md must exist")
        cases = CASES_DOC.read_text(encoding="utf-8")
        status_rs = (SHELL_SRC / "security_status.rs").read_text(encoding="utf-8")

        # All 17 Shell-owned fake cases F1..F17 must be listed in DESKTOP_STATUS_TEST_CASES.md.
        for n in range(1, 18):
            self.assertRegex(
                cases,
                rf"(?m)^\|\s*F{n}\s*\|",
                f"DESKTOP_STATUS_TEST_CASES.md missing row F{n}",
            )

        # Cross-link between DN-0001 and DESKTOP_STATUS_TEST_CASES.md must resolve.
        dn = DN0001_DOC.read_text(encoding="utf-8")
        self.assertIn("../security/DESKTOP_STATUS_TEST_CASES.md", dn)
        self.assertIn("../design-notes/DN-0001-desktop-security-status.md", cases)

        # security_status.rs must carry #[cfg(test)] unit tests covering key F-cases.
        self.assertIn("#[cfg(test)]", status_rs)
        test_part = status_rs.split("#[cfg(test)]", 1)[1]
        for marker in ("f11", "f12", "f13", "f14", "f15", "f16"):
            self.assertIn(marker, test_part.lower(), f"security_status.rs tests missing {marker.upper()}")

    def test_desktop_themes_doc_metadata_and_requirements_parity(self) -> None:
        self.assertTrue(THEMES_DOC.is_file(), "docs/design/DESKTOP_THEMES.md must exist")
        doc = THEMES_DOC.read_text(encoding="utf-8")
        theme_rs = (SHELL_SRC / "theme.rs").read_text(encoding="utf-8")
        oobe_rs = (SHELL_SRC / "oobe.rs").read_text(encoding="utf-8")
        personalize_rs = (SHELL_SRC / "personalize.rs").read_text(encoding="utf-8")
        settings_rs = (SHELL_SRC / "settings.rs").read_text(encoding="utf-8")

        # Canonical order in DESKTOP_THEMES.md: Aurora (dark), Glass Silk (light), Dusk Ridges (dark).
        idx_aurora = doc.index("**Aurora** (dark)")
        idx_glass = doc.index("**Glass Silk** (light)")
        idx_dusk = doc.index("**Dusk Ridges** (dark)")
        self.assertLess(idx_aurora, idx_glass)
        self.assertLess(idx_glass, idx_dusk)

        # Matching Rust enum variants, slugs, and Aurora default in theme.rs,
        # plus human display labels in oobe.rs and personalize.rs.
        self.assertRegex(theme_rs, r"#\[default\]\s*Aurora,")
        for marker in ("Aurora", "GlassSilk", "DuskRidges", '"aurora"', '"glass-silk"', '"dusk-ridges"'):
            self.assertIn(marker, theme_rs, f"theme.rs missing {marker}")
        for label in ("Aurora", "Glass Silk", "Dusk Ridges"):
            self.assertIn(label, oobe_rs, f"oobe.rs missing display label {label}")
            self.assertIn(label, personalize_rs, f"personalize.rs missing display label {label}")

        # First-run preview (OOBE), live Personalize preview, custom wallpaper, and reduce-motion.
        self.assertIn("Aurora", oobe_rs)
        self.assertIn("Theme", personalize_rs)
        self.assertIn("wallpaper", personalize_rs.lower())
        self.assertIn("pub reduce_motion: bool", settings_rs)
        self.assertIn("reduce-motion", doc.lower())

    def test_zero_network_static_checks(self) -> None:
        tree = ast.parse(pathlib.Path(__file__).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)

        for path in (
            DN0001_DOC,
            CASES_DOC,
            THEMES_DOC,
            SHELL_SRC / "security_status.rs",
            SHELL_SRC / "security_panel.rs",
        ):
            low = path.read_text(encoding="utf-8").lower()
            for scheme in ("http://", "https://", "ws://", "wss://"):
                self.assertNotIn(scheme, low, f"unexpected network URL {scheme!r} in {path.name}")


if __name__ == "__main__":
    unittest.main()
