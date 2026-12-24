#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract test for Security Status & Privacy Indicators (`P7-09`).

Verifies:
  - Plain-language degraded/recovery banners in `security_panel.rs` and `privacy_tray.rs`
    with zero raw errno or D-Bus jargon, plus fail-closed symlink/size/non-regular refusal.
  - Camera, microphone, location, and screen-capture indicator states (`Quiet`, `Active`,
    `Degraded`) and `wcos-privacy-indicators-v1` parity with `privacy_indicators.py`.
  - Accessible labels and AT-SPI `Region` roles on `SecurityPanel` and its recovery notice,
    plus accessible status banners and HiDPI/theme fallback metrics in `privacy_tray.rs`.
  - Keyboard-only navigation (`Escape`, `F1`, `scroll.grab_focus()`, `Up`/`Down`/
    `OpenSecurityCenter`/`Escape` in `PrivacyTrayFocusState`).
  - Strict `MPL-2.0` SPDX, safe Rust (zero `unsafe`), and zero-network invariants.
"""

from __future__ import annotations

import ast
import importlib.util
import pathlib
import re
import sys
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
SECURITY_PANEL_RS = REPO_ROOT / "shell" / "native" / "src" / "security_panel.rs"
PRIVACY_TRAY_RS = REPO_ROOT / "shell" / "native" / "src" / "privacy_tray.rs"
MAIN_RS = REPO_ROOT / "shell" / "native" / "src" / "main.rs"
PRIVACY_INDICATORS_PY = REPO_ROOT / "security" / "scanner-proto" / "privacy_indicators.py"

FORBIDDEN_NET_MODULES = frozenset(
    {"urllib", "http", "socket", "ftplib", "smtplib", "requests", "httpx", "aiohttp"}
)

RAW_JARGON = (
    "os error",
    "errno",
    "EACCES",
    "ENOENT",
    "EROFS",
    "ELOOP",
    "org.freedesktop.DBus",
    "GDBus",
    "zbus",
)


def _rust_prod_code(path: pathlib.Path) -> str:
    return path.read_text(encoding="utf-8").split("#[cfg(test)]", 1)[0]


def _load_privacy_indicators_py():
    spec = importlib.util.spec_from_file_location("wcos_privacy_indicators_py", str(PRIVACY_INDICATORS_PY))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestSecurityStatusAndPrivacyIndicatorsContract(unittest.TestCase):
    def test_plain_language_degraded_and_recovery_banners_without_errno_or_dbus_jargon(self) -> None:
        sp_prod = _rust_prod_code(SECURITY_PANEL_RS)
        pt_prod = _rust_prod_code(PRIVACY_TRAY_RS)

        # SecurityPanel recovery banner & fail-closed snapshot inspection.
        for snippet in (
            'plain_label("wcos-app-name", "Safe fallback active")',
            "pub(crate) fn inspect_snapshot_file(",
            "fn local_snapshot_recovery_notice(",
            "meta.file_type().is_symlink()",
            "!meta.file_type().is_file()",
            "meta.len() > MAX_SNAPSHOT_BYTES",
            "Fail-closed protection defaults remain in place",
        ):
            self.assertIn(snippet, sp_prod, f"security_panel.rs missing {snippet!r}")

        # PrivacyTray fail-closed degraded states.
        for snippet in (
            "meta.file_type().is_symlink()",
            "!meta.is_file()",
            "meta.len() > MAX_PRIVACY_JSON_BYTES",
            "PrivacyBadge::Degraded",
            '"Privacy indicator degraded"',
        ):
            self.assertIn(snippet, pt_prod, f"privacy_tray.rs missing {snippet!r}")

        # Extract all string literals from production code of both modules and verify zero raw jargon.
        for name, prod in (("security_panel.rs", sp_prod), ("privacy_tray.rs", pt_prod)):
            literals = re.findall(r'"([^"\\]*(?:\\.[^"\\]*)*)"', prod)
            self.assertTrue(literals, f"{name} had no string literals")
            for lit in literals:
                for jargon in RAW_JARGON:
                    self.assertNotIn(jargon, lit, f"{name} user-facing literal leaks jargon {jargon!r}: {lit!r}")
                self.assertNotIn("D-Bus", lit, f"{name} user-facing literal leaks D-Bus jargon: {lit!r}")

    def test_camera_mic_location_screen_capture_indicator_states_and_schema_parity(self) -> None:
        pt_prod = _rust_prod_code(PRIVACY_TRAY_RS)
        pi_py = _load_privacy_indicators_py()
        main_prod = _rust_prod_code(MAIN_RS)

        self.assertIn(f'pub const SCHEMA_ID: &str = "{pi_py.SCHEMA_ID}";', pt_prod)
        self.assertIn(
            f'pub const DEFAULT_PRIVACY_INDICATORS_PATH: &str = "{pi_py.DEFAULT_STATE_PATH}";',
            pt_prod,
        )
        self.assertIn('obj_get(&root, "telemetry_enabled").and_then(val_bool) != Some(false)', pt_prod)

        # All four privacy channels (mic, camera, location, screen capture) must be supported.
        for pair in (
            '("microphone", "Mic")',
            '("camera", "Camera")',
            '("location", "Location")',
            '("screen_capture", "Screen")',
        ):
            self.assertIn(pair, pt_prod, f"privacy_tray.rs missing channel definition {pair}")

        # Producer channels from privacy_indicators.py must all be a subset of privacy_tray.rs channels.
        for producer_ch in pi_py.CHANNELS:
            self.assertIn(f'"{producer_ch}"', pt_prod, f"privacy_tray.rs missing producer channel {producer_ch!r}")

        # Tray badge states & main.rs wiring.
        for variant in ("Quiet,", "Active {", "Degraded {"):
            self.assertIn(variant, pt_prod, f"PrivacyBadge missing variant {variant!r}")
        self.assertIn("privacy_tray::load_default().tray_lines()", main_prod)

    def test_accessible_labels_and_named_regions_in_security_panel_and_privacy_tray(self) -> None:
        sp_prod = _rust_prod_code(SECURITY_PANEL_RS)
        pt_prod = _rust_prod_code(PRIVACY_TRAY_RS)

        for snippet in (
            'pub const TITLE: &str = "Security Status";',
            "win.set_title(Some(TITLE));",
            "win.set_hide_on_close(true);",
            "l.set_use_markup(false);",
            ".accessible_role(gtk::AccessibleRole::Region)",
            'Property::Label("Security status details")',
            '"Security status recovery notice"',
            "scroll.set_focusable(true);",
        ):
            self.assertIn(snippet, sp_prod, f"security_panel.rs missing a11y requirement {snippet!r}")

        self.assertIsNone(
            re.search(r"gtk::(?:Button|ToggleButton|CheckButton)::new\(\)", sp_prod),
            "security_panel.rs must not contain label-less buttons",
        )

        for snippet in (
            "pub fn accessible_status_banner(&self) -> String",
            '"No apps are using your microphone, camera, or screen right now."',
            '"Privacy indicator degraded:',
            "pub struct PrivacyTrayLayoutMetrics",
            "pub fn for_scale(",
        ):
            self.assertIn(snippet, pt_prod, f"privacy_tray.rs missing a11y/layout helper {snippet!r}")

    def test_keyboard_only_navigation_and_deterministic_focus(self) -> None:
        sp_full = SECURITY_PANEL_RS.read_text(encoding="utf-8")
        pt_full = PRIVACY_TRAY_RS.read_text(encoding="utf-8")

        # SecurityPanel keyboard navigation & deterministic focus on show().
        for snippet in (
            "gtk::EventControllerKey::new()",
            "if should_close_on_key(key)",
            "key == gdk::Key::Escape",
            "key == gdk::Key::F1",
            'activate_action("show-shortcuts", None)',
            "self.scroll.grab_focus();",
            "fn escape_closes_security_panel_and_other_keys_proceed()",
            "fn snapshot_file_inspection_fails_closed_with_plain_language_notice()",
        ):
            self.assertIn(snippet, sp_full, f"security_panel.rs missing keyboard/test contract {snippet!r}")

        # PrivacyTray keyboard navigation & 4-channel unit test coverage.
        for snippet in (
            "pub enum PrivacyTrayNavKey",
            "Up,",
            "Down,",
            "OpenSecurityCenter,",
            "Escape,",
            "pub fn handle_key(&mut self, key: PrivacyTrayNavKey, badge: &PrivacyBadge) -> bool",
            "fn privacy_tray_keyboard_nav_banners_and_hidpi_theme_fallback_work()",
            "fn all_four_channels_including_location_and_keyboard_navigation_work()",
        ):
            self.assertIn(snippet, pt_full, f"privacy_tray.rs missing keyboard/test contract {snippet!r}")

    def test_spdx_safe_rust_and_zero_network_invariants(self) -> None:
        this_file = pathlib.Path(__file__).resolve()
        for path in (SECURITY_PANEL_RS, PRIVACY_TRAY_RS, this_file):
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"{path.name} missing MPL-2.0 SPDX")

        for rs_path in (SECURITY_PANEL_RS, PRIVACY_TRAY_RS):
            src = rs_path.read_text(encoding="utf-8")
            code_only = "\n".join(
                line.split("//", 1)[0] for line in src.splitlines()
            )
            self.assertIsNone(re.search(r"\bunsafe\b", code_only), f"{rs_path.name} must contain zero unsafe code")
            for forbidden in ("std::net", "reqwest", "http://", "https://", "ws://", "wss://"):
                self.assertNotIn(forbidden, src, f"{rs_path.name} contains forbidden network token {forbidden!r}")

        tree = ast.parse(this_file.read_text(encoding="utf-8"), filename=str(this_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES)


if __name__ == "__main__":
    unittest.main()
