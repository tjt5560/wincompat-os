#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only keyboard-focus & AT-SPI naming/role completeness contract test.

Covers the three core desktop shell panels:
  - Settings / Personalization (`shell/native/src/personalize.rs`)
  - Compatibility Center (`shell/native/src/center.rs`)
  - Security Status (`shell/native/src/security_panel.rs`)

Verifies zero unnamed interactive controls, AT-SPI role/region completeness,
Tab/Shift+Tab/Enter/Escape keyboard-only navigation and deterministic initial
focus, and deterministic `GSK_RENDERER=cairo` startup without network access.
"""

import ast
import os
import pathlib
import re
import subprocess
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "shell" / "native" / "src"
TESTS_DIR = REPO_ROOT / "shell" / "native" / "tests"
SHELL_BIN = pathlib.Path("<box>/wcos-shell-build/target/release/wcos-shell")

PANEL_FILES = {
    "settings": SRC_DIR / "personalize.rs",
    "compat_center": SRC_DIR / "center.rs",
    "security_status": SRC_DIR / "security_panel.rs",
}

FORBIDDEN_NET_MODULES = frozenset(
    {"urllib", "http", "socket", "ftplib", "smtplib", "requests", "httpx", "aiohttp"}
)

# Interactive GTK4 widgets that have no intrinsic text label and must therefore
# declare an explicit AT-SPI accessible label via `update_property`.
LABEL_REQUIRED_WIDGET_RE = re.compile(
    r"let\s+(?:mut\s+)?(?P<var>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*"
    r"gtk::(?:Switch::new|Entry::new|SearchEntry::new|DropDown::from_strings|TextView::with_buffer)\("
)

# Label-less button constructors must not appear in the three panels.
LABELLESS_BUTTON_RE = re.compile(
    r"gtk::(?:Button|ToggleButton|CheckButton)::new\(\)"
)

# Button::with_label / ToggleButton::with_label must never pass an empty string literal.
EMPTY_BUTTON_LABEL_RE = re.compile(
    r'gtk::(?:Button|ToggleButton|CheckButton)::with_label\(\s*""\s*\)'
)


class TestPanelsKeyboardFocusAndAtspiContract(unittest.TestCase):
    def test_zero_unnamed_interactive_controls_across_three_panels(self) -> None:
        for panel_name, path in PANEL_FILES.items():
            src = path.read_text(encoding="utf-8")
            self.assertIsNone(
                LABELLESS_BUTTON_RE.search(src),
                f"{panel_name} ({path.name}) contains a label-less button constructor",
            )
            self.assertIsNone(
                EMPTY_BUTTON_LABEL_RE.search(src),
                f"{panel_name} ({path.name}) contains an empty button label",
            )
            for match in LABEL_REQUIRED_WIDGET_RE.finditer(src):
                var = match.group("var")
                prop_re = re.compile(
                    rf"\b{re.escape(var)}\s*\.\s*update_property\s*\(\s*&\s*\[\s*"
                    r"gtk::accessible::Property::Label\([^)]+\)",
                    re.DOTALL,
                )
                self.assertIsNotNone(
                    prop_re.search(src),
                    f"{panel_name} ({path.name}): interactive widget `{var}` is missing an AT-SPI Property::Label",
                )

    def test_atspi_roles_and_named_regions_completeness(self) -> None:
        for panel_name, path in PANEL_FILES.items():
            src = path.read_text(encoding="utf-8")
            self.assertRegex(
                src,
                r'const\s+TITLE:\s*&str\s*=\s*"[^"]+";',
                f"{panel_name}: missing non-empty TITLE constant",
            )
            self.assertIn("win.set_title(Some(TITLE));", src, f"{panel_name}: window title not set from TITLE")
            self.assertIn("win.set_hide_on_close(true);", src, f"{panel_name}: missing hide-on-close")

        sec_src = PANEL_FILES["security_status"].read_text(encoding="utf-8")
        self.assertIn(".accessible_role(gtk::AccessibleRole::Region)", sec_src)
        self.assertIn('gtk::accessible::Property::Label("Security status details")', sec_src)
        self.assertIn("scroll.set_focusable(true);", sec_src)

        center_src = PANEL_FILES["compat_center"].read_text(encoding="utf-8")
        for label in (
            "Open keyboard shortcuts and help",
            "Search Compatibility Center",
            "Compatibility Center apps",
            "Observed status",
            "Optional report note",
            "Redacted report JSON preview",
            "Opt in to save redacted report locally",
        ):
            self.assertRegex(
                center_src,
                rf'Property::Label\(\s*"{re.escape(label)}"',
                f"center.rs missing AT-SPI label {label!r}",
            )

        pers_src = PANEL_FILES["settings"].read_text(encoding="utf-8")
        for label in (
            "Custom wallpaper path",
            "Apply custom wallpaper",
            "Use theme default wallpaper",
            "Clear recent files history",
            "Web search provider",
            "Custom search URL template",
            "Apply custom search provider",
            "Open Keyboard Shortcuts and Help",
            "Open Compatibility Center",
            "Open Security and Firewall",
            "Reset to defaults",
        ):
            self.assertRegex(
                pers_src,
                rf'Property::Label\(\s*"{re.escape(label)}"',
                f"personalize.rs missing AT-SPI label {label!r}",
            )

    def test_keyboard_only_navigation_and_initial_focus_contract(self) -> None:
        pers_src = PANEL_FILES["settings"].read_text(encoding="utf-8")
        center_src = PANEL_FILES["compat_center"].read_text(encoding="utf-8")
        sec_src = PANEL_FILES["security_status"].read_text(encoding="utf-8")

        for panel_name, src in (
            ("settings", pers_src),
            ("compat_center", center_src),
            ("security_status", sec_src),
        ):
            self.assertIn("gtk::EventControllerKey::new()", src, f"{panel_name}: missing EventControllerKey")
            self.assertIn("gdk::Key::Escape", src, f"{panel_name}: missing Escape dismissal")
            self.assertIn(
                "glib::Propagation::Proceed",
                src,
                f"{panel_name}: key controller must propagate Tab/Shift+Tab/Enter to GTK4 focus chain",
            )
            self.assertNotIn("set_can_focus(false)", src, f"{panel_name}: unexpected focus trap")
            self.assertNotIn("set_focusable(false)", src, f"{panel_name}: unexpected focus trap")

        # Settings & Security Status explicitly prove Escape closes while Return/Tab proceed.
        for panel_name, src in (("settings", pers_src), ("security_status", sec_src)):
            self.assertIn("should_close_on_key(gdk::Key::Escape)", src, f"{panel_name}: missing Escape test")
            self.assertIn("should_close_on_key(gdk::Key::Return)", src, f"{panel_name}: missing Return test")

        # Compatibility Center: SearchEntry Escape clears query then closes; Enter activates row;
        # Report Issue dialog also handles Escape and grabs initial focus.
        self.assertIn("search.connect_stop_search(", center_src)
        self.assertIn("list.set_activate_on_single_click(false);", center_src)
        self.assertIn("row.grab_focus();", center_src)
        self.assertIn("self.search.grab_focus();", center_src)
        self.assertIn("dlg_esc.close();", center_src)
        self.assertIn("status_dropdown.grab_focus();", center_src)

        # Settings & Security Status grab deterministic initial focus on show().
        self.assertIn("btn.grab_focus();", pers_src)
        self.assertIn("self.scroll.grab_focus();", sec_src)

    def test_deterministic_gsk_renderer_cairo_startup_and_cli_flags(self) -> None:
        main_src = (SRC_DIR / "main.rs").read_text(encoding="utf-8")
        for flag in ("--show-personalization", "--show-center", "--show-security"):
            self.assertIn(flag, main_src, f"main.rs missing CLI flag {flag}")
        for action in (
            'ACTION_SHOW_PERSONALIZATION: &str = "show-personalization"',
            'ACTION_SHOW_CENTER: &str = "show-center"',
            'ACTION_SHOW_SECURITY: &str = "show-security"',
        ):
            self.assertIn(action, main_src, f"main.rs missing action {action}")

        # Verify GSK_RENDERER=cairo is pinned in the desktop systemd unit, smoke harness, and live tests.
        desktop_unit = (REPO_ROOT / "kernel/systemd-image/desktop/wcos-desktop.service").read_text(encoding="utf-8")
        self.assertIn("GSK_RENDERER=cairo", desktop_unit)

        shell_session = (REPO_ROOT / "testing/smoke/shell_session.py").read_text(encoding="utf-8")
        self.assertIn('"GSK_RENDERER": "cairo"', shell_session)

        for live_name in (
            "test_settings_privacy_about_live.py",
            "test_compat_center_ux_live.py",
            "test_state_recovery_live.py",
        ):
            live_src = (TESTS_DIR / live_name).read_text(encoding="utf-8")
            self.assertIn('"GSK_RENDERER": "cairo"', live_src, f"{live_name} missing GSK_RENDERER=cairo")

        # Verify Usage line advertises all three panel flags.
        usage_match = re.search(r'"Usage: wcos-shell \[[^"]+\]"', main_src)
        self.assertIsNotNone(usage_match, "main.rs missing Usage: wcos-shell line")
        usage_line = usage_match.group(0)
        for flag in ("--show-personalization", "--show-center", "--show-security"):
            self.assertIn(flag, usage_line)

        # Lightweight deterministic GSK_RENDERER=cairo startup probe when release binary is present.
        if SHELL_BIN.is_file() and os.access(SHELL_BIN, os.X_OK):
            env = os.environ.copy()
            env["GSK_RENDERER"] = "cairo"
            env.pop("DISPLAY", None)
            env.pop("WAYLAND_DISPLAY", None)
            r = subprocess.run(
                [str(SHELL_BIN), "--help"],
                env=env,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            # Without a Wayland/X11 display, GTK exits cleanly (non-signal) with no GL/Vulkan crash.
            self.assertGreaterEqual(r.returncode, 0, f"wcos-shell crashed with signal {-r.returncode}")
            combined = r.stdout + r.stderr
            self.assertNotIn("panic", combined.lower())
            self.assertNotIn("vulkan", combined.lower())
            self.assertNotIn("glx", combined.lower())

    def test_spdx_safe_rust_and_zero_network_invariants(self) -> None:
        for panel_name, path in PANEL_FILES.items():
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src, f"{panel_name}: missing MPL-2.0 SPDX")
            self.assertIsNone(re.search(r"\bunsafe\b", src), f"{panel_name}: unsafe code is forbidden")

        self_path = pathlib.Path(__file__).resolve()
        self_src = self_path.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", self_src)
        tree = ast.parse(self_src, filename=str(self_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES)


if __name__ == "__main__":
    unittest.main()
