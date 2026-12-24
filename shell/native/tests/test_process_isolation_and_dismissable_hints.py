#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 6 (FUTURE_STRUCTURE Areas 2 & 5): process isolation, 1-step help, and dismissable hints.

Host-only, offline, zero-network verification that:
1. The file manager (`wcos-explorer`) runs in an isolated process outside `wcos-shell`, so a file
   manager crash does not take down the taskbar, Start menu, or desktop session.
2. `wcos-desktop-session` supervises `wcos-shell` with automatic restart on crash and a bounded
   crash-loop limit (`MAX_CRASHES=3` within `WINDOW=60` s).
3. Every settings and system panel exposes 1-step offline contextual help (`F1` / Shortcuts button)
   with zero remote URLs.
4. Dismissed hints, first-boot onboarding, recovery banners, and tray notices persist or stay quiet
   without nagging across reloads.
5. Static AST confirms zero network imports.
"""

from __future__ import annotations

import ast
import os
import pathlib
import stat
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
SHELL_SRC = REPO / "shell" / "native" / "src"
CARGO_TOML = REPO / "shell" / "native" / "Cargo.toml"
SESSION_SCRIPT = REPO / "shell" / "session" / "wcos-desktop-session"
LABWC_RC = REPO / "shell" / "session" / "labwc" / "rc.xml"
EXPLORER_DESKTOP = REPO / "shell" / "session" / "applications" / "wcos-explorer.desktop"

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


def _make_executable(path: pathlib.Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


class TestProcessIsolationAndDismissableHints(unittest.TestCase):
    def test_file_manager_is_isolated_process_and_crash_does_not_kill_shell_session(self) -> None:
        cargo = CARGO_TOML.read_text(encoding="utf-8")
        main_rs = (SHELL_SRC / "main.rs").read_text(encoding="utf-8")
        local_files_rs = (SHELL_SRC / "local_files.rs").read_text(encoding="utf-8")
        start_rs = (SHELL_SRC / "start.rs").read_text(encoding="utf-8")
        rc_xml = LABWC_RC.read_text(encoding="utf-8")
        desktop = EXPLORER_DESKTOP.read_text(encoding="utf-8")

        # Separate binaries: wcos-shell never compiles the explorer UI in-process.
        self.assertIn('name = "wcos-shell"', cargo)
        self.assertTrue((SHELL_SRC / "bin" / "wcos-explorer.rs").is_file())
        self.assertNotIn("mod explorer;", main_rs)

        # Out-of-process spawn from shell surfaces and compositor shortcut.
        self.assertIn('Command::new("wcos-explorer")', local_files_rs)
        self.assertIn(".spawn()", local_files_rs)
        self.assertIn('Command::new("wcos-explorer")', start_rs)
        self.assertIn(".spawn()", start_rs)
        self.assertIn("env -u DISPLAY /usr/bin/wcos-explorer", rc_xml)
        self.assertIn("Exec=/usr/bin/wcos-explorer %f", desktop)

        # Live subprocess isolation check: a crashing wcos-explorer child (exit 139)
        # must leave wcos-shell and wcos-desktop-session alive with zero shell restarts.
        with tempfile.TemporaryDirectory(prefix="wcos-iso-") as td:
            tmp = pathlib.Path(td)
            count_file = tmp / "shell_runs.txt"
            marker_file = tmp / "shell_survived.txt"
            mock_explorer = tmp / "mock-explorer.sh"
            mock_shell = tmp / "mock-shell.sh"
            mock_display = tmp / "mock-app-display.sh"

            _make_executable(mock_display, "#!/bin/sh\nexec sleep 30\n")
            _make_executable(mock_explorer, "#!/bin/sh\nexit 139\n")
            _make_executable(
                mock_shell,
                "#!/bin/sh\n"
                f'printf "run\\n" >> "{count_file}"\n'
                f'"{mock_explorer}"\n'
                "exp_rc=$?\n"
                f'printf "explorer_rc=%s\\n" "$exp_rc" > "{marker_file}"\n'
                "exit 0\n",
            )

            env = os.environ.copy()
            env.update(
                {
                    "WAYLAND_DISPLAY": "wayland-wcos-isolation-test",
                    "XDG_RUNTIME_DIR": str(tmp),
                    "WCOS_SHELL_CMD": str(mock_shell),
                    "WCOS_APP_DISPLAY_CMD": str(mock_display),
                }
            )
            proc = subprocess.run(
                [str(SESSION_SCRIPT)],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"session failed: {proc.stderr}")
            self.assertEqual(count_file.read_text(encoding="utf-8").splitlines(), ["run"])
            self.assertEqual(marker_file.read_text(encoding="utf-8").strip(), "explorer_rc=139")

    def test_session_supervises_shell_crash_recovery_and_caps_crash_loop(self) -> None:
        script_src = SESSION_SCRIPT.read_text(encoding="utf-8")
        for token in (
            "MAX_CRASHES=3",
            "WINDOW=60",
            "compositor_alive()",
            'if [ "$rc" -eq 0 ]; then',
            'if [ "$rc" -eq 129 ] || [ "$rc" -eq 130 ] || [ "$rc" -eq 143 ]; then',
            'if [ "$n" -gt "$MAX_CRASHES" ]; then',
        ):
            self.assertIn(token, script_src)

        # Live supervision check: if wcos-shell crashes once (exit 1), wcos-desktop-session
        # restarts it automatically and exits 0 once the recovered shell ends cleanly.
        with tempfile.TemporaryDirectory(prefix="wcos-sup-") as td:
            tmp = pathlib.Path(td)
            count_file = tmp / "shell_runs.txt"
            mock_shell = tmp / "mock-shell.sh"
            mock_display = tmp / "mock-app-display.sh"

            _make_executable(mock_display, "#!/bin/sh\nexec sleep 30\n")
            _make_executable(
                mock_shell,
                "#!/bin/sh\n"
                f'printf "run\\n" >> "{count_file}"\n'
                f'runs=$(wc -l < "{count_file}")\n'
                'if [ "$runs" -eq 1 ]; then exit 1; fi\n'
                "exit 0\n",
            )

            env = os.environ.copy()
            env.update(
                {
                    "WAYLAND_DISPLAY": "wayland-wcos-supervision-test",
                    "XDG_RUNTIME_DIR": str(tmp),
                    "WCOS_SHELL_CMD": str(mock_shell),
                    "WCOS_APP_DISPLAY_CMD": str(mock_display),
                }
            )
            proc = subprocess.run(
                [str(SESSION_SCRIPT)],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"session failed: {proc.stderr}")
            self.assertEqual(len(count_file.read_text(encoding="utf-8").splitlines()), 2)
            self.assertIn("the shell crashed (status 1); starting it again", proc.stderr)

    def test_one_step_contextual_help_reachable_from_every_settings_page(self) -> None:
        # Settings & Personalize (theme, wallpaper, search provider, privacy, accessibility)
        personalize = (SHELL_SRC / "personalize.rs").read_text(encoding="utf-8")
        for token in (
            'gtk::Button::with_label("Keyboard shortcuts (F1)")',
            'activate_action("show-shortcuts", None)',
            "gdk::Key::F1",
        ):
            self.assertIn(token, personalize)

        # Compatibility Center
        center = (SHELL_SRC / "center.rs").read_text(encoding="utf-8")
        for token in (
            'gtk::Button::with_label("Shortcuts")',
            '"Open keyboard shortcuts and help"',
            "gdk::Key::F1",
            "c.open_shortcuts();",
        ):
            self.assertIn(token, center)

        # Security Status panel
        security_panel = (SHELL_SRC / "security_panel.rs").read_text(encoding="utf-8")
        self.assertIn("gdk::Key::F1", security_panel)
        self.assertIn('activate_action("show-shortcuts", None)', security_panel)

        # Root shell (taskbar + Start)
        main_rs = (SHELL_SRC / "main.rs").read_text(encoding="utf-8")
        for token in (
            'const ACTION_SHOW_SHORTCUTS: &str = "show-shortcuts";',
            "gdk::Key::F1",
            "me.show_shortcuts();",
            '"--show-shortcuts"',
        ):
            self.assertIn(token, main_rs)

        # Shortcuts help overlay itself must remain strictly offline.
        shortcuts = (SHELL_SRC / "shortcuts.rs").read_text(encoding="utf-8")
        for bad in ("http://", "https://", "www."):
            self.assertNotIn(bad, shortcuts.lower())

    def test_dismissed_hints_and_firstboot_persist_without_nagging_across_reloads(self) -> None:
        # First-boot onboarding persists oobe_completed=true + oobe_pending:false so reload never nags.
        oobe_rs = (SHELL_SRC / "oobe.rs").read_text(encoding="utf-8")
        for token in (
            "pub oobe_completed: bool,",
            '"oobe_completed" => c.oobe_completed = b,',
            "if parse_privacy(&raw).oobe_completed {",
            '\\"oobe_pending\\": false,',
            "pub fn mark_firstboot_completed(",
        ):
            self.assertIn(token, oobe_rs)

        # Settings recovery banner stays hidden on clean load and clears once resolved;
        # optional Start Recommended section defaults off and stays off across reloads.
        personalize_rs = (SHELL_SRC / "personalize.rs").read_text(encoding="utf-8")
        settings_rs = (SHELL_SRC / "settings.rs").read_text(encoding="utf-8")
        self.assertIn("recovery_banner.set_visible(initial_recovery_notice.is_some());", personalize_rs)
        self.assertIn("self.recovery_banner.set_visible(false);", personalize_rs)
        self.assertIn("show_recommended: false,", settings_rs)

        # Tray notification cards support one-click Dismiss and Clear without re-surfacing;
        # toast queue deduplicates active notices and bounds waiting items.
        tray_rs = (SHELL_SRC / "tray.rs").read_text(encoding="utf-8")
        tray_flyout_rs = (SHELL_SRC / "tray_flyout.rs").read_text(encoding="utf-8")
        notice_rs = (SHELL_SRC / "notice.rs").read_text(encoding="utf-8")
        self.assertIn("pub fn dismiss(&mut self, id: u64) -> bool", tray_rs)
        self.assertIn("self.items.retain(|it| it.id != id);", tray_rs)
        self.assertIn("f.history.borrow_mut().dismiss(id);", tray_flyout_rs)
        self.assertIn("MAX_WAITING", notice_rs)
        self.assertIn("current_card", notice_rs)

    def test_zero_network_imports(self) -> None:
        tree = ast.parse(pathlib.Path(__file__).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)


if __name__ == "__main__":
    unittest.main()
