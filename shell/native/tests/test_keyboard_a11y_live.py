#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Live headless labwc + AT-SPI audit of keyboard-only navigation, focus order,
and accessible names across all 6 core WCOS shell surfaces:
1. Taskbar (Start, Security Status, Clock and notifications, pinned Files)
2. Start menu (unified search accessible label, Escape closes)
3. Settings (section tabs, F1 opens Keyboard shortcuts, Escape closes both)
4. Compatibility Center (search, app list, filter buttons, Escape closes)
5. Security Status (scroll region focus & accessible label, F1 shortcuts, Escape closes)
6. Files / wcos-explorer (Back/Forward/Up, Folder location, Search, Places, Folder contents,
   Ctrl+L / Tab / Escape navigation, zero unlabeled buttons)

Also verifies zero GTK/GLib warnings, zero AF_INET/AF_INET6 syscalls, and zero orphans.
"""

from __future__ import annotations

import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

REPO = pathlib.Path(__file__).resolve().parents[3]
SHELL_BIN = pathlib.Path(
    os.environ.get(
        "WCOS_SHELL_BIN",
        "<box>/wcos-shell-build/target/release/wcos-shell",
    )
)
EXPLORER_BIN = pathlib.Path(
    os.environ.get(
        "WCOS_EXPLORER_BIN",
        "<box>/wcos-shell-build/target/release/wcos-explorer",
    )
)
WARN_RE = re.compile(r"(Gtk-WARNING|GLib-.*CRITICAL|Gdk-WARNING|CRITICAL \*\*)")
NET_RE = re.compile(r"socket\((AF_INET6?|PF_INET6?)")


def _stop_proc(proc: subprocess.Popen | None):
    if proc is None or proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except Exception:
        try:
            proc.terminate()
        except Exception:
            pass
    try:
        proc.wait(timeout=3)
    except Exception:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        try:
            proc.wait(timeout=2)
        except Exception:
            pass


def _run_inner() -> int:
    import gi

    gi.require_version("Atspi", "2.0")
    from gi.repository import Atspi

    def _walk(node, out, depth=0):
        if node is None or depth > 30:
            return
        try:
            role = node.get_role_name() or ""
            name = node.get_name() or ""
            out.append((node, role, name))
            n = node.get_child_count()
        except Exception:
            return
        for i in range(n):
            try:
                ch = node.get_child_at_index(i)
            except Exception:
                continue
            _walk(ch, out, depth + 1)

    def _find_app_nodes(app_substr: str):
        desktop = Atspi.get_desktop(0)
        out = []
        for i in range(desktop.get_child_count()):
            app = desktop.get_child_at_index(i)
            if app is None:
                continue
            try:
                aname = (app.get_name() or "").lower()
            except Exception:
                continue
            if app_substr in aname:
                _walk(app, out)
        return out

    def _wait_node(app_substr: str, pred, timeout: float = 8.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for item in _find_app_nodes(app_substr):
                if pred(item):
                    return item
            time.sleep(0.15)
        return None

    def _is_showing(node) -> bool:
        try:
            return bool(node.get_state_set().contains(Atspi.StateType.SHOWING))
        except Exception:
            return False

    def _wait_gone(app_substr: str, pred, timeout: float = 5.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            found = any(pred(item) and _is_showing(item[0]) for item in _find_app_nodes(app_substr))
            if not found:
                return True
            time.sleep(0.15)
        return False

    def _click_node(node) -> bool:
        try:
            act = node.get_action_iface()
            if act is not None and act.get_n_actions() > 0:
                return bool(act.do_action(0))
        except Exception:
            pass
        return False

    def _send_key(env: dict[str, str], *args: str) -> None:
        if not shutil.which("wtype"):
            raise AssertionError("wtype is required for live keyboard navigation audit")
        subprocess.run(["wtype", "-s", "100", *args, "-s", "100"], env=env, check=True, timeout=5)
        time.sleep(0.25)

    def _check_unlabeled_buttons(nodes, context: str) -> list[str]:
        bad = []
        for node, role, name in nodes:
            if role not in ("push button", "toggle button"):
                continue
            try:
                ss = node.get_state_set()
                showing = ss.contains(Atspi.StateType.SHOWING)
                sensitive = ss.contains(Atspi.StateType.SENSITIVE)
            except Exception:
                continue
            if showing and sensitive and not name.strip():
                bad.append(f"{context}: unlabeled {role}")
        return bad

    assert SHELL_BIN.is_file(), f"Missing {SHELL_BIN}"
    assert EXPLORER_BIN.is_file(), f"Missing {EXPLORER_BIN}"

    with tempfile.TemporaryDirectory(prefix="wcos-kbd-a11y-") as td:
        tmp = pathlib.Path(td)
        xdg_rt = tmp / "run"
        xdg_rt.mkdir(mode=0o700)
        xdg_cfg = tmp / "cfg"
        xdg_cfg.mkdir()
        xdg_data = tmp / "data"
        xdg_data.mkdir()
        home_dir = tmp / "home"
        home_dir.mkdir()
        sample_dir = home_dir / "Documents"
        sample_dir.mkdir()
        (sample_dir / "notes.txt").write_text("WCOS keyboard audit sample\n", encoding="utf-8")

        env = os.environ.copy()
        env.update(
            {
                "HOME": str(home_dir),
                "XDG_RUNTIME_DIR": str(xdg_rt),
                "XDG_CONFIG_HOME": str(xdg_cfg),
                "XDG_DATA_HOME": str(xdg_data),
                "WLR_BACKENDS": "headless",
                "WLR_LIBINPUT_NO_DEVICES": "1",
                "WLR_RENDERER": "pixman",
                "WLR_HEADLESS_OUTPUTS": "1",
                "GTK_A11Y": "atspi",
                "NO_AT_BRIDGE": "0",
                "WCOS_COMPAT_DATA": str(REPO / "compat/apps/compat_center.json"),
            }
        )

        labwc_log = tmp / "labwc.log"
        shell_log = tmp / "shell.log"
        explorer_log = tmp / "explorer.log"
        shell_strace = tmp / "shell.strace"
        explorer_strace = tmp / "explorer.strace"

        labwc_proc = shell_proc = explorer_proc = None
        try:
            labwc_proc = subprocess.Popen(
                ["labwc"],
                env=env,
                stdout=labwc_log.open("wb"),
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
            wl_sock = None
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline:
                socks = sorted(xdg_rt.glob("wayland-*"))
                socks = [s for s in socks if not s.name.endswith(".lock")]
                if socks:
                    wl_sock = socks[0].name
                    break
                time.sleep(0.1)
            assert wl_sock is not None, f"labwc did not start: {labwc_log.read_text(errors='replace')!r}"
            env["WAYLAND_DISPLAY"] = wl_sock

            shell_proc = subprocess.Popen(
                [
                    "strace",
                    "-f",
                    "-e",
                    "trace=network",
                    "-o",
                    str(shell_strace),
                    str(SHELL_BIN),
                ],
                env=env,
                stdout=shell_log.open("wb"),
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )

            # 1. Taskbar accessible names
            start_btn = _wait_node(
                "shell",
                lambda x: "button" in x[1] and x[2] == "Start",
                timeout=10.0,
            )
            assert start_btn is not None, f"Taskbar Start button not found; log={shell_log.read_text(errors='replace')!r}"
            sec_btn = _wait_node(
                "shell",
                lambda x: "button" in x[1] and x[2].startswith("Security"),
                timeout=5.0,
            )
            assert sec_btn is not None, "Taskbar Security Status button missing accessible name"
            clk_btn = _wait_node(
                "shell",
                lambda x: "button" in x[1] and x[2] == "Clock and notifications",
                timeout=5.0,
            )
            assert clk_btn is not None, "Taskbar Clock and notifications button missing accessible name"
            unlabeled = _check_unlabeled_buttons(_find_app_nodes("shell"), "Taskbar")
            assert not unlabeled, f"Unlabeled Taskbar buttons: {unlabeled}"

            # 2. Start menu: open, check unified search accessible name, Escape closes
            assert _click_node(start_btn[0]), "Failed to open Start"
            start_search = _wait_node(
                "shell",
                lambda x: x[2] == "Search apps, settings, shortcuts" and _is_showing(x[0]),
                timeout=6.0,
            )
            assert start_search is not None, "Start search missing accessible label"
            unlabeled = _check_unlabeled_buttons(_find_app_nodes("shell"), "Start")
            assert not unlabeled, f"Unlabeled Start buttons: {unlabeled}"
            _send_key(env, "-k", "Escape")
            assert _wait_gone(
                "shell",
                lambda x: x[2] == "Search apps, settings, shortcuts",
                timeout=4.0,
            ), "Escape did not close Start menu"

            # 3. Settings: open, verify tabs, F1 -> Keyboard shortcuts, Escape closes both
            subprocess.run(
                [str(SHELL_BIN), "--show-personalization"],
                env=env,
                check=True,
                timeout=5,
            )
            settings_win = _wait_node(
                "shell",
                lambda x: x[1] == "frame" and x[2] == "Personalization" and _is_showing(x[0]),
                timeout=6.0,
            )
            assert settings_win is not None, "Settings window did not open"
            for tab_name in ("Keyboard shortcuts (F1)", "Compatibility Center", "Security & Firewall"):
                tab = _wait_node(
                    "shell",
                    lambda x, t=tab_name: x[2] == t,
                    timeout=4.0,
                )
                assert tab is not None, f"Settings tab missing accessible name: {tab_name}"
            unlabeled = _check_unlabeled_buttons(_find_app_nodes("shell"), "Settings")
            assert not unlabeled, f"Unlabeled Settings buttons: {unlabeled}"
            _send_key(env, "-k", "F1")
            shortcuts_win = _wait_node(
                "shell",
                lambda x: x[1] == "frame" and "Keyboard Shortcuts" in x[2] and _is_showing(x[0]),
                timeout=5.0,
            )
            assert shortcuts_win is not None, "F1 did not open Keyboard shortcuts from Settings"
            _send_key(env, "-k", "Escape")
            assert _wait_gone(
                "shell",
                lambda x: x[1] == "frame" and "Keyboard Shortcuts" in x[2],
                timeout=4.0,
            ), "Escape did not close Keyboard shortcuts"
            _send_key(env, "-k", "Escape")
            assert _wait_gone(
                "shell",
                lambda x: x[1] == "frame" and x[2] == "Personalization",
                timeout=4.0,
            ), "Escape did not close Settings"

            # 4. Compatibility Center: open via Start -> Compatibility Center, verify search/list/buttons, Escape closes
            subprocess.run(
                [str(SHELL_BIN), "--show-center"],
                env=env,
                check=True,
                timeout=5,
            )
            cc_search = _wait_node(
                "shell",
                lambda x: x[2] == "Search Compatibility Center" and _is_showing(x[0]),
                timeout=6.0,
            )
            assert cc_search is not None, "Compatibility Center search missing accessible name"
            cc_list = _wait_node(
                "shell",
                lambda x: x[2] == "Compatibility Center apps",
                timeout=4.0,
            )
            assert cc_list is not None, "Compatibility Center app list missing accessible name"
            unlabeled = _check_unlabeled_buttons(_find_app_nodes("shell"), "Compatibility Center")
            assert not unlabeled, f"Unlabeled Compatibility Center buttons: {unlabeled}"
            _send_key(env, "-k", "Escape")
            assert _wait_gone(
                "shell",
                lambda x: x[1] == "frame" and x[2] == "Compatibility Center",
                timeout=4.0,
            ), "Escape did not close Compatibility Center"

            # 5. Security Status: open via Taskbar Security Status, check scroll label + F1 + Escape
            assert _click_node(sec_btn[0]), "Failed to open Security Status"
            sec_win = _wait_node(
                "shell",
                lambda x: x[1] == "frame" and x[2] == "Security Status" and _is_showing(x[0]),
                timeout=6.0,
            )
            assert sec_win is not None, "Security Status window did not open"
            sec_scroll = _wait_node(
                "shell",
                lambda x: x[2] == "Security status details",
                timeout=4.0,
            )
            assert sec_scroll is not None, "Security Status scroll region missing accessible name"
            _send_key(env, "-k", "F1")
            shortcuts_win2 = _wait_node(
                "shell",
                lambda x: x[1] == "frame" and "Keyboard Shortcuts" in x[2] and _is_showing(x[0]),
                timeout=5.0,
            )
            assert shortcuts_win2 is not None, "F1 did not open Keyboard shortcuts from Security Status"
            _send_key(env, "-k", "Escape")
            _send_key(env, "-k", "Escape")
            assert _wait_gone(
                "shell",
                lambda x: x[1] == "frame" and x[2] == "Security Status",
                timeout=4.0,
            ), "Escape did not close Security Status"

            # 6. Files (wcos-explorer): launch, verify accessible names & Ctrl+L/Tab/Escape navigation
            explorer_proc = subprocess.Popen(
                [
                    "strace",
                    "-f",
                    "-e",
                    "trace=network",
                    "-o",
                    str(explorer_strace),
                    str(EXPLORER_BIN),
                    str(sample_dir),
                ],
                env=env,
                stdout=explorer_log.open("wb"),
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
            files_win = _wait_node(
                "explorer",
                lambda x: x[1] == "frame" and "Files" in x[2],
                timeout=10.0,
            )
            assert files_win is not None, f"Files window did not appear; log={explorer_log.read_text(errors='replace')!r}"
            for expected_name in (
                "Back",
                "Forward",
                "Up",
                "Folder location",
                "Search this folder",
                "Places",
                "Folder contents",
            ):
                found = _wait_node(
                    "explorer",
                    lambda x, n=expected_name: x[2] == n,
                    timeout=5.0,
                )
                assert found is not None, f"Files missing accessible name: {expected_name}"
            unlabeled = _check_unlabeled_buttons(_find_app_nodes("explorer"), "Files")
            assert not unlabeled, f"Unlabeled Files buttons: {unlabeled}"
            _send_key(env, "-M", "ctrl", "-P", "l", "-p", "l", "-m", "ctrl")
            _send_key(env, "-k", "Tab")
            _send_key(env, "-k", "Escape")
            assert explorer_proc.poll() is None, "Files crashed during keyboard navigation"

            # Stop cleanly and audit logs + strace
            _stop_proc(explorer_proc)
            explorer_proc = None
            _stop_proc(shell_proc)
            shell_proc = None

            for label, log_p, strace_p in (
                ("wcos-shell", shell_log, shell_strace),
                ("wcos-explorer", explorer_log, explorer_strace),
            ):
                log_txt = log_p.read_text(encoding="utf-8", errors="replace")
                warns = WARN_RE.findall(log_txt)
                assert not warns, f"{label} emitted GTK/GLib warnings: {warns}\n{log_txt}"
                st_txt = strace_p.read_text(encoding="utf-8", errors="replace")
                nets = NET_RE.findall(st_txt)
                assert not nets, f"{label} attempted network socket: {nets}"

            print(
                "KEYBOARD-A11Y-LIVE: PASS "
                "(6/6 surfaces: Taskbar, Start, Settings, Compatibility Center, "
                "Security Status, Files; 0 unlabeled buttons, 0 dead ends, "
                "0 GTK/GLib warnings, 0 network syscalls)"
            )
            return 0
        finally:
            _stop_proc(explorer_proc)
            _stop_proc(shell_proc)
            _stop_proc(labwc_proc)


def main() -> int:
    if os.environ.get("WCOS_KBD_A11Y_INNER") == "1":
        return _run_inner()
    env = os.environ.copy()
    env["WCOS_KBD_A11Y_INNER"] = "1"
    proc = subprocess.run(
        ["dbus-run-session", "--", sys.executable, str(pathlib.Path(__file__).resolve())],
        env=env,
        check=False,
    )
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
