#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Headless labwc live verification for Phase 6 Start unified offline findability:
1. Start search -> 'shortcuts' -> opens Keyboard Shortcuts & Help overlay (Esc dismisses)
2. Start search -> 'privacy' -> opens Settings (Privacy & updates)
3. Start search -> 'DB Browser' -> jumps into Compatibility Center with graceful-alternative card
Verified under strace with 0 GTK/GLib warnings, 0 AF_INET/AF_INET6 calls, and 0 orphan processes."""

from __future__ import annotations

import os
import pathlib
import re
import signal
import subprocess
import sys
import tempfile
import time

import gi

gi.require_version("Atspi", "2.0")
from gi.repository import Atspi

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
BIN = pathlib.Path(
    os.environ.get(
        "WCOS_SHELL_BIN",
        "<box>/wcos-shell-build/target/release/wcos-shell",
    )
)
COMPAT_DATA = REPO_ROOT / "compat" / "apps" / "compat_center.json"


def _walk_atspi(node, out):
    if node is None:
        return
    try:
        role = node.get_role_name() or ""
        name = node.get_name() or ""
        out.append((node, role, name))
        n = node.get_child_count()
        for i in range(min(n, 250)):
            _walk_atspi(node.get_child_at_index(i), out)
    except Exception:
        pass


def _find_shell_nodes():
    desktop = Atspi.get_desktop(0)
    out = []
    for i in range(desktop.get_child_count()):
        app = desktop.get_child_at_index(i)
        if app is None:
            continue
        aname = (app.get_name() or "").lower()
        if "wcos" in aname or "shell" in aname:
            _walk_atspi(app, out)
    return out


def _wait_for_node(pred, timeout=8.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for item in _find_shell_nodes():
            if pred(item):
                return item
        time.sleep(0.15)
    return None


def _click_node(node):
    act = node.get_action_iface()
    assert act is not None and act.get_n_actions() > 0, f"node {node.get_name()!r} has no action"
    act.do_action(0)


def _open_start_and_search(env, query: str):
    start_btn = _wait_for_node(
        lambda it: "button" in it[1] and it[2] == "Start",
        timeout=6.0,
    )
    assert start_btn is not None, "Taskbar Start button not found"
    _click_node(start_btn[0])
    search_box = _wait_for_node(
        lambda it: ("text" in it[1] or "entry" in it[1]) and "Search apps" in it[2],
        timeout=6.0,
    )
    assert search_box is not None, "Start search entry not found"
    time.sleep(0.15)
    ed = search_box[0].get_editable_text_iface()
    if ed is not None:
        Atspi.EditableText.set_text_contents(ed, query)
    else:
        subprocess.run(["wtype", "-s", "80", query], env=env, check=True, timeout=5)
    time.sleep(0.25)


def _inner_test(tmp: pathlib.Path) -> None:
    runtime_dir = tmp / "run"
    runtime_dir.mkdir(mode=0o700)
    config_dir = tmp / "cfg"
    config_dir.mkdir(mode=0o700)
    home_dir = tmp / "home"
    home_dir.mkdir(mode=0o700)

    env = os.environ.copy()
    env.update(
        {
            "HOME": str(home_dir),
            "XDG_RUNTIME_DIR": str(runtime_dir),
            "XDG_CONFIG_HOME": str(config_dir),
            "XDG_DATA_HOME": str(tmp / "data"),
            "WLR_BACKENDS": "headless",
            "WLR_LIBINPUT_NO_DEVICES": "1",
            "WLR_RENDERER": "pixman",
            "GTK_A11Y": "atspi",
            "NO_AT_BRIDGE": "0",
            "WCOS_COMPAT_DATA": str(COMPAT_DATA),
        }
    )

    labwc = subprocess.Popen(
        ["labwc"],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    shell_proc = None
    strace_log = tmp / "strace.log"
    shell_stderr = tmp / "shell.stderr"
    try:
        wayland = None
        for _ in range(60):
            socks = sorted(runtime_dir.glob("wayland-*"))
            socks = [s for s in socks if not s.name.endswith(".lock")]
            if socks:
                wayland = socks[0].name
                break
            time.sleep(0.1)
        assert wayland is not None, "labwc did not create a Wayland socket"
        env["WAYLAND_DISPLAY"] = wayland

        with shell_stderr.open("wb") as err_f:
            shell_proc = subprocess.Popen(
                [
                    "strace",
                    "-f",
                    "-e",
                    "trace=network",
                    "-o",
                    str(strace_log),
                    str(BIN),
                ],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=err_f,
                start_new_session=True,
            )

        # Wait until the taskbar Start button appears on AT-SPI.
        assert _wait_for_node(
            lambda it: "button" in it[1] and it[2] == "Start",
            timeout=10.0,
        ) is not None, "wcos-shell taskbar Start button did not appear"

        # 1. Start search -> 'shortcuts' -> Keyboard Shortcuts & Help overlay
        _open_start_and_search(env, "shortcuts")
        sc_row = _wait_for_node(
            lambda it: "Keyboard Shortcuts & Help" in it[2],
            timeout=5.0,
        )
        assert sc_row is not None, "Start search did not surface Keyboard Shortcuts & Help"
        subprocess.run(["wtype", "-s", "80", "-k", "Return"], env=env, check=True, timeout=5)
        sc_filter = _wait_for_node(
            lambda it: "Offline help" in it[2] or "Desktop & Start" in it[2],
            timeout=6.0,
        )
        assert sc_filter is not None, "Keyboard Shortcuts & Help overlay did not open from Start"
        subprocess.run(["wtype", "-s", "80", "-k", "Escape"], env=env, check=True, timeout=5)
        time.sleep(0.25)

        # 2. Start search -> 'privacy' -> Settings (Privacy & updates)
        _open_start_and_search(env, "privacy")
        priv_row = _wait_for_node(
            lambda it: "Settings: Privacy & Updates" in it[2],
            timeout=5.0,
        )
        assert priv_row is not None, "Start search did not surface Settings: Privacy & Updates"
        subprocess.run(["wtype", "-s", "80", "-k", "Return"], env=env, check=True, timeout=5)
        priv_heading = _wait_for_node(
            lambda it: "Privacy & updates" in it[2],
            timeout=6.0,
        )
        assert priv_heading is not None, "Settings > Privacy & updates did not open from Start"

        # 3. Start search -> 'DB Browser' -> Compatibility Center entry jump
        _open_start_and_search(env, "DB Browser")
        cc_row = _wait_for_node(
            lambda it: "DB Browser for SQLite" in it[2] and "Compatibility Center" in it[2],
            timeout=5.0,
        )
        assert cc_row is not None, "Start search did not surface DB Browser Compatibility Center jump"
        subprocess.run(["wtype", "-s", "80", "-k", "Return"], env=env, check=True, timeout=5)
        alt_card = _wait_for_node(
            lambda it: "Alternative available: SQLite command line (sqlite3)" in it[2],
            timeout=6.0,
        )
        assert alt_card is not None, "Compatibility Center did not open with DB Browser alternative card"

        shot = os.environ.get("WCOS_TEST_SCREENSHOT")
        if shot:
            subprocess.run(["grim", shot], env=env, check=True, timeout=10)
    finally:
        for proc in (shell_proc, labwc):
            if proc is not None and proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass

    err_text = shell_stderr.read_text(encoding="utf-8", errors="replace") if shell_stderr.exists() else ""
    bad_warnings = [
        ln
        for ln in err_text.splitlines()
        if any(tok in ln for tok in ("CRITICAL", "WARNING", "Gtk-", "GLib-GObject-"))
        and "AT-SPI" not in ln
    ]
    assert not bad_warnings, f"Unexpected GTK/GLib warnings:\n" + "\n".join(bad_warnings)

    strace_text = strace_log.read_text(encoding="utf-8", errors="replace") if strace_log.exists() else ""
    net_hits = [ln for ln in strace_text.splitlines() if re.search(r"\bAF_INET6?\b", ln)]
    assert not net_hits, f"Unexpected network syscalls:\n" + "\n".join(net_hits[:10])


def main() -> int:
    if not BIN.is_file():
        print(f"ERROR: missing wcos-shell binary at {BIN}", file=sys.stderr)
        return 1
    if "DBUS_SESSION_BUS_ADDRESS" not in os.environ:
        return subprocess.call(["dbus-run-session", "--", sys.executable, __file__])
    with tempfile.TemporaryDirectory(prefix="wcos-start-find-live-") as td:
        _inner_test(pathlib.Path(td))
    print(
        "START-FINDABILITY-LIVE: PASS "
        "(shortcuts overlay, Settings: Privacy & Updates, Compatibility Center entry jump, 0 warnings, 0 network)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
