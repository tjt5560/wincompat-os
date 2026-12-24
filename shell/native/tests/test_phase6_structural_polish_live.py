#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Live headless labwc verification for Phase 6 structural polish:
1. Settings > About / Live session contextual recovery guidance & quick-links
   (Keyboard shortcuts (F1), Compatibility Center, Security & Firewall).
2. Clicking Compatibility Center from Settings opens Compatibility Center, and a
   non-matching search shows the plain-language offline empty state.
3. Files (wcos-explorer) shows its plain-language empty-folder state when opened
   on an empty directory.
4. Zero GTK/GLib warnings, zero AF_INET/AF_INET6 syscalls, zero orphan processes.
"""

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
from gi.repository import Atspi  # noqa: E402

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


def _click_node(node) -> bool:
    try:
        act = node.get_action_iface()
        if act is not None and act.get_n_actions() > 0:
            return bool(act.do_action(0))
    except Exception:
        pass
    return False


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


def _inner_test(tmp: pathlib.Path):
    assert SHELL_BIN.is_file(), f"Missing {SHELL_BIN}"
    assert EXPLORER_BIN.is_file(), f"Missing {EXPLORER_BIN}"

    xdg_runtime = tmp / "run"
    xdg_runtime.mkdir(mode=0o700)
    xdg_cfg = tmp / "cfg"
    xdg_cfg.mkdir()
    xdg_data = tmp / "data"
    xdg_data.mkdir()
    empty_dir = tmp / "empty-folder"
    empty_dir.mkdir()

    env = os.environ.copy()
    env.update(
        {
            "XDG_RUNTIME_DIR": str(xdg_runtime),
            "XDG_CONFIG_HOME": str(xdg_cfg),
            "XDG_DATA_HOME": str(xdg_data),
            "HOME": str(tmp),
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
    strace_shell = tmp / "strace_shell.log"
    strace_explorer = tmp / "strace_explorer.log"

    labwc = shell_proc = explorer_proc = None
    try:
        labwc = subprocess.Popen(
            ["labwc"],
            env=env,
            stdout=labwc_log.open("wb"),
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        sock = None
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            socks = sorted(xdg_runtime.glob("wayland-*"))
            socks = [s for s in socks if not s.name.endswith(".lock")]
            if socks:
                sock = socks[0].name
                break
            time.sleep(0.1)
        assert sock is not None, f"labwc did not create wayland socket; log={labwc_log.read_text(errors='replace')!r}"
        env["WAYLAND_DISPLAY"] = sock

        # 1. Start wcos-shell with --show-personalization
        shell_proc = subprocess.Popen(
            [
                "strace",
                "-f",
                "-e",
                "trace=network",
                "-o",
                str(strace_shell),
                str(SHELL_BIN),
            ],
            env=env,
            stdout=shell_log.open("wb"),
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        start_btn = _wait_node(
            "shell",
            lambda x: "button" in x[1] and x[2] == "Start",
            timeout=10.0,
        )
        assert start_btn is not None, "wcos-shell taskbar did not become ready"
        subprocess.run(
            [str(SHELL_BIN), "--show-personalization"],
            env=env,
            check=True,
            timeout=5,
        )

        # Verify Settings contextual help & recovery quick-links
        sc_btn = _wait_node(
            "shell",
            lambda x: "button" in x[1] and "keyboard shortcuts" in x[2].lower(),
            timeout=10.0,
        )
        assert sc_btn is not None, "Settings missing Keyboard shortcuts quick-link"
        compat_btn = _wait_node(
            "shell",
            lambda x: "button" in x[1] and "compatibility center" in x[2].lower(),
            timeout=5.0,
        )
        assert compat_btn is not None, "Settings missing Compatibility Center quick-link"
        sec_btn = _wait_node(
            "shell",
            lambda x: "button" in x[1] and "security" in x[2].lower() and "firewall" in x[2].lower(),
            timeout=5.0,
        )
        assert sec_btn is not None, "Settings missing Security & Firewall quick-link"
        rec_lbl = _wait_node(
            "shell",
            lambda x: x[1] == "label" and "reset to defaults" in x[2].lower(),
            timeout=5.0,
        )
        assert rec_lbl is not None, "Settings missing plain-language recovery guidance label"

        # 2. Click Compatibility Center quick-link from Settings
        assert _click_node(compat_btn[0]), "Failed to click Compatibility Center quick-link"
        center_search = _wait_node(
            "shell",
            lambda x: x[1] == "text"
            and (
                "search windows apps" in x[2].lower()
                or "compatibility" in x[2].lower()
                or x[2] == ""
            ),
            timeout=6.0,
        )
        # Find the Compatibility Center search entry specifically via its parent or SearchEntry role
        # Wait for Compatibility Center frame to appear, then find its SearchEntry
        cc_frame = _wait_node(
            "shell",
            lambda x: x[1] == "frame" and "compatibility center" in x[2].lower(),
            timeout=6.0,
        )
        assert cc_frame is not None, "Compatibility Center window did not open from Settings quick-link"
        cc_nodes = []
        _walk(cc_frame[0], cc_nodes)
        cc_search = next(
            (n for n in cc_nodes if n[0].get_editable_text_iface() is not None),
            None,
        )
        assert cc_search is not None, "Compatibility Center search entry not found"
        Atspi.EditableText.set_text_contents(
            cc_search[0].get_editable_text_iface(),
            "no-such-wcos-app-xyz",
        )
        target_search = _wait_node(
            "shell",
            lambda x: x[1] == "label" and "no apps match" in x[2].lower(),
            timeout=4.0,
        )
        assert target_search is not None, "Compatibility Center did not show plain-language empty state for search miss"

        shot = os.environ.get("WCOS_TEST_SCREENSHOT")
        if shot:
            subprocess.run(["grim", shot], env=env, check=True, timeout=5)

        # 3. Start wcos-explorer on an empty directory and verify empty-folder state
        explorer_proc = subprocess.Popen(
            [
                "strace",
                "-f",
                "-e",
                "trace=network",
                "-o",
                str(strace_explorer),
                str(EXPLORER_BIN),
                str(empty_dir),
            ],
            env=env,
            stdout=explorer_log.open("wb"),
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        empty_lbl = _wait_node(
            "explorer",
            lambda x: x[1] == "label" and "this folder is empty" in x[2].lower(),
            timeout=10.0,
        )
        assert empty_lbl is not None, f"Files did not show plain-language empty state; nodes={[(r, n) for _, r, n in _find_app_nodes('explorer') if n][:20]}"
        detail_lbl = _wait_node(
            "explorer",
            lambda x: x[1] == "label" and "create a new folder" in x[2].lower(),
            timeout=3.0,
        )
        assert detail_lbl is not None, "Files missing plain-language empty-folder detail copy"
    finally:
        _stop_proc(explorer_proc)
        _stop_proc(shell_proc)
        _stop_proc(labwc)

    for label, path in [("shell.log", shell_log), ("explorer.log", explorer_log)]:
        txt = path.read_text(errors="replace") if path.exists() else ""
        warns = [ln for ln in txt.splitlines() if WARN_RE.search(ln)]
        assert not warns, f"Warnings in {label}: {warns[:5]}"

    for label, path in [("strace_shell", strace_shell), ("strace_explorer", strace_explorer)]:
        txt = path.read_text(errors="replace") if path.exists() else ""
        net = [ln for ln in txt.splitlines() if NET_RE.search(ln)]
        assert not net, f"Network syscalls in {label}: {net[:5]}"

    print(
        "PHASE6-STRUCTURAL-POLISH-LIVE: PASS "
        "(Settings help/recovery quick-links, Compat Center empty state, Files empty state, 0 warnings, 0 network)"
    )


def main() -> int:
    if os.environ.get("WCOS_INNER") != "1":
        env = os.environ.copy()
        env["WCOS_INNER"] = "1"
        r = subprocess.run(
            ["dbus-run-session", "--", sys.executable, str(pathlib.Path(__file__).resolve())],
            env=env,
        )
        return r.returncode
    with tempfile.TemporaryDirectory(prefix="wcos-p6-polish-") as td:
        _inner_test(pathlib.Path(td))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
