#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 6 graceful recovery live regression test (FUTURE_STRUCTURE Areas 2-4).

Verifies that wcos-shell boots cleanly and falls back to safe defaults with
plain-language recovery banners — and zero GTK/GLib warnings, panics, or
AF_INET/AF_INET6 network syscalls — when local state files are:
  1. Malformed: shell.conf, compat_center.json, WCOS_SECURITY_STATUS_FILE
  2. Empty / Missing: empty shell.conf, missing compat_center.json, empty
     WCOS_SECURITY_STATUS_FILE
Also verifies that saving a clean theme choice in Settings clears the settings
recovery banner.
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

SHELL_BIN = pathlib.Path(
    os.environ.get(
        "WCOS_SHELL_BIN",
        "<box>/wcos-shell-build/target/release/wcos-shell",
    )
)
WARN_RE = re.compile(r"(Gtk-WARNING|GLib-.*CRITICAL|Gdk-WARNING|CRITICAL \*\*|panicked at)")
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

    for tool in ("labwc", "wtype", "strace"):
        if not shutil.which(tool):
            print(f"SKIP: missing required tool {tool}", file=sys.stderr)
            return 77

    assert SHELL_BIN.is_file(), f"Missing {SHELL_BIN}"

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

    def _find_shell_nodes():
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
            if "shell" in aname:
                _walk(app, out)
        return out

    def _is_showing(node) -> bool:
        try:
            return bool(node.get_state_set().contains(Atspi.StateType.SHOWING))
        except Exception:
            return False

    def _wait_node(pred, timeout: float = 14.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for item in _find_shell_nodes():
                if pred(item):
                    return item
            time.sleep(0.05)
        return None

    def _click(node) -> bool:
        try:
            act = node.get_action_iface()
            if act is not None and act.get_n_actions() > 0:
                return bool(act.do_action(0))
        except Exception:
            pass
        return False

    def _send_esc(env: dict[str, str]):
        subprocess.run(["wtype", "-s", "80", "-k", "Escape", "-s", "80"], env=env, check=True, timeout=5)
        time.sleep(0.15)

    def _run_scenario(
        label: str,
        shell_conf_content: str,
        compat_content: str | None,
        sec_content: str | None,
        expect_settings_word: str,
        expect_compat_word: str,
        expect_sec_word: str,
        verify_save_clears: bool,
    ):
        with tempfile.TemporaryDirectory(prefix=f"wcos-rec-{label}-") as td:
            tmp = pathlib.Path(td)
            xdg_rt = tmp / "run"
            xdg_rt.mkdir(mode=0o700)
            xdg_cfg = tmp / "cfg"
            (xdg_cfg / "wcos").mkdir(parents=True)
            (xdg_cfg / "wcos" / "shell.conf").write_text(shell_conf_content, encoding="utf-8")
            xdg_data = tmp / "data"
            xdg_data.mkdir()
            home_dir = tmp / "home"
            home_dir.mkdir()

            compat_path = tmp / "compat_center.json"
            if compat_content is not None:
                compat_path.write_text(compat_content, encoding="utf-8")
            sec_path = tmp / "security_snapshot.json"
            if sec_content is not None:
                sec_path.write_text(sec_content, encoding="utf-8")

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
                    "GSK_RENDERER": "cairo",
                    "WLR_HEADLESS_OUTPUTS": "1",
                    "GTK_A11Y": "atspi",
                    "NO_AT_BRIDGE": "0",
                    "WCOS_COMPAT_DATA": str(compat_path),
                    "WCOS_SECURITY_STATUS_FILE": str(sec_path),
                }
            )

            labwc_log = tmp / "labwc.log"
            shell_log = tmp / "shell.log"
            shell_strace = tmp / "shell.strace"
            labwc_proc = shell_proc = None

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
                    socks = [s for s in sorted(xdg_rt.glob("wayland-*")) if not s.name.endswith(".lock")]
                    if socks:
                        wl_sock = socks[0].name
                        break
                    time.sleep(0.05)
                assert wl_sock is not None, f"{label}: labwc failed to start"
                env["WAYLAND_DISPLAY"] = wl_sock

                shell_proc = subprocess.Popen(
                    ["strace", "-f", "-e", "trace=network", "-o", str(shell_strace), str(SHELL_BIN)],
                    env=env,
                    stdout=shell_log.open("wb"),
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )
                assert _wait_node(lambda x: "button" in x[1] and x[2] == "Start") is not None, f"{label}: Start button missing"
                sec_btn = _wait_node(lambda x: "button" in x[1] and x[2].startswith("Security"))
                assert sec_btn is not None, f"{label}: Security button missing"

                # 1. Settings recovery banner
                subprocess.run([str(SHELL_BIN), "--show-personalization"], env=env, check=True, timeout=5)
                assert _wait_node(
                    lambda x: x[1] == "label" and x[2] == "Settings recovered to defaults" and _is_showing(x[0]),
                    timeout=8.0,
                ) is not None, f"{label}: Settings recovery banner title not showing"
                assert _wait_node(
                    lambda x: x[1] == "label" and expect_settings_word in x[2].lower() and _is_showing(x[0]),
                    timeout=5.0,
                ) is not None, f"{label}: Settings recovery banner note missing {expect_settings_word!r}"

                if verify_save_clears:
                    gs_btn = _wait_node(
                        lambda x: "button" in x[1] and x[2].startswith("Glass Silk") and _is_showing(x[0]),
                        timeout=5.0,
                    )
                    assert gs_btn is not None, f"{label}: Glass Silk button missing"
                    assert _click(gs_btn[0]), f"{label}: failed to click Glass Silk"
                    time.sleep(0.3)
                    still_showing = any(
                        x[1] == "label" and x[2] == "Settings recovered to defaults" and _is_showing(x[0])
                        for x in _find_shell_nodes()
                    )
                    assert not still_showing, f"{label}: Settings recovery banner did not clear after clean save"
                _send_esc(env)

                # 2. Compatibility Center recovery banner
                subprocess.run([str(SHELL_BIN), "--show-center"], env=env, check=True, timeout=5)
                assert _wait_node(
                    lambda x: x[1] == "label" and x[2] == "Compatibility catalog unavailable" and _is_showing(x[0]),
                    timeout=8.0,
                ) is not None, f"{label}: Compat Center recovery banner title not showing"
                assert _wait_node(
                    lambda x: x[1] == "label" and expect_compat_word in x[2].lower() and _is_showing(x[0]),
                    timeout=5.0,
                ) is not None, f"{label}: Compat Center recovery note missing {expect_compat_word!r}"
                _send_esc(env)

                # 3. Security Status recovery banner
                assert _click(sec_btn[0]), f"{label}: failed to open Security Status"
                assert _wait_node(
                    lambda x: x[1] == "label" and x[2] == "Safe fallback active" and _is_showing(x[0]),
                    timeout=8.0,
                ) is not None, f"{label}: Security Status recovery banner title not showing"
                assert _wait_node(
                    lambda x: x[1] == "label" and expect_sec_word in x[2].lower() and _is_showing(x[0]),
                    timeout=5.0,
                ) is not None, f"{label}: Security Status recovery note missing {expect_sec_word!r}"
                _send_esc(env)

                _stop_proc(shell_proc)
                shell_proc = None

                log_txt = shell_log.read_text(encoding="utf-8", errors="replace")
                warns = WARN_RE.findall(log_txt)
                assert not warns, f"{label}: GTK/GLib warnings or panic: {warns}\n{log_txt}"
                st_txt = shell_strace.read_text(encoding="utf-8", errors="replace")
                nets = NET_RE.findall(st_txt)
                assert not nets, f"{label}: network syscalls: {nets}"
            finally:
                _stop_proc(shell_proc)
                _stop_proc(labwc_proc)

    _run_scenario(
        label="malformed",
        shell_conf_content="theme = not-a-theme\nthis_line_has_no_equals\ntaskbar = bottom\n",
        compat_content="{not valid json",
        sec_content="{broken snapshot",
        expect_settings_word="invalid",
        expect_compat_word="malformed",
        expect_sec_word="malformed",
        verify_save_clears=True,
    )
    _run_scenario(
        label="empty-missing",
        shell_conf_content="   \n",
        compat_content=None,
        sec_content="",
        expect_settings_word="empty",
        expect_compat_word="missing",
        expect_sec_word="empty",
        verify_save_clears=False,
    )

    print(
        "STATE-RECOVERY-LIVE: PASS "
        "(malformed + empty/missing verified across shell.conf, compat_center.json, security snapshot; "
        "clean save clears Settings banner; 0 GTK/GLib warnings, 0 panics, 0 network syscalls)"
    )
    return 0


def main() -> int:
    if os.environ.get("WCOS_STATE_RECOVERY_INNER") == "1":
        return _run_inner()
    env = os.environ.copy()
    env["WCOS_STATE_RECOVERY_INNER"] = "1"
    proc = subprocess.run(
        ["dbus-run-session", "--", sys.executable, str(pathlib.Path(__file__).resolve())],
        env=env,
        check=False,
    )
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
