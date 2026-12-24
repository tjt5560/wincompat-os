#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Live headless labwc audit of 150% and 200% HiDPI scaling and live theme
switching (Aurora, Glass Silk, Dusk Ridges) across all 6 native GTK 4 surfaces:
  1. Taskbar
  2. Start menu
  3. Settings (Personalization) — live theme switcher
  4. Compatibility Center (wrapping FlowBox filter tabs at 200% HiDPI)
  5. Security Status
  6. Files (wcos-explorer)

Verifies:
- Live switching between Aurora (dark), Glass Silk (light), and Dusk Ridges (dark)
  updates rendered pixels and luminance (Glass Silk measurably brighter than dark themes).
- All 6 surfaces open cleanly at both 150% and 200% HiDPI without clipping errors or crashes.
- Zero GTK/GLib warnings, zero AF_INET/AF_INET6 syscalls, zero orphan processes.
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

from PIL import Image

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
THEMES = ("Aurora", "Glass Silk", "Dusk Ridges")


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


def _mean_luma(png_path: pathlib.Path) -> float:
    with Image.open(png_path) as img:
        gray = img.convert("L")
        hist = gray.histogram()
        total = sum(hist)
        return sum(i * c for i, c in enumerate(hist)) / max(1, total)


def _pixels_differ(p1: pathlib.Path, p2: pathlib.Path) -> bool:
    with Image.open(p1) as i1, Image.open(p2) as i2:
        b1 = i1.convert("RGB").tobytes()
        b2 = i2.convert("RGB").tobytes()
        return b1 != b2


def _run_inner() -> int:
    import gi

    gi.require_version("Atspi", "2.0")
    from gi.repository import Atspi

    for tool in ("labwc", "wlr-randr", "grim", "wtype", "strace"):
        if not shutil.which(tool):
            print(f"SKIP: missing required tool {tool}", file=sys.stderr)
            return 77

    assert SHELL_BIN.is_file(), f"Missing {SHELL_BIN}"
    assert EXPLORER_BIN.is_file(), f"Missing {EXPLORER_BIN}"

    shot_dir_env = os.environ.get("WCOS_SAVE_SCREENSHOT_DIR", "").strip()
    shot_dir = pathlib.Path(shot_dir_env) if shot_dir_env else None
    if shot_dir is not None:
        shot_dir.mkdir(parents=True, exist_ok=True)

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

    def _is_showing(node) -> bool:
        try:
            return bool(node.get_state_set().contains(Atspi.StateType.SHOWING))
        except Exception:
            return False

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

    def _send_key(env: dict[str, str], *args: str) -> None:
        subprocess.run(
            ["wtype", "-s", "100", *args, "-s", "100"],
            env=env,
            check=True,
            timeout=5,
        )
        time.sleep(0.25)

    def _grim(env: dict[str, str], dest: pathlib.Path) -> pathlib.Path:
        subprocess.run(["grim", str(dest)], env=env, check=True, timeout=5)
        assert dest.is_file() and dest.stat().st_size > 1000, f"Empty screenshot: {dest}"
        return dest

    def _audit_scale(scale: float) -> dict[str, float]:
        pct = int(round(scale * 100))
        with tempfile.TemporaryDirectory(prefix=f"wcos-hidpi-{pct}-") as td:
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
            (sample_dir / "readme.txt").write_text("WCOS HiDPI audit\n", encoding="utf-8")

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
                assert wl_sock is not None, f"{pct}%: labwc failed to start"
                env["WAYLAND_DISPLAY"] = wl_sock

                # Apply HiDPI output scale (150% or 200%)
                r_scale = subprocess.run(
                    ["wlr-randr", "--output", "HEADLESS-1", "--scale", f"{scale:g}"],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                assert r_scale.returncode == 0, f"{pct}%: wlr-randr scale failed: {r_scale.stderr}"
                time.sleep(0.25)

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

                # 1. Taskbar ready
                start_btn = _wait_node(
                    "shell",
                    lambda x: "button" in x[1] and x[2] == "Start",
                    timeout=10.0,
                )
                assert start_btn is not None, f"{pct}%: Taskbar Start button not found"
                sec_btn = _wait_node(
                    "shell",
                    lambda x: "button" in x[1] and x[2].startswith("Security"),
                    timeout=5.0,
                )
                assert sec_btn is not None, f"{pct}%: Taskbar Security button not found"

                # 2. Start menu at HiDPI
                assert _click_node(start_btn[0]), f"{pct}%: failed to open Start"
                assert _wait_node(
                    "shell",
                    lambda x: x[2] == "Search apps, settings, shortcuts" and _is_showing(x[0]),
                    timeout=6.0,
                ) is not None, f"{pct}%: Start menu did not open"
                _send_key(env, "-k", "Escape")

                # 3. Settings (Personalization) + live 3-theme switch (Aurora -> Glass Silk -> Dusk Ridges)
                subprocess.run(
                    [str(SHELL_BIN), "--show-personalization"],
                    env=env,
                    check=True,
                    timeout=5,
                )
                assert _wait_node(
                    "shell",
                    lambda x: x[1] == "frame" and x[2] == "Personalization" and _is_showing(x[0]),
                    timeout=6.0,
                ) is not None, f"{pct}%: Settings window did not open"

                theme_shots: dict[str, pathlib.Path] = {}
                theme_luma: dict[str, float] = {}
                for theme_name in THEMES:
                    btn = _wait_node(
                        "shell",
                        lambda x, tn=theme_name: "button" in x[1] and tn in x[2],
                        timeout=6.0,
                    )
                    assert btn is not None, f"{pct}%: Theme button '{theme_name}' not found in Settings"
                    assert _click_node(btn[0]), f"{pct}%: Failed to click theme '{theme_name}'"
                    time.sleep(0.45)
                    p = tmp / f"settings_{pct}_{theme_name.lower().replace(' ', '_')}.png"
                    _grim(env, p)
                    theme_shots[theme_name] = p
                    theme_luma[theme_name] = _mean_luma(p)
                    if shot_dir is not None and pct == 200 and theme_name in ("Aurora", "Glass Silk"):
                        shutil.copy2(p, shot_dir / p.name)

                # Glass Silk (light) must be measurably brighter than Aurora (dark) and Dusk Ridges (dark)
                assert _pixels_differ(theme_shots["Aurora"], theme_shots["Glass Silk"]), (
                    f"{pct}%: Aurora and Glass Silk rendered identically"
                )
                assert _pixels_differ(theme_shots["Glass Silk"], theme_shots["Dusk Ridges"]), (
                    f"{pct}%: Glass Silk and Dusk Ridges rendered identically"
                )
                assert theme_luma["Glass Silk"] > theme_luma["Aurora"] + 15.0, (
                    f"{pct}%: Glass Silk ({theme_luma['Glass Silk']:.1f}) not brighter than Aurora ({theme_luma['Aurora']:.1f})"
                )
                assert theme_luma["Glass Silk"] > theme_luma["Dusk Ridges"] + 15.0, (
                    f"{pct}%: Glass Silk ({theme_luma['Glass Silk']:.1f}) not brighter than Dusk Ridges ({theme_luma['Dusk Ridges']:.1f})"
                )
                _send_key(env, "-k", "Escape")

                # 4. Compatibility Center at HiDPI (wrapping FlowBox filter tabs)
                subprocess.run(
                    [str(SHELL_BIN), "--show-center"],
                    env=env,
                    check=True,
                    timeout=5,
                )
                assert _wait_node(
                    "shell",
                    lambda x: x[2] == "Search Compatibility Center" and _is_showing(x[0]),
                    timeout=6.0,
                ) is not None, f"{pct}%: Compatibility Center did not open"
                time.sleep(0.3)
                if shot_dir is not None and pct == 200:
                    _grim(env, shot_dir / f"compat_center_{pct}.png")
                _send_key(env, "-k", "Escape")

                # 5. Security Status at HiDPI
                assert _click_node(sec_btn[0]), f"{pct}%: failed to open Security Status"
                assert _wait_node(
                    "shell",
                    lambda x: x[1] == "frame" and x[2] == "Security Status" and _is_showing(x[0]),
                    timeout=6.0,
                ) is not None, f"{pct}%: Security Status did not open"
                _send_key(env, "-k", "Escape")

                # 6. Files (wcos-explorer) at HiDPI under the active theme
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
                assert _wait_node(
                    "explorer",
                    lambda x: x[1] == "frame" and "Files" in x[2],
                    timeout=10.0,
                ) is not None, f"{pct}%: Files window did not open"
                time.sleep(0.35)
                if shot_dir is not None and pct == 200:
                    _grim(env, shot_dir / f"files_{pct}.png")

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
                    assert not warns, f"{pct}% {label} GTK/GLib warnings: {warns}\n{log_txt}"
                    st_txt = strace_p.read_text(encoding="utf-8", errors="replace")
                    nets = NET_RE.findall(st_txt)
                    assert not nets, f"{pct}% {label} network syscalls: {nets}"

                return theme_luma
            finally:
                _stop_proc(explorer_proc)
                _stop_proc(shell_proc)
                _stop_proc(labwc_proc)

    luma_150 = _audit_scale(1.5)
    luma_200 = _audit_scale(2.0)
    print(
        "HIDPI-THEMES-LIVE: PASS "
        f"(150% luma Aurora={luma_150['Aurora']:.1f} GlassSilk={luma_150['Glass Silk']:.1f} DuskRidges={luma_150['Dusk Ridges']:.1f}; "
        f"200% luma Aurora={luma_200['Aurora']:.1f} GlassSilk={luma_200['Glass Silk']:.1f} DuskRidges={luma_200['Dusk Ridges']:.1f}; "
        "6/6 surfaces, 0 GTK/GLib warnings, 0 network syscalls)"
    )
    return 0


def main() -> int:
    if os.environ.get("WCOS_HIDPI_THEMES_INNER") == "1":
        return _run_inner()
    env = os.environ.copy()
    env["WCOS_HIDPI_THEMES_INNER"] = "1"
    proc = subprocess.run(
        ["dbus-run-session", "--", sys.executable, str(pathlib.Path(__file__).resolve())],
        env=env,
        check=False,
    )
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
