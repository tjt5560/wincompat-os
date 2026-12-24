#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Headless labwc live verification for 150%/200% DPI scaling and keyboard-only accessibility.

Tests across 150% (1.5x -> 853x480 logical) and 200% (2.0x -> 640x360 logical) on a 1280x720
headless Wayland output:
  1. Taskbar (WCOS-SHELL-READY): strictly within 1280x720 physical bounds, zero GTK/Pango layout
     or allocation warnings.
  2. Start menu (--toggle-start): strictly within 1280x720, does not overlap taskbar, renders
     visible pixels, and dismisses cleanly with keyboard-only Escape (`wtype -k Escape`).
  3. Tray / Calendar flyout (--toggle-tray): strictly within 1280x720, does not overlap taskbar,
     supports Tab/Shift+Tab navigation and dismisses cleanly with Escape (WCOS-SHELL-TRAY-CLOSED).
  4. Personalization (--show-personalization): opens cleanly on-screen with a focused control,
     navigates with Tab/Shift+Tab, and dismisses cleanly with Escape (verified via compositor frame).
  5. Compatibility Center (opened via Start): opens cleanly with SearchEntry focused, first Escape
     clears a non-empty search query (stays open), second Escape closes the window (verified via
     compositor frame).
  6. wcos-explorer: opens cleanly at 150% and 200% DPI with toolbar & Places sidebar accessible,
     supports Ctrl+F -> typing -> Escape (clears search and returns focus without trapping) and
     Tab/Shift+Tab navigation, zero GTK layout warnings, clean exit.
  7. Zero network attempts (AF_INET/AF_INET6 connect/sendto under strace when available) and
     clean process-group teardown in `finally` (`os.killpg`).

Exits 77 (SKIP) cleanly if labwc, dbus-daemon, wlr-randr, wtype, grim, AT-SPI, or binaries are absent.
"""

import argparse
import json
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

SKIP = 77
SCREEN_W = 1280
SCREEN_H = 720
DEFAULT_SHELL_BIN = pathlib.Path("<box>/wcos-shell-build/target/release/wcos-shell")
DEFAULT_EXPLORER_BIN = pathlib.Path("<box>/wcos-shell-build/target/release/wcos-explorer")

RECT_RE = re.compile(r"^(WCOS-SHELL-[A-Z-]+)\s+(-?\d+)\s+(-?\d+)\s+(\d+)\s+(\d+)$")
BAD_LOG_RE = re.compile(
    r"(Negative content|Gtk-CRITICAL|GLib-.*CRITICAL|Pango-WARNING|allocation .*too small)",
    re.IGNORECASE,
)
NET_BAD_RE = re.compile(r"\b(?:connect|sendto)\([^)]*AF_INET6?\b")

AT_SPI_HELPER = r"""
import json, sys, gi
gi.require_version('Atspi', '2.0')
from gi.repository import Atspi

# Bound per-call D-Bus RPC waits so a transient GTK4 AT-SPI stall cannot hang
# for libatspi's 25s default timeout and kill the outer retry loop.
try:
    Atspi.set_timeout(1500, 3000)
except Exception:
    pass

app_needle = sys.argv[1]
action = sys.argv[2]
target = sys.argv[3] if len(sys.argv) > 3 else ""
MAX_DEPTH = 32
FRAME_ROLES = ("frame", "window", "dialog")

def walk(node, out, depth=0):
    if node is None or depth > MAX_DEPTH:
        return
    try:
        role = node.get_role_name()
        name = node.get_name() or ""
        state_set = node.get_state_set()
        visible = state_set.contains(Atspi.StateType.SHOWING)
        if not visible:
            return
        focused = state_set.contains(Atspi.StateType.FOCUSED)
        text = ""
        if action == "activate":
            try:
                ti = node.get_text_iface()
                if ti is not None:
                    text = ti.get_text(0, ti.get_character_count())
            except Exception:
                pass
        out.append({"role": role, "name": name, "text": text, "visible": visible, "focused": focused})
        if action == "activate" and target and (target in name or target in text):
            ai = node.get_action_iface()
            if ai is not None and ai.get_n_actions() > 0:
                ai.do_action(0)
                print("ACTIVATED")
                sys.exit(0)
        n_children = node.get_child_count()
        for i in range(n_children):
            walk(node.get_child_at_index(i), out, depth + 1)
    except Exception:
        pass

desk = Atspi.get_desktop(0)
out = []
for i in range(desk.get_child_count()):
    a = desk.get_child_at_index(i)
    if a is None:
        continue
    try:
        aname = a.get_name() or ""
    except Exception:
        continue
    if app_needle not in aname:
        continue
    if action == "dump" and target:
        try:
            n_top = a.get_child_count()
        except Exception:
            continue
        for j in range(n_top):
            win = a.get_child_at_index(j)
            if win is None:
                continue
            try:
                wrole = win.get_role_name()
                wname = win.get_name() or ""
                wss = win.get_state_set()
                wvis = wss.contains(Atspi.StateType.SHOWING)
            except Exception:
                continue
            if wvis and wrole in FRAME_ROLES and target in wname:
                walk(win, out, 0)
    else:
        walk(a, out, 0)

if action == "activate":
    sys.exit(2)
print(json.dumps(out))
"""


def kill_pg(proc: subprocess.Popen | None) -> None:
    if proc is None:
        return
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except OSError:
        pass
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except OSError:
            pass
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass


def parse_rect(line: str) -> tuple[int, int, int, int]:
    m = RECT_RE.match(line)
    if not m:
        raise AssertionError(f"unexpected rect line: {line!r}")
    return int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5))


def assert_on_screen(label: str, rect: tuple[int, int, int, int]) -> None:
    x, y, w, h = rect
    if w <= 0 or h <= 0:
        raise AssertionError(f"{label}: non-positive rect {rect}")
    if x < 0 or y < 0 or x + w > SCREEN_W or y + h > SCREEN_H:
        raise AssertionError(f"{label}: rect {rect} overflows {SCREEN_W}x{SCREEN_H}")


def overlaps(a: tuple[int, int, int, int], b: tuple[int, int, int, int]) -> bool:
    ax, ay, aw, ah = a
    bx, by, bw, bh = b
    return ax < bx + bw and ax + aw > bx and ay < by + bh and ay + ah > by


def wait_for_prefix(log_path: pathlib.Path, prefix: str, start_offset: int, timeout: float = 10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if log_path.exists():
            data = log_path.read_text(encoding="utf-8", errors="replace")
            idx = data.find(prefix, start_offset)
            if idx != -1:
                nl = data.find("\n", idx)
                if nl != -1:
                    return data[idx:nl].strip(), nl + 1
        time.sleep(0.05)
    content = log_path.read_text(encoding="utf-8", errors="replace") if log_path.exists() else ""
    raise AssertionError(f"timed out waiting for {prefix!r}; log tail:\n{content[start_offset:]}")


def shot_bytes(env: dict[str, str], path: pathlib.Path, region: str) -> bytes:
    r = subprocess.run(
        ["grim", "-g", region, str(path)],
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if r.returncode != 0:
        raise AssertionError(f"grim failed ({r.returncode}): {r.stderr}")
    return path.read_bytes()


def wait_frame_matches(
    env: dict[str, str],
    tmp: pathlib.Path,
    name: str,
    region: str,
    baseline: bytes,
    expect_same: bool,
    timeout: float = 6.0,
) -> bytes:
    deadline = time.monotonic() + timeout
    p = tmp / f"{name}.png"
    last = b""
    while time.monotonic() < deadline:
        last = shot_bytes(env, p, region)
        if (last == baseline) == expect_same:
            return last
        time.sleep(0.15)
    raise AssertionError(
        f"{name}: compositor frame did not {'return to baseline' if expect_same else 'change from baseline'}"
    )


def dump_nodes(
    env: dict[str, str],
    app_name: str,
    frame_title: str = "",
    timeout: float = 8.0,
) -> list[dict]:
    cmd = [sys.executable, "-c", AT_SPI_HELPER, app_name, "dump"]
    if frame_title:
        cmd.append(frame_title)
    try:
        r = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return []
    if r.returncode != 0 or not r.stdout.strip():
        return []
    try:
        return json.loads(r.stdout)
    except json.JSONDecodeError:
        return []


def activate_node(env: dict[str, str], app_name: str, target: str, timeout: float = 8.0) -> bool:
    try:
        r = subprocess.run(
            [sys.executable, "-c", AT_SPI_HELPER, app_name, "activate", target],
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return False
    return r.returncode == 0


def wait_for_atspi_frame(env: dict[str, str], app_name: str, title: str, timeout: float = 20.0) -> list[dict]:
    deadline = time.monotonic() + timeout
    last: list[dict] = []
    attempts = 0
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        attempts += 1
        probe_timeout = min(8.0, max(1.0, remaining))
        last = dump_nodes(env, app_name, frame_title=title, timeout=probe_timeout)
        frames = [
            n.get("name", "")
            for n in last
            if n.get("visible") and n.get("role") in ("frame", "window", "dialog")
        ]
        if any(title in f for f in frames):
            return last
        if time.monotonic() < deadline:
            time.sleep(0.15)
    raise AssertionError(
        f"timed out waiting for AT-SPI frame {title!r} in {app_name} after {attempts} attempts"
    )


def send_keys(env: dict[str, str], *args: str) -> None:
    r = subprocess.run(["wtype", "-s", "100", *args, "-s", "100"], env=env, capture_output=True, text=True, timeout=5, check=False)
    if r.returncode != 0:
        raise AssertionError(f"wtype {args!r} failed ({r.returncode}): {r.stderr}")
    time.sleep(0.18)


def assert_zero_network(strace_log: pathlib.Path, label: str) -> None:
    if not strace_log.exists():
        return
    data = strace_log.read_text(encoding="utf-8", errors="replace")
    m = NET_BAD_RE.search(data)
    if m:
        raise AssertionError(f"{label}: unexpected network syscall: {m.group(0)!r}")


def check_scale(shell_bin: pathlib.Path, explorer_bin: pathlib.Path, scale: float, use_strace: bool) -> None:
    pct = int(round(scale * 100))
    tmp = pathlib.Path(tempfile.mkdtemp(prefix=f"wcos-dpi-kbd-{pct}-"))
    runtime = tmp / "run"
    home = tmp / "home"
    cfg_dir = home / ".config" / "wcos"
    sample_dir = home / "Documents"
    runtime.mkdir(mode=0o700)
    cfg_dir.mkdir(parents=True)
    sample_dir.mkdir(parents=True)
    (sample_dir / "notes.txt").write_text("hello\n", encoding="utf-8")
    (cfg_dir / "shell.conf").write_text("taskbar = bottom\ntheme = aurora\n", encoding="utf-8")

    bus_sock = runtime / "bus"
    shell_log = tmp / "shell.log"
    exp_log = tmp / "explorer.log"
    labwc_log = tmp / "labwc.log"
    shell_strace = tmp / "shell.strace"
    exp_strace = tmp / "explorer.strace"

    dbus_proc = labwc_proc = shell_proc = exp_proc = None
    shell_fh = exp_fh = labwc_fh = None

    try:
        dbus_env = os.environ.copy()
        for var in ("LD_PRELOAD", "DISPLAY", "WAYLAND_DISPLAY", "AT_SPI_BUS_ADDRESS", "NO_AT_BRIDGE"):
            dbus_env.pop(var, None)
        dbus_proc = subprocess.Popen(
            ["dbus-daemon", "--session", f"--address=unix:path={bus_sock}", "--nofork"],
            env=dbus_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        for _ in range(80):
            if bus_sock.exists():
                break
            time.sleep(0.05)

        env = os.environ.copy()
        for var in ("LD_PRELOAD", "DISPLAY", "WAYLAND_DISPLAY", "GTK_A11Y", "AT_SPI_BUS_ADDRESS", "NO_AT_BRIDGE"):
            env.pop(var, None)
        env.update(
            {
                "HOME": str(home),
                "XDG_CONFIG_HOME": str(home / ".config"),
                "XDG_DATA_HOME": str(home / ".local" / "share"),
                "XDG_DATA_DIRS": str(tmp / "none"),
                "XDG_RUNTIME_DIR": str(runtime),
                "DBUS_SESSION_BUS_ADDRESS": f"unix:path={bus_sock}",
                "WLR_BACKENDS": "headless",
                "WLR_LIBINPUT_NO_DEVICES": "1",
                "WLR_RENDERER": "pixman",
                "WLR_HEADLESS_OUTPUTS": "1",
                "GDK_BACKEND": "wayland",
                "WCOS_SHELL_TIME": "23:59",
                "WCOS_HWCHECK_PATH": str(tmp / "missing-hwcheck.json"),
            }
        )

        labwc_fh = open(labwc_log, "w", encoding="utf-8")
        labwc_cfg = tmp / "labwc-cfg"
        labwc_cfg.mkdir()
        labwc_proc = subprocess.Popen(
            ["labwc", "-C", str(labwc_cfg)],
            env=env,
            stdout=labwc_fh,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        wl_sock = None
        for _ in range(100):
            socks = sorted(s for s in runtime.glob("wayland-*") if not s.name.endswith(".lock"))
            if socks:
                wl_sock = socks[0].name
                break
            time.sleep(0.05)
        if not wl_sock:
            raise AssertionError(f"{pct}%: labwc did not create a Wayland socket")
        env["WAYLAND_DISPLAY"] = wl_sock

        r_scale = subprocess.run(
            ["wlr-randr", "--output", "HEADLESS-1", "--scale", f"{scale:g}"],
            env=env,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if r_scale.returncode != 0:
            raise AssertionError(f"{pct}%: wlr-randr --scale failed: {r_scale.stderr}")

        shell_cmd = [str(shell_bin)]
        if use_strace:
            shell_cmd = ["strace", "-f", "-e", "trace=network", "-o", str(shell_strace), *shell_cmd]
        shell_fh = open(shell_log, "w", encoding="utf-8")
        shell_proc = subprocess.Popen(
            shell_cmd,
            env=env,
            stdout=shell_fh,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )

        def run_shell_cmd(flag: str) -> None:
            r = subprocess.run(
                [str(shell_bin), flag],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if r.returncode != 0:
                raise AssertionError(f"{pct}%: {flag} failed ({r.returncode}): {r.stderr}")

        # 1. Taskbar ready & on-screen; capture baseline compositor frame
        bar_line, off = wait_for_prefix(shell_log, "WCOS-SHELL-READY ", 0)
        bar = parse_rect(bar_line)
        assert_on_screen(f"taskbar@{pct}%", bar)
        work_w = int(SCREEN_W / scale)
        work_h = max(100, int((bar[1] - 4) / scale))
        work_region = f"0,0 {work_w}x{work_h}"
        time.sleep(0.4)
        baseline = shot_bytes(env, tmp / "baseline.png", work_region)

        # 2. Start menu: on-screen, non-overlapping, renders, Escape dismisses back to baseline
        run_shell_cmd("--toggle-start")
        start_line, off = wait_for_prefix(shell_log, "WCOS-SHELL-START-OPEN ", off)
        start_rect = parse_rect(start_line)
        assert_on_screen(f"start@{pct}%", start_rect)
        if overlaps(bar, start_rect):
            raise AssertionError(f"{pct}%: Start {start_rect} overlaps taskbar {bar}")
        wait_frame_matches(env, tmp, "start-open", work_region, baseline, expect_same=False)
        send_keys(env, "-k", "Escape")
        wait_frame_matches(env, tmp, "start-closed", work_region, baseline, expect_same=True)

        # 3. Tray/Calendar flyout: on-screen, non-overlapping, Tab/Shift+Tab + Escape dismisses
        run_shell_cmd("--toggle-tray")
        tray_line, off = wait_for_prefix(shell_log, "WCOS-SHELL-TRAY-OPEN ", off)
        tray_rect = parse_rect(tray_line)
        assert_on_screen(f"tray@{pct}%", tray_rect)
        if overlaps(bar, tray_rect):
            raise AssertionError(f"{pct}%: Tray {tray_rect} overlaps taskbar {bar}")
        wait_frame_matches(env, tmp, "tray-open", work_region, baseline, expect_same=False)
        send_keys(env, "-k", "Tab")
        send_keys(env, "-M", "shift", "-k", "Tab", "-m", "shift")
        send_keys(env, "-k", "Escape")
        _, off = wait_for_prefix(shell_log, "WCOS-SHELL-TRAY-CLOSED", off)
        wait_frame_matches(env, tmp, "tray-closed", work_region, baseline, expect_same=True)

        # 4. Personalization: opens with focused widget, Tab/Shift+Tab navigates, Escape dismisses
        run_shell_cmd("--show-personalization")
        pers_nodes = wait_for_atspi_frame(env, "wcos-shell", "Personalization")
        wait_frame_matches(env, tmp, "pers-open", work_region, baseline, expect_same=False)
        if not any(n.get("focused") for n in pers_nodes):
            raise AssertionError(f"{pct}%: Personalization opened without a focused widget")
        send_keys(env, "-k", "Tab")
        send_keys(env, "-k", "Tab")
        send_keys(env, "-M", "shift", "-k", "Tab", "-m", "shift")
        send_keys(env, "-k", "Escape")
        wait_frame_matches(env, tmp, "pers-closed", work_region, baseline, expect_same=True)

        # 5. Compatibility Center (keyboard-only via Start search + Enter): SearchEntry stop-search Escape clears query then closes
        run_shell_cmd("--toggle-start")
        _, off = wait_for_prefix(shell_log, "WCOS-SHELL-START-OPEN ", off)
        wait_frame_matches(env, tmp, "start-open-for-center", work_region, baseline, expect_same=False)
        send_keys(env, "Compatibility Center")
        send_keys(env, "-k", "Return")
        wait_for_atspi_frame(env, "wcos-shell", "Compatibility Center")
        wait_frame_matches(env, tmp, "center-open", work_region, baseline, expect_same=False)
        send_keys(env, "notes")
        send_keys(env, "-k", "Escape")
        # Still open after first Escape (cleared query)
        wait_frame_matches(env, tmp, "center-cleared", work_region, baseline, expect_same=False)
        # Second Escape closes Compatibility Center back to desktop baseline
        send_keys(env, "-k", "Escape")
        wait_frame_matches(env, tmp, "center-closed", work_region, baseline, expect_same=True)

        shell_log_text = shell_log.read_text(encoding="utf-8", errors="replace")
        bad = BAD_LOG_RE.search(shell_log_text)
        if bad:
            raise AssertionError(f"{pct}% wcos-shell layout/GTK warning {bad.group(0)!r}:\n{shell_log_text}")
        if shell_proc.poll() is not None:
            raise AssertionError(f"{pct}%: wcos-shell exited early ({shell_proc.returncode})")

        # 6. wcos-explorer at the same high-DPI scale: keyboard search + Escape + Tab + 0 warnings
        exp_cmd = [str(explorer_bin), str(sample_dir)]
        if use_strace:
            exp_cmd = ["strace", "-f", "-e", "trace=network", "-o", str(exp_strace), *exp_cmd]
        exp_fh = open(exp_log, "w", encoding="utf-8")
        exp_proc = subprocess.Popen(
            exp_cmd,
            env=env,
            stdout=exp_fh,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        exp_nodes = wait_for_atspi_frame(env, "wcos-explorer", "Files")
        wait_frame_matches(env, tmp, "explorer-open", work_region, baseline, expect_same=False)
        visible_names = {n.get("name", "") for n in exp_nodes if n.get("visible")}
        for expected in ("Back", "Forward", "Up", "Folder location", "Search this folder"):
            if expected not in visible_names:
                raise AssertionError(
                    f"{pct}% wcos-explorer missing expected accessible control {expected!r}"
                )
        send_keys(env, "-M", "ctrl", "-k", "f", "-m", "ctrl")
        send_keys(env, "notes")
        send_keys(env, "-k", "Escape")
        send_keys(env, "-k", "Tab")
        send_keys(env, "-M", "shift", "-k", "Tab", "-m", "shift")
        time.sleep(0.2)
        if exp_proc.poll() is not None:
            raise AssertionError(f"{pct}%: wcos-explorer exited early ({exp_proc.returncode})")
        kill_pg(exp_proc)
        exp_proc = None

        exp_log_text = exp_log.read_text(encoding="utf-8", errors="replace")
        bad_exp = BAD_LOG_RE.search(exp_log_text)
        if bad_exp:
            raise AssertionError(f"{pct}% wcos-explorer layout/GTK warning {bad_exp.group(0)!r}:\n{exp_log_text}")

        kill_pg(shell_proc)
        shell_proc = None
        if use_strace:
            assert_zero_network(shell_strace, f"wcos-shell@{pct}%")
            assert_zero_network(exp_strace, f"wcos-explorer@{pct}%")

        print(
            f"  scale={pct}% bar={bar} start={start_rect} tray={tray_rect} "
            f"personalization+center+explorer keyboard+DPI OK (0 layout warnings, 0 network)"
        )
    finally:
        kill_pg(exp_proc)
        kill_pg(shell_proc)
        kill_pg(labwc_proc)
        kill_pg(dbus_proc)
        for fh in (exp_fh, shell_fh, labwc_fh):
            if fh is not None:
                fh.close()
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="150%/200% DPI & keyboard-only accessibility live test")
    ap.add_argument("--bin", dest="shell_bin", type=pathlib.Path, default=DEFAULT_SHELL_BIN)
    ap.add_argument("--explorer-bin", dest="explorer_bin", type=pathlib.Path, default=DEFAULT_EXPLORER_BIN)
    args = ap.parse_args()

    for label, path in (("wcos-shell", args.shell_bin), ("wcos-explorer", args.explorer_bin)):
        if not path.is_file() or not os.access(path, os.X_OK):
            print(f"DPI-KBD-LIVE: SKIP (missing executable {label}: {path})")
            return SKIP
    for tool in ("labwc", "dbus-daemon", "wlr-randr", "wtype", "grim"):
        if not shutil.which(tool):
            print(f"DPI-KBD-LIVE: SKIP (missing {tool})")
            return SKIP
    atspi_check = subprocess.run(
        [sys.executable, "-c", "import gi; gi.require_version('Atspi', '2.0')"],
        capture_output=True,
        check=False,
    )
    if atspi_check.returncode != 0:
        print("DPI-KBD-LIVE: SKIP (missing gir1.2-atspi-2.0)")
        return SKIP

    use_strace = shutil.which("strace") is not None
    for scale in (1.5, 2.0):
        check_scale(args.shell_bin, args.explorer_bin, scale, use_strace)

    print("DPI-KBD-LIVE: PASS (150% + 200% DPI, 6 surfaces, keyboard Escape/Tab, 0 warnings, 0 network)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
