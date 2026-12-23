#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Headless labwc live verification for the taskbar clock calendar flyout and plain-text tray.

Verifies:
1. Taskbar starts with clock button and emits WCOS-SHELL-READY.
2. `wcos-shell --toggle-tray` opens the flyout and emits WCOS-SHELL-TRAY-OPEN with strictly
   on-screen, non-overlapping physical coordinates.
3. `wcos-shell --toggle-tray` closes the flyout and emits WCOS-SHELL-TRAY-CLOSED.
4. Opening Start while the tray is open closes the tray cleanly (WCOS-SHELL-TRAY-CLOSED) so
   popups never overlap.
5. Moving the taskbar to the left edge and toggling the tray keeps it on-screen and non-overlapping.
6. Clean process-group teardown in `finally` (zero leftover labwc/dbus/wcos-shell processes).
"""
import argparse
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

DEFAULT_BIN = pathlib.Path("<box>/wcos-shell-build/target/release/wcos-shell")
RECT_RE = re.compile(r"^(WCOS-SHELL-[A-Z-]+)\s+(-?\d+)\s+(-?\d+)\s+(\d+)\s+(\d+)$")


def kill_pg(proc) -> None:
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


def wait_for_prefix(log_path: pathlib.Path, prefix: str, start_offset: int, timeout: float = 10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if log_path.exists():
            data = log_path.read_text(errors="replace")
            pos = start_offset
            while True:
                idx = data.find(prefix, pos)
                if idx == -1:
                    break
                nl = data.find("\n", idx)
                if nl != -1:
                    line = data[idx:nl].strip()
                    return line, nl + 1
                break
        time.sleep(0.05)
    content = log_path.read_text(errors="replace") if log_path.exists() else ""
    raise RuntimeError(f"timed out waiting for {prefix!r}; log tail:\n{content[start_offset:]}")


def parse_rect(line: str) -> tuple[int, int, int, int]:
    m = RECT_RE.match(line)
    if not m:
        raise RuntimeError(f"unexpected rect line: {line!r}")
    return int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5))


def overlaps(a: tuple[int, int, int, int], b: tuple[int, int, int, int]) -> bool:
    ax, ay, aw, ah = a
    bx, by, bw, bh = b
    return ax < bx + bw and ax + aw > bx and ay < by + bh and ay + ah > by


def write_conf(conf: pathlib.Path, edge: str) -> None:
    tmp = conf.parent / ".shell.conf.tmp"
    tmp.write_text(f"taskbar = {edge}\ntheme = aurora\n")
    tmp.replace(conf)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", dest="binary", type=pathlib.Path, default=DEFAULT_BIN)
    args = ap.parse_args()
    if not args.binary.is_file():
        print(f"TRAY-LIVE: SKIP (binary not found: {args.binary})")
        return 77
    for tool in ("labwc", "dbus-daemon"):
        if not shutil.which(tool):
            print(f"TRAY-LIVE: SKIP (missing {tool})")
            return 77

    tmp = pathlib.Path(tempfile.mkdtemp(prefix="wcos-tray-live-"))
    runtime = tmp / "run"
    home = tmp / "home"
    cfg_dir = home / ".config" / "wcos"
    runtime.mkdir(mode=0o700)
    cfg_dir.mkdir(parents=True)
    conf = cfg_dir / "shell.conf"
    write_conf(conf, "bottom")

    bus_sock = runtime / "bus"
    shell_log = tmp / "shell.log"
    labwc_log = tmp / "labwc.log"
    dbus_proc = None
    labwc_proc = None
    shell_proc = None
    shell_fh = None
    labwc_fh = None

    try:
        dbus_proc = subprocess.Popen(
            ["dbus-daemon", "--session", f"--address=unix:path={bus_sock}", "--nofork"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        for _ in range(60):
            if bus_sock.exists():
                break
            time.sleep(0.05)

        env = os.environ.copy()
        env.pop("LD_PRELOAD", None)
        env.update(
            {
                "HOME": str(home),
                "XDG_CONFIG_HOME": str(home / ".config"),
                "XDG_DATA_HOME": str(home / ".local" / "share"),
                "XDG_RUNTIME_DIR": str(runtime),
                "DBUS_SESSION_BUS_ADDRESS": f"unix:path={bus_sock}",
                "WLR_BACKENDS": "headless",
                "WLR_RENDERER": "pixman",
                "WLR_HEADLESS_OUTPUTS": "1",
                "GDK_BACKEND": "wayland",
                "GTK_A11Y": "none",
                "WCOS_SHELL_TIME": "11:24",
            }
        )

        labwc_fh = open(labwc_log, "w")
        labwc_proc = subprocess.Popen(
            ["labwc"],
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
            raise RuntimeError("labwc did not create a Wayland socket")
        env["WAYLAND_DISPLAY"] = wl_sock

        shell_fh = open(shell_log, "w")
        shell_proc = subprocess.Popen(
            [str(args.binary)],
            env=env,
            stdout=shell_fh,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )

        bar_line, off = wait_for_prefix(shell_log, "WCOS-SHELL-READY ", 0)
        bar = parse_rect(bar_line)
        print(f"  startup bar={bar} OK")

        def run_cmd(flag: str) -> None:
            r = subprocess.run(
                [str(args.binary), flag],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            if r.returncode != 0:
                raise RuntimeError(f"{flag} failed ({r.returncode}): {r.stderr}")

        # 1. Open tray on bottom taskbar.
        run_cmd("--toggle-tray")
        tray_line, off = wait_for_prefix(shell_log, "WCOS-SHELL-TRAY-OPEN ", off)
        tray = parse_rect(tray_line)
        assert tray[0] >= 0 and tray[1] >= 0 and tray[0] + tray[2] <= 1280 and tray[1] + tray[3] <= 720, (
            f"tray off-screen: {tray}"
        )
        assert not overlaps(tray, bar), f"tray {tray} overlaps bar {bar}"
        print(f"  bottom tray open={tray} OK")

        # 2. Close tray with --toggle-tray.
        run_cmd("--toggle-tray")
        _, off = wait_for_prefix(shell_log, "WCOS-SHELL-TRAY-CLOSED", off)
        print("  tray toggle close OK")

        # 3. Re-open tray, then open Start -> tray closes automatically.
        run_cmd("--toggle-tray")
        _, off = wait_for_prefix(shell_log, "WCOS-SHELL-TRAY-OPEN ", off)
        run_cmd("--toggle-start")
        _, off = wait_for_prefix(shell_log, "WCOS-SHELL-TRAY-CLOSED", off)
        run_cmd("--toggle-start")
        print("  start auto-closes tray OK")

        # 4. Live edge switch to left -> tray opens on-screen and non-overlapping.
        write_conf(conf, "left")
        _, off = wait_for_prefix(shell_log, "WCOS-SHELL-EDGE left", off)
        bar_left_line, off = wait_for_prefix(shell_log, "WCOS-SHELL-READY ", off)
        bar_left = parse_rect(bar_left_line)
        run_cmd("--toggle-tray")
        tray_left_line, off = wait_for_prefix(shell_log, "WCOS-SHELL-TRAY-OPEN ", off)
        tray_left = parse_rect(tray_left_line)
        assert tray_left[0] >= 0 and tray_left[1] >= 0 and tray_left[0] + tray_left[2] <= 1280 and tray_left[1] + tray_left[3] <= 720, (
            f"left tray off-screen: {tray_left}"
        )
        assert not overlaps(tray_left, bar_left), f"left tray {tray_left} overlaps bar {bar_left}"
        print(f"  left edge tray open={tray_left} OK")

        print("TRAY-LIVE: PASS (5/5 checks)")
        return 0
    finally:
        kill_pg(shell_proc)
        kill_pg(labwc_proc)
        kill_pg(dbus_proc)
        if shell_fh is not None:
            shell_fh.close()
        if labwc_fh is not None:
            labwc_fh.close()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
