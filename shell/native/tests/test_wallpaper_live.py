#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Headless labwc live verification for per-theme default wallpapers and safe custom wallpaper fallback.

Verifies without restarting wcos-shell:
1. Initial Aurora theme default wallpaper (WCOS-SHELL-WALLPAPER theme:aurora)
2. Live switch to Glass Silk and Dusk Ridges default wallpapers
3. Live valid local PNG custom wallpaper (WCOS-SHELL-WALLPAPER custom)
4. Symlink custom wallpaper refused -> falls back to theme default
5. Corrupt .png custom wallpaper refused -> falls back to theme default
6. Clean process-group teardown in finally (zero leftover labwc/dbus/wcos-shell processes).
"""
import argparse
import os
import pathlib
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
import zlib

ROOT = pathlib.Path(__file__).resolve().parents[3]
DEFAULT_BIN = pathlib.Path("<box>/wcos-shell-build/target/release/wcos-shell")


def make_png_4x4(path: pathlib.Path) -> None:
    """Write a valid 4x4 RGBA PNG using only the Python standard library."""
    def chunk(kind: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(kind + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", crc)

    raw = b"".join(b"\x00" + b"\x2d\xd4\xbf\xff" * 4 for _ in range(4))
    ihdr = struct.pack(">IIBBBBB", 4, 4, 8, 6, 0, 0, 0)
    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(raw))
        + chunk(b"IEND", b"")
    )
    path.write_bytes(png)


def kill_pg(proc) -> None:
    if proc is None:
        return
    try:
        pgid = os.getpgid(proc.pid)
        os.killpg(pgid, signal.SIGTERM)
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


def wait_for_line(log_path: pathlib.Path, needle: str, start_offset: int, timeout: float = 10.0) -> int:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if log_path.exists():
            data = log_path.read_text(errors="replace")
            pos = data.find(needle, start_offset)
            if pos != -1:
                return pos + len(needle)
        time.sleep(0.05)
    content = log_path.read_text(errors="replace") if log_path.exists() else ""
    raise RuntimeError(f"timed out waiting for {needle!r}; log tail:\n{content[start_offset:]}")


def write_conf(conf: pathlib.Path, theme: str, wallpaper: str) -> None:
    tmp = conf.parent / ".shell.conf.tmp"
    tmp.write_text(f"taskbar = bottom\ntheme = {theme}\nwallpaper = {wallpaper}\n")
    tmp.replace(conf)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", dest="binary", type=pathlib.Path, default=DEFAULT_BIN)
    args = ap.parse_args()
    if not args.binary.is_file():
        print(f"WALLPAPER-LIVE: SKIP (binary not found: {args.binary})")
        return 77
    for tool in ("labwc", "dbus-daemon"):
        if not shutil.which(tool):
            print(f"WALLPAPER-LIVE: SKIP (missing {tool})")
            return 77

    tmp = pathlib.Path(tempfile.mkdtemp(prefix="wcos-wp-live-"))
    runtime = tmp / "run"
    home = tmp / "home"
    cfg_dir = home / ".config" / "wcos"
    runtime.mkdir(mode=0o700)
    cfg_dir.mkdir(parents=True)
    conf = cfg_dir / "shell.conf"
    write_conf(conf, "aurora", "default")

    valid_png = home / "valid.png"
    make_png_4x4(valid_png)
    symlink_png = home / "link.png"
    symlink_png.symlink_to(valid_png)
    corrupt_png = home / "corrupt.png"
    corrupt_png.write_bytes(b"not a png at all")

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
                "WCOS_SHELL_TIME": "12:00",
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
            socks = sorted(runtime.glob("wayland-*"))
            socks = [s for s in socks if not s.name.endswith(".lock")]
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

        off = 0
        off = wait_for_line(shell_log, "WCOS-SHELL-WALLPAPER theme:aurora", off)
        off = wait_for_line(shell_log, "WCOS-SHELL-READY ", 0)
        print("  startup theme=aurora wallpaper=default OK")

        write_conf(conf, "glass-silk", "default")
        off = wait_for_line(shell_log, "WCOS-SHELL-WALLPAPER theme:glass-silk", off)
        print("  live switch theme=glass-silk OK")

        write_conf(conf, "dusk-ridges", "default")
        off = wait_for_line(shell_log, "WCOS-SHELL-WALLPAPER theme:dusk-ridges", off)
        print("  live switch theme=dusk-ridges OK")

        write_conf(conf, "dusk-ridges", str(valid_png))
        off = wait_for_line(shell_log, "WCOS-SHELL-WALLPAPER custom", off)
        print("  live switch custom valid PNG OK")

        write_conf(conf, "dusk-ridges", str(symlink_png))
        off = wait_for_line(shell_log, "WCOS-SHELL-WALLPAPER theme:dusk-ridges", off)
        print("  symlink custom wallpaper -> fallback to theme default OK")

        write_conf(conf, "dusk-ridges", str(corrupt_png))
        off = wait_for_line(shell_log, "WCOS-SHELL-WALLPAPER theme:dusk-ridges", off)
        print("  corrupt custom PNG -> fallback to theme default OK")

        write_conf(conf, "aurora", "default")
        off = wait_for_line(shell_log, "WCOS-SHELL-WALLPAPER theme:aurora", off)
        print("  reset to aurora default OK")

        print("WALLPAPER-LIVE: PASS (7/7 checks)")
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
