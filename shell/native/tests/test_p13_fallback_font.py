#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""M1_SPEC P13 automated layout test: text fits with any fallback font.

With the preferred UI font missing and replaced by a wider, larger fallback font
(DejaVu Serif 13 via FONTCONFIG_FILE + gtk-4.0/settings.ini) and the widest 24h
clock string ("23:59"), verify across all four taskbar edges (bottom, top, left,
right) under headless labwc that:
  - The taskbar (WCOS-SHELL-READY) stays strictly within the 1280x720 output
    with no horizontal/vertical overflow.
  - Opening Start (wcos-shell --toggle-start -> WCOS-SHELL-START) stays strictly
    within 1280x720 and does not overlap the taskbar.
  - Zero GTK/Pango layout, allocation, or critical warnings are emitted.
"""

import argparse
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SCREEN_W = 1280
SCREEN_H = 720
EDGES = ("bottom", "top", "left", "right")

READY_RE = re.compile(r"^WCOS-SHELL-READY\s+(-?\d+)\s+(-?\d+)\s+(\d+)\s+(\d+)$")
START_RE = re.compile(r"^WCOS-SHELL-START-OPEN\s+(-?\d+)\s+(-?\d+)\s+(\d+)\s+(\d+)$")
BAD_LOG_RE = re.compile(
    r"(Negative content|Gtk-CRITICAL|GLib-.*CRITICAL|Pango-WARNING|allocation .*too small)",
    re.IGNORECASE,
)

FONTCONFIG_XML = """<?xml version="1.0"?>
<!DOCTYPE fontconfig SYSTEM "urn:fontconfig:fonts.dtd">
<fontconfig>
  <include ignore_missing="yes">/etc/fonts/fonts.conf</include>
  <alias>
    <family>sans-serif</family>
    <prefer><family>DejaVu Serif</family></prefer>
  </alias>
  <alias>
    <family>system-ui</family>
    <prefer><family>DejaVu Serif</family></prefer>
  </alias>
  <alias>
    <family>Inter</family>
    <prefer><family>DejaVu Serif</family></prefer>
  </alias>
  <alias>
    <family>Cantarell</family>
    <prefer><family>DejaVu Serif</family></prefer>
  </alias>
</fontconfig>
"""


def kill_proc_group(proc: subprocess.Popen | None) -> None:
    if proc is None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait(timeout=2)


def rects_overlap(a: tuple[int, int, int, int], b: tuple[int, int, int, int]) -> bool:
    ax, ay, aw, ah = a
    bx, by, bw, bh = b
    return ax < bx + bw and bx < ax + aw and ay < by + bh and by < ay + ah


def assert_on_screen(name: str, rect: tuple[int, int, int, int]) -> None:
    x, y, w, h = rect
    if w <= 0 or h <= 0:
        raise AssertionError(f"{name}: non-positive size {rect}")
    if x < 0 or y < 0 or x + w > SCREEN_W or y + h > SCREEN_H:
        raise AssertionError(
            f"{name}: rect {rect} overflows {SCREEN_W}x{SCREEN_H} screen"
        )


def check_edge(bin_path: Path, edge: str) -> tuple[tuple[int, int, int, int], tuple[int, int, int, int]]:
    tmp = Path(tempfile.mkdtemp(prefix=f"wcos-p13-{edge}-"))
    dbus = labwc = sh = None
    try:
        xdg_runtime = tmp / "run"
        xdg_config = tmp / "cfg"
        xdg_data = tmp / "data"
        xdg_runtime.mkdir(mode=0o700)
        (xdg_config / "wcos").mkdir(parents=True)
        (xdg_config / "gtk-4.0").mkdir(parents=True)
        xdg_data.mkdir()

        fc = tmp / "fonts.conf"
        fc.write_text(FONTCONFIG_XML, encoding="utf-8")
        (xdg_config / "gtk-4.0" / "settings.ini").write_text(
            "[Settings]\ngtk-font-name=DejaVu Serif 13\n",
            encoding="utf-8",
        )
        (xdg_config / "wcos" / "shell.conf").write_text(
            f"taskbar = {edge}\ntheme = aurora\n",
            encoding="utf-8",
        )

        env = os.environ.copy()
        env.pop("LD_PRELOAD", None)
        env.update(
            {
                "XDG_RUNTIME_DIR": str(xdg_runtime),
                "XDG_CONFIG_HOME": str(xdg_config),
                "XDG_DATA_HOME": str(xdg_data),
                "FONTCONFIG_FILE": str(fc),
                "WCOS_SHELL_TIME": "23:59",
                "WLR_BACKENDS": "headless",
                "WLR_RENDERER": "pixman",
                "WLR_LIBINPUT_NO_DEVICES": "1",
                "WLR_HEADLESS_OUTPUTS": "1",
                "NO_AT_BRIDGE": "1",
            }
        )

        dbus = subprocess.Popen(
            ["dbus-daemon", "--session", "--print-address=1", "--nofork"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            start_new_session=True,
        )
        assert dbus.stdout is not None
        env["DBUS_SESSION_BUS_ADDRESS"] = dbus.stdout.readline().strip()

        labwc = subprocess.Popen(
            ["labwc", "-s", "true"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            start_new_session=True,
        )
        sock = None
        for _ in range(60):
            socks = [s for s in xdg_runtime.glob("wayland-*") if not s.name.endswith(".lock")]
            if socks:
                sock = socks[0].name
                break
            time.sleep(0.1)
        if not sock:
            raise AssertionError(f"{edge}: labwc did not create a Wayland socket")
        env["WAYLAND_DISPLAY"] = sock

        log_path = tmp / "shell.log"
        with log_path.open("w", encoding="utf-8") as logf:
            sh = subprocess.Popen(
                [str(bin_path)],
                stdout=logf,
                stderr=subprocess.STDOUT,
                env=env,
                start_new_session=True,
            )

        def wait_match(pattern: re.Pattern[str], timeout: float = 6.0) -> tuple[int, int, int, int]:
            deadline = time.time() + timeout
            while time.time() < deadline:
                for line in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
                    m = pattern.match(line.strip())
                    if m:
                        return tuple(int(g) for g in m.groups())  # type: ignore[return-value]
                time.sleep(0.1)
            raise AssertionError(
                f"{edge}: timed out waiting for {pattern.pattern}; log:\n"
                + log_path.read_text(encoding="utf-8", errors="replace")
            )

        bar_rect = wait_match(READY_RE)
        assert_on_screen(f"taskbar({edge})", bar_rect)
        if edge in ("bottom", "top"):
            if bar_rect[2] > SCREEN_W or bar_rect[3] > 80:
                raise AssertionError(f"taskbar({edge}) unexpectedly bloated: {bar_rect}")
        else:
            if bar_rect[3] > SCREEN_H or bar_rect[2] > 96:
                raise AssertionError(f"taskbar({edge}) unexpectedly bloated: {bar_rect}")

        toggle = subprocess.run(
            [str(bin_path), "--toggle-start"],
            env=env,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if toggle.returncode != 0:
            raise AssertionError(
                f"{edge}: --toggle-start failed ({toggle.returncode}): {toggle.stderr}"
            )
        start_rect = wait_match(START_RE)
        assert_on_screen(f"start({edge})", start_rect)
        if rects_overlap(bar_rect, start_rect):
            raise AssertionError(
                f"{edge}: Start {start_rect} overlaps taskbar {bar_rect}"
            )

        log_text = log_path.read_text(encoding="utf-8", errors="replace")
        bad = BAD_LOG_RE.search(log_text)
        if bad:
            raise AssertionError(f"{edge}: layout/GTK warning {bad.group(0)!r}:\n{log_text}")
        if sh.poll() is not None:
            raise AssertionError(f"{edge}: wcos-shell exited early ({sh.returncode})")
        return bar_rect, start_rect
    finally:
        kill_proc_group(sh)
        kill_proc_group(labwc)
        kill_proc_group(dbus)
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="P13 fallback-font overflow layout test")
    ap.add_argument(
        "--bin",
        type=Path,
        default=Path("<box>/wcos-shell-build/target/release/wcos-shell"),
        help="Path to native wcos-shell binary",
    )
    args = ap.parse_args()
    if not args.bin.is_file():
        print(f"P13-FALLBACK-FONT: FAIL (missing binary {args.bin})", file=sys.stderr)
        return 1

    for edge in EDGES:
        bar_rect, start_rect = check_edge(args.bin, edge)
        print(f"  edge={edge:<6} taskbar={bar_rect} start={start_rect} OK")
    print("P13-FALLBACK-FONT: PASS (4/4 edges, DejaVu Serif 13, 0 layout warnings)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
