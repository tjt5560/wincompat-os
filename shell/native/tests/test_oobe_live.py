#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Headless labwc live verification for the First-Boot OOBE Privacy & Search-Provider Choice UI.

Verifies installer/M1_SPEC.md criteria 11-13 & ADR-0005 against the real compiled `wcos-shell`:
  1. Default path (<= 2 clicks, keyboard-only): `--show-oobe` opens Privacy screen with Continue
     focused -> Return (Click 1) advances to Search screen with Decide later focused -> Return
     (Click 2) completes OOBE (`WCOS-SHELL-OOBE-DONE search=none clicks=2`), writing `shell.conf`
     (`search_provider = none`) and `privacy.conf` (mode 0600, all data-sharing false,
     `anonymous_update_checks = true`, `oobe_completed = true`).
  2. Zero GTK/Pango layout warnings and zero AF_INET/AF_INET6 network syscalls (under strace).

Exits 77 (SKIP) cleanly if labwc, dbus-daemon, wtype, or wcos-shell is absent.
"""

import argparse
import os
import pathlib
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

SKIP = 77
DEFAULT_SHELL_BIN = pathlib.Path("<box>/wcos-shell-build/target/release/wcos-shell")
BAD_LOG_RE = re.compile(
    r"(Negative content|Gtk-CRITICAL|GLib-.*CRITICAL|Pango-WARNING|allocation .*too small)",
    re.IGNORECASE,
)
NET_BAD_RE = re.compile(r"\b(?:connect|sendto)\([^)]*AF_INET6?\b")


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
    raise AssertionError(f"timed out waiting for {prefix!r}; full log:\n{content}")


def send_keys(env: dict[str, str], *args: str) -> None:
    r = subprocess.run(
        ["wtype", "-s", "100", *args, "-s", "100"],
        env=env,
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    if r.returncode != 0:
        raise AssertionError(f"wtype {args!r} failed ({r.returncode}): {r.stderr}")
    time.sleep(0.2)


def main() -> int:
    ap = argparse.ArgumentParser(description="Headless labwc live test for First-Boot OOBE")
    ap.add_argument("--bin", dest="shell_bin", type=pathlib.Path, default=DEFAULT_SHELL_BIN)
    args = ap.parse_args()

    if not args.shell_bin.is_file() or not os.access(args.shell_bin, os.X_OK):
        print(f"OOBE-LIVE: SKIP (missing executable {args.shell_bin})")
        return SKIP
    for tool in ("labwc", "dbus-daemon", "wtype"):
        if not shutil.which(tool):
            print(f"OOBE-LIVE: SKIP (missing {tool})")
            return SKIP

    tmp = pathlib.Path(tempfile.mkdtemp(prefix="wcos-oobe-live-"))
    runtime = tmp / "run"
    home = tmp / "home"
    cfg_dir = home / ".config" / "wcos"
    labwc_cfg = tmp / "labwc-cfg"
    runtime.mkdir(mode=0o700)
    cfg_dir.mkdir(parents=True)
    labwc_cfg.mkdir()

    bus_sock = runtime / "bus"
    shell_log = tmp / "shell.log"
    labwc_log = tmp / "labwc.log"
    strace_log = tmp / "shell.strace"
    use_strace = shutil.which("strace") is not None

    dbus_proc = labwc_proc = shell_proc = None
    shell_fh = labwc_fh = None

    try:
        dbus_proc = subprocess.Popen(
            ["dbus-daemon", "--session", f"--address=unix:path={bus_sock}", "--nofork"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        for _ in range(80):
            if bus_sock.exists():
                break
            time.sleep(0.05)

        env = os.environ.copy()
        env.pop("LD_PRELOAD", None)
        env.pop("DISPLAY", None)
        env.pop("WAYLAND_DISPLAY", None)
        env.update(
            {
                "HOME": str(home),
                "XDG_CONFIG_HOME": str(home / ".config"),
                "XDG_DATA_HOME": str(home / ".local" / "share"),
                "XDG_DATA_DIRS": "/usr/share",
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
            raise AssertionError("labwc did not create a Wayland socket")
        env["WAYLAND_DISPLAY"] = wl_sock

        cmd = [str(args.shell_bin)]
        if use_strace:
            cmd = ["strace", "-f", "-e", "trace=network", "-o", str(strace_log), *cmd]
        shell_fh = open(shell_log, "w", encoding="utf-8")
        shell_proc = subprocess.Popen(
            cmd,
            env=env,
            stdout=shell_fh,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        _, off = wait_for_prefix(shell_log, "WCOS-SHELL-READY ", 0)

        r = subprocess.run(
            [str(args.shell_bin), "--show-oobe"],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if r.returncode != 0:
            raise AssertionError(f"--show-oobe failed ({r.returncode}): {r.stderr}")
        _, oobe_start = wait_for_prefix(shell_log, "WCOS-SHELL-OOBE-OPEN", off)
        # Under strace + software pixman, wait for the OOBE window to map and gain focus.
        time.sleep(2.2 if use_strace else 0.8)

        # Click 1: Return activates focused Continue on Privacy screen.
        send_keys(env, "-k", "Return")
        _, off = wait_for_prefix(shell_log, "WCOS-SHELL-OOBE-STEP search", oobe_start)
        time.sleep(0.6 if use_strace else 0.35)
        # Click 2: Return activates focused Decide later on Search screen.
        send_keys(env, "-k", "Return")
        done_line, _ = wait_for_prefix(shell_log, "WCOS-SHELL-OOBE-DONE ", off)
        if done_line != "WCOS-SHELL-OOBE-DONE search=none clicks=2":
            raise AssertionError(f"unexpected OOBE done line: {done_line!r}")

        shell_conf = (cfg_dir / "shell.conf").read_text(encoding="utf-8")
        if "search_provider = none" not in shell_conf:
            raise AssertionError(f"shell.conf missing search_provider = none:\n{shell_conf}")

        priv_path = cfg_dir / "privacy.conf"
        mode = stat.S_IMODE(priv_path.stat().st_mode)
        if mode != 0o600:
            raise AssertionError(f"privacy.conf mode {oct(mode)}, expected 0o600")
        priv_text = priv_path.read_text(encoding="utf-8")
        for expected in (
            "oobe_completed = true",
            "diagnostic_reports = false",
            "security_cloud_lookups = false",
            "location_services = false",
            "anonymous_update_checks = true",
        ):
            if expected not in priv_text:
                raise AssertionError(f"privacy.conf missing {expected!r}:\n{priv_text}")

        log_text = shell_log.read_text(encoding="utf-8", errors="replace")
        bad = BAD_LOG_RE.search(log_text)
        if bad:
            raise AssertionError(f"GTK/Pango layout warning {bad.group(0)!r}:\n{log_text}")

        kill_pg(shell_proc)
        shell_proc = None
        if use_strace and strace_log.exists():
            m = NET_BAD_RE.search(strace_log.read_text(encoding="utf-8", errors="replace"))
            if m:
                raise AssertionError(f"unexpected network syscall: {m.group(0)!r}")

        print("OOBE-LIVE: PASS (2-click default path, all data-sharing off, updates on, search=none, 0 warnings, 0 network)")
        return 0
    finally:
        kill_pg(shell_proc)
        kill_pg(labwc_proc)
        kill_pg(dbus_proc)
        for fh in (shell_fh, labwc_fh):
            if fh is not None:
                fh.close()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
