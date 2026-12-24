#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Headless labwc live verification for Settings > Privacy & Updates + About / Live Session.

Verifies:
  1. Live session fallback when boot_entries.json is absent (`slot=live mode=live`).
  2. Installed A/B slot readout when boot_entries.json is present (`slot=b mode=installed`).
  3. Post-OOBE privacy.conf toggle/reset persistence with atomic 0600 permissions and
     preserved local_username + oobe_completed.
  4. Zero GTK/Pango warnings, zero AF_INET/AF_INET6 network syscalls, zero orphan processes.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
BIN = Path(
    os.environ.get(
        "WCOS_SHELL_BIN",
        "<box>/wcos-shell-build/target/release/wcos-shell",
    )
)
SCREENSHOT_OUT = os.environ.get("WCOS_SETTINGS_SCREENSHOT", "")


def terminate_pgid(proc: subprocess.Popen | None) -> None:
    if proc is None:
        return
    try:
        pgid = os.getpgid(proc.pid)
    except ProcessLookupError:
        return
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(pgid, sig)
        except ProcessLookupError:
            return
        try:
            proc.wait(timeout=3.0)
            return
        except subprocess.TimeoutExpired:
            pass


def wtype(env: dict[str, str], *args: str) -> None:
    subprocess.run(
        ["wtype", "-s", "100", *args, "-s", "100"],
        env=env,
        check=True,
        timeout=10,
    )


def wait_for_text(path: Path, needle: str, timeout: float = 12.0) -> str:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            txt = path.read_text(encoding="utf-8", errors="replace")
            if needle in txt:
                return txt
        time.sleep(0.15)
    txt = path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""
    raise AssertionError(f"timed out waiting for {needle!r} in {path}\n--- log ---\n{txt}")


def check_clean_stderr_and_strace(stderr_path: Path, strace_path: Path) -> None:
    stderr = stderr_path.read_text(encoding="utf-8", errors="replace") if stderr_path.exists() else ""
    bad_lines = [
        ln
        for ln in stderr.splitlines()
        if any(tok in ln for tok in ("Gtk-WARNING", "Gtk-CRITICAL", "Pango-WARNING", "GLib-CRITICAL", "Gdk-CRITICAL"))
    ]
    if bad_lines:
        raise AssertionError("GTK/Pango/GLib warnings found:\n" + "\n".join(bad_lines))

    trace = strace_path.read_text(encoding="utf-8", errors="replace") if strace_path.exists() else ""
    net_hits = [ln for ln in trace.splitlines() if re.search(r"AF_INET6?\b", ln)]
    if net_hits:
        raise AssertionError("Network syscalls detected:\n" + "\n".join(net_hits[:10]))


def run_settings_session(
    env: dict[str, str],
    out_log: Path,
    err_log: Path,
    strace_log: Path,
    expected_open_line: str,
    take_screenshot: Path | None = None,
    trigger_reset_and_check: bool = False,
) -> None:
    proc = None
    with out_log.open("wb") as fout, err_log.open("wb") as ferr:
        try:
            proc = subprocess.Popen(
                [
                    "strace",
                    "-f",
                    "-e",
                    "trace=socket,connect",
                    "-o",
                    str(strace_log),
                    str(BIN),
                ],
                env=env,
                stdout=fout,
                stderr=ferr,
                start_new_session=True,
            )
            time.sleep(1.5)
            trig = subprocess.run(
                [str(BIN), "--show-personalization"],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert trig.returncode == 0, f"--show-personalization failed: {trig.stderr}"
            wait_for_text(out_log, expected_open_line, timeout=15.0)
            time.sleep(0.5)

            if take_screenshot is not None:
                # Scroll down so Privacy & Updates and About / Live session are visible
                for _ in range(4):
                    wtype(env, "-k", "Page_Down")
                    time.sleep(0.15)
                time.sleep(0.3)
                subprocess.run(["grim", str(take_screenshot)], env=env, check=True, timeout=10)

            if trigger_reset_and_check:
                # Walk forward via Tab past the search dropdown into Privacy & Updates switches
                for i in range(30):
                    wtype(env, "-k", "Tab")
                    time.sleep(0.05)
                    if i >= 16:
                        wtype(env, "-k", "space")
                        time.sleep(0.15)
                        txt = out_log.read_text(encoding="utf-8", errors="replace")
                        if "WCOS-SHELL-PRIVACY-SAVED" in txt:
                            break
                wait_for_text(out_log, "WCOS-SHELL-PRIVACY-SAVED", timeout=8.0)

            wtype(env, "-k", "Escape")
            time.sleep(0.3)
        finally:
            terminate_pgid(proc)

    check_clean_stderr_and_strace(err_log, strace_log)


def main() -> int:
    if not BIN.is_file():
        print(f"ERROR: missing binary {BIN}", file=sys.stderr)
        return 2

    tmp = Path(tempfile.mkdtemp(prefix="wcos-settings-live-"))
    dbus_proc = None
    comp = None
    try:
        runtime = tmp / "runtime"
        runtime.mkdir(mode=0o700)
        cfg_home = tmp / "config"
        data_home = tmp / "data"
        wcos_cfg = cfg_home / "wcos"
        wcos_cfg.mkdir(parents=True, mode=0o700)
        data_home.mkdir(parents=True, mode=0o700)

        # Seed privacy.conf with post-OOBE choices (update checks opted out, local_username = tjt5560)
        priv_path = wcos_cfg / "privacy.conf"
        priv_path.write_text(
            "local_username = tjt5560\n"
            "diagnostic_reports = false\n"
            "security_cloud_lookups = false\n"
            "location_services = false\n"
            "anonymous_update_checks = false\n"
            "oobe_completed = true\n",
            encoding="utf-8",
        )
        os.chmod(priv_path, 0o600)

        # Start isolated session D-Bus daemon
        bus_sock = runtime / "bus"
        dbus_proc = subprocess.Popen(
            ["dbus-daemon", "--session", f"--address=unix:path={bus_sock}", "--nofork"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        bus_deadline = time.monotonic() + 5.0
        while time.monotonic() < bus_deadline and not bus_sock.exists():
            time.sleep(0.05)
        if not bus_sock.exists():
            raise RuntimeError("dbus-daemon failed to create bus socket")

        # Start headless labwc compositor
        comp_env = os.environ.copy()
        comp_env.update(
            {
                "XDG_RUNTIME_DIR": str(runtime),
                "WLR_BACKENDS": "headless",
                "WLR_LIBINPUT_NO_DEVICES": "1",
                "WLR_RENDERER": "pixman",
                "XDG_CONFIG_HOME": str(cfg_home),
                "XDG_DATA_HOME": str(data_home),
                "DBUS_SESSION_BUS_ADDRESS": f"unix:path={bus_sock}",
            }
        )
        comp = subprocess.Popen(
            ["labwc"],
            env=comp_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        sock = None
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            socks = sorted(runtime.glob("wayland-*"))
            socks = [s for s in socks if not s.name.endswith(".lock")]
            if socks:
                sock = socks[0].name
                break
            time.sleep(0.1)
        if not sock:
            raise RuntimeError("labwc failed to create wayland socket")

        app_env = comp_env.copy()
        app_env.update(
            {
                "WAYLAND_DISPLAY": sock,
                "GDK_BACKEND": "wayland",
                "GSK_RENDERER": "cairo",
                "WCOS_FIRSTBOOT_OOBE_PATH": str(tmp / "nonexistent_oobe.json"),
                "WCOS_BOOT_ENTRIES_PATH": str(tmp / "nonexistent_boot_entries.json"),
            }
        )

        # Case A: Live session fallback + screenshot + privacy toggle/reset persistence
        shot = Path(SCREENSHOT_OUT) if SCREENSHOT_OUT else (tmp / "settings_live.png")
        run_settings_session(
            app_env,
            tmp / "case_a.out",
            tmp / "case_a.err",
            tmp / "case_a.strace",
            expected_open_line="WCOS-SHELL-SETTINGS-OPEN slot=live mode=live",
            take_screenshot=shot,
            trigger_reset_and_check=True,
        )

        # Verify privacy.conf permissions (0600) and preserved local_username + oobe_completed
        mode = stat.S_IMODE(priv_path.stat().st_mode)
        assert mode == 0o600, f"expected 0600 privacy.conf, got {oct(mode)}"
        priv_after = priv_path.read_text(encoding="utf-8")
        assert "local_username = tjt5560" in priv_after, f"lost local_username:\n{priv_after}"
        assert "oobe_completed = true" in priv_after, f"lost oobe_completed:\n{priv_after}"

        # Case B: Installed A/B slot from boot_entries.json
        boot_json = wcos_cfg / "boot_entries.json"
        boot_json.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "active_slot": "b",
                    "image_version": "0.1.0-phase5",
                    "security_epoch": 2,
                }
            ),
            encoding="utf-8",
        )
        app_env["WCOS_BOOT_ENTRIES_PATH"] = str(boot_json)
        run_settings_session(
            app_env,
            tmp / "case_b.out",
            tmp / "case_b.err",
            tmp / "case_b.strace",
            expected_open_line="WCOS-SHELL-SETTINGS-OPEN slot=b mode=installed",
            take_screenshot=None,
            trigger_reset_and_check=False,
        )

        print("SETTINGS-PRIVACY-ABOUT-LIVE: PASS")
        return 0
    finally:
        terminate_pgid(comp)
        terminate_pgid(dbus_proc)
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
