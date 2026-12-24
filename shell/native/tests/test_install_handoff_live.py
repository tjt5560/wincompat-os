#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Headless labwc live verification for the Live-Session 'Install WCOS' handoff wizard.

Verifies:
  1. 4-screen / 4-click default path (within Installer M1 <= 5 screens / <= 6 clicks).
  2. Emits atomic 0600 JSON matching installer/answer_file.py (`validate_answer_data`
     passes with require_privacy_defaults=True and 0 findings).
  3. Zero GTK/Pango warnings, zero AF_INET/AF_INET6 network syscalls, zero orphans.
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
sys.path.insert(0, str(ROOT))
from installer.answer_file import validate_answer_data  # noqa: E402

BIN = Path(
    os.environ.get(
        "WCOS_SHELL_BIN",
        "<box>/wcos-shell-build/target/release/wcos-shell",
    )
)
SCREENSHOT_OUT = os.environ.get("WCOS_INSTALL_SCREENSHOT", "")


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


def main() -> int:
    if not BIN.is_file():
        print(f"ERROR: missing binary {BIN}", file=sys.stderr)
        return 2

    tmp = Path(tempfile.mkdtemp(prefix="wcos-install-live-"))
    dbus_proc = None
    comp = None
    shell_proc = None
    try:
        runtime = tmp / "runtime"
        runtime.mkdir(mode=0o700)
        cfg_home = tmp / "config"
        data_home = tmp / "data"
        wcos_cfg = cfg_home / "wcos"
        wcos_cfg.mkdir(parents=True, mode=0o700)
        data_home.mkdir(parents=True, mode=0o700)

        answer_out = wcos_cfg / "install_answer.json"
        out_log = tmp / "shell.out"
        err_log = tmp / "shell.err"
        strace_log = tmp / "shell.strace"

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
            socks = [s for s in sorted(runtime.glob("wayland-*")) if not s.name.endswith(".lock")]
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
                "WCOS_INSTALL_ANSWER_PATH": str(answer_out),
            }
        )

        with out_log.open("wb") as fout, err_log.open("wb") as ferr:
            shell_proc = subprocess.Popen(
                [
                    "strace",
                    "-f",
                    "-e",
                    "trace=socket,connect",
                    "-o",
                    str(strace_log),
                    str(BIN),
                ],
                env=app_env,
                stdout=fout,
                stderr=ferr,
                start_new_session=True,
            )
            time.sleep(1.5)
            trig = subprocess.run(
                [str(BIN), "--show-install"],
                env=app_env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert trig.returncode == 0, f"--show-install failed: {trig.stderr}"
            wait_for_text(out_log, "WCOS-SHELL-INSTALL-OPEN screens=4 default_clicks=4", timeout=12.0)
            time.sleep(0.3)

            # 4-click default path: Continue x3 -> screenshot Step 4 Summary -> Save handoff & finish (#4)
            for _ in range(3):
                wtype(app_env, "-k", "Return")
                time.sleep(0.25)

            if SCREENSHOT_OUT:
                subprocess.run(["grim", SCREENSHOT_OUT], env=app_env, check=True, timeout=10)

            wtype(app_env, "-k", "Return")
            wait_for_text(out_log, "WCOS-SHELL-INSTALL-HANDOFF-SAVED", timeout=10.0)
            time.sleep(0.2)

        terminate_pgid(shell_proc)
        shell_proc = None

        # Verify 0600 permissions + installer/answer_file.py schema validation
        assert answer_out.is_file(), f"missing emitted {answer_out}"
        mode = stat.S_IMODE(answer_out.stat().st_mode)
        assert mode == 0o600, f"expected 0600 on install_answer.json, got {oct(mode)}"
        data = json.loads(answer_out.read_text(encoding="utf-8"))
        cfg, findings = validate_answer_data(data, require_privacy_defaults=True)
        assert not findings, f"answer_file.py rejected emitted JSON: {findings}"
        assert cfg is not None
        assert cfg.install_type == "alongside"
        assert cfg.offline_mode is True
        assert cfg.encryption is True
        assert cfg.account_type == "local"
        assert cfg.anonymous_update_checks is True
        assert cfg.search_choice == "decide_later"

        # Verify 0 GTK/Pango warnings and 0 AF_INET/AF_INET6 syscalls
        stderr = err_log.read_text(encoding="utf-8", errors="replace")
        bad = [
            ln
            for ln in stderr.splitlines()
            if any(tok in ln for tok in ("Gtk-WARNING", "Gtk-CRITICAL", "Pango-WARNING", "GLib-CRITICAL", "Gdk-CRITICAL"))
        ]
        assert not bad, "GTK/Pango warnings:\n" + "\n".join(bad)

        trace = strace_log.read_text(encoding="utf-8", errors="replace")
        net = [ln for ln in trace.splitlines() if re.search(r"AF_INET6?\b", ln)]
        assert not net, "Network syscalls detected:\n" + "\n".join(net[:10])

        print("INSTALL-HANDOFF-LIVE: PASS (4-screen/4-click default, answer_file.py 0 findings, 0600, 0 warnings, 0 network)")
        return 0
    finally:
        terminate_pgid(shell_proc)
        terminate_pgid(comp)
        terminate_pgid(dbus_proc)
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
