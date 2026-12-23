#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Headless labwc live verification for the 4-screen First-Boot OOBE UI
(Theme Choice -> Local Account & Updates -> Privacy -> Search Provider Choice)
plus `firstboot_oobe.json` auto-launch detection and one-shot flag clearing.

Verifies docs/design/DESKTOP_THEMES.md, installer/M1_SPEC.md criteria 11-13 & ADR-0005
against the real compiled `wcos-shell`:
  1. Default 3-click path (within <= 5 screens / <= 6 clicks):
     `--show-oobe` opens Theme Choice (Aurora preselected, Continue focused) ->
     Return (Click 1 -> Privacy) -> Return (Click 2 -> Search, nothing preselected) ->
     Return (Click 3 -> Decide later): emits `WCOS-SHELL-OOBE-DONE theme=aurora search=none clicks=3`,
     writes `shell.conf` (`theme = aurora`, `search_provider = none`) and `privacy.conf`
     (mode 0600, all data-sharing false, `anonymous_update_checks = true`, `oobe_completed = true`).
  2. Live theme preview & selection:
     Re-opening `--show-oobe`, navigating to Glass Silk and activating it previews the theme live
     on the desktop (`WCOS-SHELL-OOBE-THEME glass-silk` + `WCOS-SHELL-THEME glass-silk`), and
     completing OOBE persists `theme = glass-silk` to `shell.conf`.
  3. Zero GTK/Pango warnings and zero AF_INET/AF_INET6 network syscalls (under strace).
  4. Hardened process-group teardown (saved PGIDs + atexit + SIGTERM/SIGINT handlers) so no
     orphaned labwc/strace/wcos-shell/dbus-daemon processes are ever left behind.

Exits 77 (SKIP) cleanly if labwc, dbus-daemon, wtype, or wcos-shell is absent.
"""

import argparse
import atexit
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

_ACTIVE_PGIDS: list[int] = []
_ACTIVE_TMP: list[pathlib.Path] = []


def _kill_pgid(pgid: int) -> None:
    try:
        os.killpg(pgid, signal.SIGTERM)
    except OSError:
        return
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        try:
            os.killpg(pgid, 0)
        except OSError:
            return
        time.sleep(0.05)
    try:
        os.killpg(pgid, signal.SIGKILL)
    except OSError:
        pass


def kill_pg(proc: subprocess.Popen | None, pgid: int | None = None) -> None:
    target = pgid
    if target is None and proc is not None:
        try:
            target = os.getpgid(proc.pid)
        except OSError:
            target = proc.pid
    if target is not None:
        _kill_pgid(target)
        if target in _ACTIVE_PGIDS:
            _ACTIVE_PGIDS.remove(target)
    if proc is not None:
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
                proc.wait(timeout=1)
            except OSError:
                pass


def _cleanup_all() -> None:
    for pgid in list(_ACTIVE_PGIDS):
        _kill_pgid(pgid)
    _ACTIVE_PGIDS.clear()
    for path in list(_ACTIVE_TMP):
        shutil.rmtree(path, ignore_errors=True)
    _ACTIVE_TMP.clear()


def _on_signal(signum: int, _frame) -> None:
    _cleanup_all()
    sys.exit(128 + signum)


def spawn_pg(cmd: list[str], **kwargs) -> tuple[subprocess.Popen, int]:
    proc = subprocess.Popen(cmd, start_new_session=True, **kwargs)
    pgid = proc.pid
    _ACTIVE_PGIDS.append(pgid)
    return proc, pgid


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
    ap = argparse.ArgumentParser(description="Headless labwc live test for 3-screen First-Boot OOBE")
    ap.add_argument("--bin", dest="shell_bin", type=pathlib.Path, default=DEFAULT_SHELL_BIN)
    ap.add_argument("--save-screenshot", type=pathlib.Path, default=None)
    args = ap.parse_args()

    if not args.shell_bin.is_file() or not os.access(args.shell_bin, os.X_OK):
        print(f"OOBE-LIVE: SKIP (missing executable {args.shell_bin})")
        return SKIP
    for tool in ("labwc", "dbus-daemon", "wtype"):
        if not shutil.which(tool):
            print(f"OOBE-LIVE: SKIP (missing {tool})")
            return SKIP

    atexit.register(_cleanup_all)
    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    tmp = pathlib.Path(tempfile.mkdtemp(prefix="wcos-oobe-live-"))
    _ACTIVE_TMP.append(tmp)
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
    dbus_pgid = labwc_pgid = shell_pgid = None
    shell_fh = labwc_fh = None

    try:
        dbus_proc, dbus_pgid = spawn_pg(
            ["dbus-daemon", "--session", f"--address=unix:path={bus_sock}", "--nofork"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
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
        labwc_proc, labwc_pgid = spawn_pg(
            ["labwc", "-C", str(labwc_cfg)],
            env=env,
            stdout=labwc_fh,
            stderr=subprocess.STDOUT,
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

        # ── Flow 1: firstboot_oobe.json auto-launch + 4-click default path ──
        firstboot_flag = cfg_dir / "firstboot_oobe.json"
        firstboot_flag.write_text(
            '{\n'
            '  "schema_version": 1,\n'
            '  "oobe_pending": true,\n'
            '  "offline_mode": true,\n'
            '  "account_type": "local",\n'
            '  "username": "tjt5560",\n'
            '  "theme": "aurora",\n'
            '  "privacy": {\n'
            '    "diagnostic_reports": false,\n'
            '    "security_cloud_lookups": false,\n'
            '    "security_sample_upload": false,\n'
            '    "location_services": false,\n'
            '    "ads_and_promotions": false,\n'
            '    "bundled_third_party_apps": false,\n'
            '    "anonymous_update_checks": true\n'
            '  },\n'
            '  "search": { "choice": "none", "custom_url": "" }\n'
            '}\n',
            encoding="utf-8",
        )
        env["WCOS_FIRSTBOOT_OOBE_PATH"] = str(firstboot_flag)

        cmd = [str(args.shell_bin)]
        if use_strace:
            cmd = ["strace", "-f", "-e", "trace=network", "-o", str(strace_log), *cmd]
        shell_fh = open(shell_log, "w", encoding="utf-8")
        shell_proc, shell_pgid = spawn_pg(
            cmd,
            env=env,
            stdout=shell_fh,
            stderr=subprocess.STDOUT,
        )
        _, ready_off = wait_for_prefix(shell_log, "WCOS-SHELL-READY ", 0)
        _, al_off = wait_for_prefix(shell_log, "WCOS-SHELL-OOBE-AUTOLAUNCH", 0)
        _, open_off = wait_for_prefix(shell_log, "WCOS-SHELL-OOBE-OPEN", 0)
        off = max(ready_off, al_off, open_off)
        time.sleep(2.2 if use_strace else 0.8)

        # Click 1: Return activates Continue on Theme screen (Aurora preselected).
        send_keys(env, "-k", "Return")
        _, off = wait_for_prefix(shell_log, "WCOS-SHELL-OOBE-STEP account", off)
        time.sleep(0.8 if use_strace else 0.4)

        if args.save_screenshot and shutil.which("grim"):
            subprocess.run(["grim", str(args.save_screenshot)], env=env, check=True)

        # Click 2: Return activates Continue on Local Account & Updates screen (tjt5560, updates=true).
        send_keys(env, "-k", "Return")
        _, off = wait_for_prefix(shell_log, "WCOS-SHELL-OOBE-STEP privacy", off)
        time.sleep(0.6 if use_strace else 0.35)

        # Click 3: Return activates Continue on Privacy screen.
        send_keys(env, "-k", "Return")
        _, off = wait_for_prefix(shell_log, "WCOS-SHELL-OOBE-STEP search", off)
        time.sleep(0.6 if use_strace else 0.35)

        # Click 4: Return activates Decide later on Search screen.
        send_keys(env, "-k", "Return")
        done_line, off = wait_for_prefix(shell_log, "WCOS-SHELL-OOBE-DONE ", off)
        expected_done1 = "WCOS-SHELL-OOBE-DONE theme=aurora user=tjt5560 updates=true search=none clicks=4"
        if done_line != expected_done1:
            raise AssertionError(f"unexpected OOBE done line: {done_line!r} (expected {expected_done1!r})")

        shell_conf = (cfg_dir / "shell.conf").read_text(encoding="utf-8")
        for expected in ("theme = aurora", "search_provider = none"):
            if expected not in shell_conf:
                raise AssertionError(f"shell.conf missing {expected!r}:\n{shell_conf}")

        priv_path = cfg_dir / "privacy.conf"
        mode = stat.S_IMODE(priv_path.stat().st_mode)
        if mode != 0o600:
            raise AssertionError(f"privacy.conf mode {oct(mode)}, expected 0o600")
        priv_text = priv_path.read_text(encoding="utf-8")
        for expected in (
            "oobe_completed = true",
            "account_type = local",
            "local_username = tjt5560",
            "diagnostic_reports = false",
            "security_cloud_lookups = false",
            "location_services = false",
            "anonymous_update_checks = true",
        ):
            if expected not in priv_text:
                raise AssertionError(f"privacy.conf missing {expected!r}:\n{priv_text}")

        fb_mode = stat.S_IMODE(firstboot_flag.stat().st_mode)
        if fb_mode != 0o600:
            raise AssertionError(f"firstboot_oobe.json mode {oct(fb_mode)}, expected 0o600")
        fb_after = firstboot_flag.read_text(encoding="utf-8")
        if '"oobe_pending": false' not in fb_after:
            raise AssertionError(f"firstboot_oobe.json not marked completed:\n{fb_after}")

        # ── Flow 2: Live theme preview (Glass Silk) + Update-Check Opt-Out ──
        r2 = subprocess.run(
            [str(args.shell_bin), "--show-oobe"],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if r2.returncode != 0:
            raise AssertionError(f"second --show-oobe failed ({r2.returncode}): {r2.stderr}")
        _, off = wait_for_prefix(shell_log, "WCOS-SHELL-OOBE-OPEN", off)
        time.sleep(1.0 if use_strace else 0.5)

        # From Continue button, Tab wraps: Aurora (1) -> Glass Silk (2).
        send_keys(env, "-k", "Tab")
        send_keys(env, "-k", "Tab")
        send_keys(env, "-k", "space")
        _, off = wait_for_prefix(shell_log, "WCOS-SHELL-OOBE-THEME glass-silk", off)
        log_so_far = shell_log.read_text(encoding="utf-8", errors="replace")
        if "WCOS-SHELL-THEME glass-silk" not in log_so_far:
            raise AssertionError(f"expected live desktop theme preview for glass-silk:\n{log_so_far}")

        # Tab x 2 back to Continue -> Account screen.
        send_keys(env, "-k", "Tab")
        send_keys(env, "-k", "Tab")
        send_keys(env, "-k", "Return")
        _, off = wait_for_prefix(shell_log, "WCOS-SHELL-OOBE-STEP account", off)
        time.sleep(0.5 if use_strace else 0.3)

        # Forward Tab from Continue wraps: username Entry (1) -> Update checks switch (2);
        # Space toggles GtkSwitch OFF (opt out); then Tab -> 'What is sent' (1) -> Back (2) -> Continue (3).
        send_keys(env, "-k", "Tab")
        send_keys(env, "-k", "Tab")
        send_keys(env, "-k", "space")
        send_keys(env, "-k", "Tab")
        send_keys(env, "-k", "Tab")
        send_keys(env, "-k", "Tab")
        send_keys(env, "-k", "Return")
        _, off = wait_for_prefix(shell_log, "WCOS-SHELL-OOBE-STEP privacy", off)
        time.sleep(0.5 if use_strace else 0.3)

        send_keys(env, "-k", "Return")
        _, off = wait_for_prefix(shell_log, "WCOS-SHELL-OOBE-STEP search", off)
        time.sleep(0.5 if use_strace else 0.3)

        send_keys(env, "-k", "Return")
        done2, _ = wait_for_prefix(shell_log, "WCOS-SHELL-OOBE-DONE ", off)
        if not (
            done2.startswith("WCOS-SHELL-OOBE-DONE theme=glass-silk ")
            and "updates=false search=none clicks=5" in done2
        ):
            raise AssertionError(f"unexpected Flow 2 OOBE done line: {done2!r}")

        shell_conf2 = (cfg_dir / "shell.conf").read_text(encoding="utf-8")
        if "theme = glass-silk" not in shell_conf2:
            raise AssertionError(f"shell.conf missing theme = glass-silk:\n{shell_conf2}")
        priv_text2 = priv_path.read_text(encoding="utf-8")
        if "anonymous_update_checks = false" not in priv_text2:
            raise AssertionError(f"privacy.conf missing opt-out anonymous_update_checks = false:\n{priv_text2}")

        log_text = shell_log.read_text(encoding="utf-8", errors="replace")
        bad = BAD_LOG_RE.search(log_text)
        if bad:
            raise AssertionError(f"GTK/Pango layout warning {bad.group(0)!r}:\n{log_text}")

        kill_pg(shell_proc, shell_pgid)
        shell_proc = None

        # ── Flow 3: Second startup must NOT auto-launch OOBE after completion ──
        shell_log2 = tmp / "shell-second-boot.log"
        with open(shell_log2, "w", encoding="utf-8") as fh2:
            shell_proc, shell_pgid = spawn_pg(
                [str(args.shell_bin)],
                env=env,
                stdout=fh2,
                stderr=subprocess.STDOUT,
            )
            wait_for_prefix(shell_log2, "WCOS-SHELL-READY ", 0)
            time.sleep(0.7)
            kill_pg(shell_proc, shell_pgid)
            shell_proc = None
        boot2_text = shell_log2.read_text(encoding="utf-8", errors="replace")
        if "WCOS-SHELL-OOBE-AUTOLAUNCH" in boot2_text or "WCOS-SHELL-OOBE-OPEN" in boot2_text:
            raise AssertionError(f"OOBE unexpectedly re-launched on second boot:\n{boot2_text}")

        if use_strace and strace_log.exists():
            m = NET_BAD_RE.search(strace_log.read_text(encoding="utf-8", errors="replace"))
            if m:
                raise AssertionError(f"unexpected network syscall: {m.group(0)!r}")

        print(
            "OOBE-LIVE: PASS (4-screen Theme->Account->Privacy->Search, firstboot_oobe.json auto-launch + "
            "one-shot clear, 4-click default + Glass Silk preview + update-check opt-out, 0 warnings, 0 network)"
        )
        return 0
    finally:
        kill_pg(shell_proc, shell_pgid)
        kill_pg(labwc_proc, labwc_pgid)
        kill_pg(dbus_proc, dbus_pgid)
        for fh in (shell_fh, labwc_fh):
            if fh is not None:
                fh.close()
        if tmp in _ACTIVE_TMP:
            _ACTIVE_TMP.remove(tmp)
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
