#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 6 cold-start latency and idle RSS/CPU budget regression test across all
6 native GTK 4 surfaces under headless labwc (software pixman/cairo rendering):
  1. Taskbar (wcos-shell cold start)
  2. Start menu
  3. Settings (Personalization)
  4. Compatibility Center
  5. Security Status
  6. Files (wcos-explorer cold start)

Measures real wall-clock cold-start latency, steady-state /proc/<pid>/status VmRSS,
and steady-state /proc/<pid>/stat CPU usage over a 1.5 s idle window, and enforces
regression budgets plus zero GTK/GLib warnings and zero AF_INET/AF_INET6 syscalls.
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

# Locked Phase 6 regression budgets (software pixman/cairo under headless labwc,
# with headroom for shared CI/host load).
BUDGET_COLD_START_MS = {
    "taskbar": 2500.0,
    "start": 1500.0,
    "settings": 1500.0,
    "compat_center": 2000.0,
    "security_status": 1200.0,
    "files": 2000.0,
}
BUDGET_IDLE_RSS_MIB = {
    "wcos-shell": 96.0,
    "wcos-explorer": 80.0,
}
BUDGET_IDLE_CPU_PCT = {
    "wcos-shell": 2.0,
    "wcos-explorer": 2.0,
}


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


def _read_vm_rss_mib(pid: int) -> float:
    status = pathlib.Path(f"/proc/{pid}/status").read_text(encoding="utf-8")
    for line in status.splitlines():
        if line.startswith("VmRSS:"):
            kb = int(line.split()[1])
            return kb / 1024.0
    raise RuntimeError(f"VmRSS not found for pid {pid}")


def _read_cpu_seconds(pid: int) -> float:
    stat = pathlib.Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    rparen = stat.rfind(")")
    fields = stat[rparen + 2 :].split()
    utime = int(fields[11])
    stime = int(fields[12])
    ticks = os.sysconf("SC_CLK_TCK")
    return (utime + stime) / float(ticks)


def _find_child_pid(parent_pid: int, name_substr: str) -> int:
    """When launched under strace, find the traced child binary's PID."""
    for entry in pathlib.Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            st = (entry / "status").read_text(encoding="utf-8")
        except Exception:
            continue
        ppid = None
        name = ""
        for line in st.splitlines():
            if line.startswith("PPid:"):
                ppid = int(line.split()[1])
            elif line.startswith("Name:"):
                name = line.split(":", 1)[1].strip()
        if ppid == parent_pid and name_substr in name:
            return int(entry.name)
    return parent_pid


def _run_inner() -> int:
    import gi

    gi.require_version("Atspi", "2.0")
    from gi.repository import Atspi

    for tool in ("labwc", "wtype", "strace"):
        if not shutil.which(tool):
            print(f"SKIP: missing required tool {tool}", file=sys.stderr)
            return 77

    assert SHELL_BIN.is_file(), f"Missing {SHELL_BIN}"
    assert EXPLORER_BIN.is_file(), f"Missing {EXPLORER_BIN}"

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
            time.sleep(0.05)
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
            ["wtype", "-s", "80", *args, "-s", "80"],
            env=env,
            check=True,
            timeout=5,
        )
        time.sleep(0.15)

    with tempfile.TemporaryDirectory(prefix="wcos-perf-budget-") as td:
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
        (sample_dir / "sample.txt").write_text("WCOS perf audit\n", encoding="utf-8")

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
                "WCOS_COMPAT_DATA": str(REPO / "compat/apps/compat_center.json"),
            }
        )

        labwc_log = tmp / "labwc.log"
        shell_log = tmp / "shell.log"
        explorer_log = tmp / "explorer.log"
        shell_strace = tmp / "shell.strace"
        explorer_strace = tmp / "explorer.strace"

        labwc_proc = shell_proc = explorer_proc = None
        latencies_ms: dict[str, float] = {}
        idle_rss_mib: dict[str, float] = {}
        idle_cpu_pct: dict[str, float] = {}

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
                time.sleep(0.05)
            assert wl_sock is not None, f"labwc failed to start: {labwc_log.read_text(errors='replace')!r}"
            env["WAYLAND_DISPLAY"] = wl_sock

            # 1. Taskbar (wcos-shell cold start)
            t0 = time.monotonic()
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
            start_btn = _wait_node(
                "shell",
                lambda x: "button" in x[1] and x[2] == "Start",
                timeout=10.0,
            )
            latencies_ms["taskbar"] = (time.monotonic() - t0) * 1000.0
            assert start_btn is not None, "Taskbar Start button not found"
            sec_btn = _wait_node(
                "shell",
                lambda x: "button" in x[1] and x[2].startswith("Security"),
                timeout=5.0,
            )
            assert sec_btn is not None, "Taskbar Security button not found"

            # 2. Start menu
            t0 = time.monotonic()
            assert _click_node(start_btn[0]), "Failed to open Start"
            assert _wait_node(
                "shell",
                lambda x: x[2] == "Search apps, settings, shortcuts" and _is_showing(x[0]),
                timeout=6.0,
            ) is not None, "Start did not open"
            latencies_ms["start"] = (time.monotonic() - t0) * 1000.0
            _send_key(env, "-k", "Escape")

            # 3. Settings (Personalization)
            t0 = time.monotonic()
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
            ) is not None, "Settings did not open"
            latencies_ms["settings"] = (time.monotonic() - t0) * 1000.0
            _send_key(env, "-k", "Escape")

            # 4. Compatibility Center
            t0 = time.monotonic()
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
            ) is not None, "Compatibility Center did not open"
            latencies_ms["compat_center"] = (time.monotonic() - t0) * 1000.0
            _send_key(env, "-k", "Escape")

            # 5. Security Status
            t0 = time.monotonic()
            assert _click_node(sec_btn[0]), "Failed to open Security Status"
            assert _wait_node(
                "shell",
                lambda x: x[1] == "frame" and x[2] == "Security Status" and _is_showing(x[0]),
                timeout=6.0,
            ) is not None, "Security Status did not open"
            latencies_ms["security_status"] = (time.monotonic() - t0) * 1000.0
            _send_key(env, "-k", "Escape")

            # 6. Files (wcos-explorer cold start)
            t0 = time.monotonic()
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
            ) is not None, "Files did not open"
            latencies_ms["files"] = (time.monotonic() - t0) * 1000.0

            # Let both processes settle, then sample steady-state RSS & CPU over 1.5 s
            time.sleep(0.5)
            shell_pid = _find_child_pid(shell_proc.pid, "wcos-shell")
            explorer_pid = _find_child_pid(explorer_proc.pid, "wcos-explorer")

            c_shell_0 = _read_cpu_seconds(shell_pid)
            c_exp_0 = _read_cpu_seconds(explorer_pid)
            w0 = time.monotonic()
            time.sleep(1.5)
            wall = time.monotonic() - w0
            c_shell_1 = _read_cpu_seconds(shell_pid)
            c_exp_1 = _read_cpu_seconds(explorer_pid)

            idle_cpu_pct["wcos-shell"] = ((c_shell_1 - c_shell_0) / wall) * 100.0
            idle_cpu_pct["wcos-explorer"] = ((c_exp_1 - c_exp_0) / wall) * 100.0
            idle_rss_mib["wcos-shell"] = _read_vm_rss_mib(shell_pid)
            idle_rss_mib["wcos-explorer"] = _read_vm_rss_mib(explorer_pid)

            _stop_proc(explorer_proc)
            explorer_proc = None
            _stop_proc(shell_proc)
            shell_proc = None

            # Enforce budgets
            for surf, ms in latencies_ms.items():
                limit = BUDGET_COLD_START_MS[surf]
                assert ms <= limit, f"{surf} cold-start {ms:.1f} ms exceeded budget {limit:.1f} ms"
            for name, rss in idle_rss_mib.items():
                limit = BUDGET_IDLE_RSS_MIB[name]
                assert rss <= limit, f"{name} idle RSS {rss:.1f} MiB exceeded budget {limit:.1f} MiB"
            for name, cpu in idle_cpu_pct.items():
                limit = BUDGET_IDLE_CPU_PCT[name]
                assert cpu <= limit, f"{name} idle CPU {cpu:.2f}% exceeded budget {limit:.2f}%"

            # Enforce zero warnings and zero network syscalls
            for label, log_p, strace_p in (
                ("wcos-shell", shell_log, shell_strace),
                ("wcos-explorer", explorer_log, explorer_strace),
            ):
                log_txt = log_p.read_text(encoding="utf-8", errors="replace")
                warns = WARN_RE.findall(log_txt)
                assert not warns, f"{label} GTK/GLib warnings: {warns}\n{log_txt}"
                st_txt = strace_p.read_text(encoding="utf-8", errors="replace")
                nets = NET_RE.findall(st_txt)
                assert not nets, f"{label} network syscalls: {nets}"

            lat_summary = " ".join(f"{k}={v:.0f}ms" for k, v in latencies_ms.items())
            print(
                "PERF-BUDGET-LIVE: PASS "
                f"({lat_summary}; "
                f"rss shell={idle_rss_mib['wcos-shell']:.1f}MiB files={idle_rss_mib['wcos-explorer']:.1f}MiB; "
                f"idle_cpu shell={idle_cpu_pct['wcos-shell']:.2f}% files={idle_cpu_pct['wcos-explorer']:.2f}%; "
                "0 GTK/GLib warnings, 0 network syscalls)"
            )
            return 0
        finally:
            _stop_proc(explorer_proc)
            _stop_proc(shell_proc)
            _stop_proc(labwc_proc)


def main() -> int:
    if os.environ.get("WCOS_PERF_BUDGET_INNER") == "1":
        return _run_inner()
    env = os.environ.copy()
    env["WCOS_PERF_BUDGET_INNER"] = "1"
    proc = subprocess.run(
        ["dbus-run-session", "--", sys.executable, str(pathlib.Path(__file__).resolve())],
        env=env,
        check=False,
    )
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
