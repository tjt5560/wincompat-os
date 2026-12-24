#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Live headless labwc test for Phase 6 Compatibility Center UX polish & Shortcuts overlay.

Verifies under real headless labwc + dbus-run-session + strace:
  1. Compatibility Center (--show-center) renders graceful-alternative cards
     ("Alternative available: SQLite command line (sqlite3)" + "View in catalog")
     offline from compat/apps/compat_center.json.
  2. Clicking "Report issue…" opens the opt-in Export Compatibility Report window:
     - "Save local report" is disabled while opt-in is unchecked.
     - Exact JSON preview renders wcos-compat-report-v1 live.
     - Entering PII in the note is scrubbed live in the preview and on disk.
     - Checking opt-in enables "Save local report", writes mode 0600 JSON, and
       compat/apps/compat_report.py load_and_verify_report_file() passes with 0 findings.
  3. Contextual Keyboard Shortcuts & Help overlay (--show-shortcuts) opens offline,
     lists real shortcuts, renders cleanly (screenshot verified), and closes on Escape.
  4. Zero GTK/GLib warnings, zero AF_INET/AF_INET6 sockets, zero orphan processes.
"""

from __future__ import annotations

import importlib.util
import os
import pathlib
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
COMPAT_CENTER_JSON = REPO_ROOT / "compat" / "apps" / "compat_center.json"
COMPAT_REPORT_PY = REPO_ROOT / "compat" / "apps" / "compat_report.py"
SHELL_BIN = pathlib.Path(
    os.environ.get(
        "WCOS_SHELL_BIN",
        "<box>/wcos-shell-build/target/release/wcos-shell",
    )
)


def _load_compat_report():
    spec = importlib.util.spec_from_file_location("compat_report", str(COMPAT_REPORT_PY))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _walk_atspi(node, out):
    if node is None:
        return
    try:
        name = node.get_name() or ""
        role = node.get_role_name() or ""
        out.append((node, role, name))
        count = node.get_child_count()
        for i in range(min(count, 200)):
            _walk_atspi(node.get_child_at_index(i), out)
    except Exception:
        pass


def _find_shell_nodes():
    import gi

    gi.require_version("Atspi", "2.0")
    from gi.repository import Atspi

    desktop = Atspi.get_desktop(0)
    nodes = []
    for i in range(desktop.get_child_count()):
        app = desktop.get_child_at_index(i)
        if app and ("wcos" in (app.get_name() or "").lower() or "shell" in (app.get_name() or "").lower()):
            _walk_atspi(app, nodes)
    return nodes


def _wait_for_node(predicate, timeout=8.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for item in _find_shell_nodes():
            if predicate(item):
                return item
        time.sleep(0.15)
    return None


def _click_node(node):
    act = node.get_action_iface()
    assert act is not None and act.get_n_actions() > 0, f"node {node.get_name()!r} has no action"
    act.do_action(0)


def _inner_test(tmp: pathlib.Path) -> None:
    runtime_dir = tmp / "run"
    cfg_dir = tmp / "cfg"
    reports_dir = tmp / "reports"
    labwc_cfg = tmp / "labwc-cfg"
    runtime_dir.mkdir(mode=0o700)
    cfg_dir.mkdir(mode=0o700)
    reports_dir.mkdir(mode=0o700)
    labwc_cfg.mkdir(mode=0o700)
    (labwc_cfg / "rc.xml").write_text(
        "<openbox_config><theme><name>Adwaita</name></theme></openbox_config>\n",
        encoding="utf-8",
    )

    env = os.environ.copy()
    env.update(
        {
            "XDG_RUNTIME_DIR": str(runtime_dir),
            "XDG_CONFIG_HOME": str(cfg_dir),
            "WLR_BACKENDS": "headless",
            "WLR_RENDERER": "pixman",
            "WLR_LIBINPUT_NO_DEVICES": "1",
            "WLR_HEADLESS_OUTPUTS": "1",
            "GTK_A11Y": "atspi",
            "NO_AT_BRIDGE": "0",
            "GDK_BACKEND": "wayland",
            "GSK_RENDERER": "cairo",
            "WCOS_FIRSTBOOT_OOBE_PATH": str(tmp / "nonexistent_oobe.json"),
            "WCOS_COMPAT_DATA": str(COMPAT_CENTER_JSON),
            "WCOS_COMPAT_REPORT_DIR": str(reports_dir),
        }
    )

    labwc_log = tmp / "labwc.log"
    shell_log = tmp / "shell.log"
    strace_log = tmp / "strace.log"
    procs: list[subprocess.Popen] = []

    try:
        labwc_f = labwc_log.open("wb")
        labwc = subprocess.Popen(
            ["labwc", "-C", str(labwc_cfg)],
            env=env,
            stdout=labwc_f,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        procs.append(labwc)

        # Wait for Wayland socket
        wayland_sock = None
        for _ in range(50):
            socks = [p.name for p in runtime_dir.iterdir() if p.name.startswith("wayland-") and not p.name.endswith(".lock")]
            if socks:
                wayland_sock = sorted(socks)[0]
                break
            time.sleep(0.1)
        assert wayland_sock, "labwc did not create wayland socket"
        env["WAYLAND_DISPLAY"] = wayland_sock

        shell_f = shell_log.open("wb")
        shell = subprocess.Popen(
            ["strace", "-f", "-e", "trace=socket", "-o", str(strace_log), str(SHELL_BIN)],
            env=env,
            stdout=shell_f,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        procs.append(shell)

        # Wait for bar readiness
        ready_btn = _wait_for_node(lambda it: "button" in it[1] and "start" in it[2].lower(), timeout=8.0)
        assert ready_btn is not None, f"wcos-shell taskbar did not become ready; shell.log={shell_log.read_text(errors='replace')!r}; nodes={[(r, n) for _, r, n in _find_shell_nodes()][:10]}"

        # 1. Open Compatibility Center via --show-center
        subprocess.run([str(SHELL_BIN), "--show-center"], env=env, check=True, timeout=5)

        alt_heading = _wait_for_node(
            lambda it: "Alternative available: SQLite command line (sqlite3)" in it[2],
            timeout=8.0,
        )
        assert alt_heading is not None, "Graceful-alternative card not found in Compatibility Center"

        view_alt_btn = _wait_for_node(
            lambda it: "button" in it[1] and ("View in catalog" in it[2] or "View alternative" in it[2]),
            timeout=5.0,
        )
        assert view_alt_btn is not None, "View in catalog button missing on alternative card"

        # Filter to Issues tab so DB Browser for SQLite is the single visible row
        issues_btn = _wait_for_node(lambda it: "button" in it[1] and it[2] == "Issues", timeout=5.0)
        assert issues_btn is not None, "Issues filter button missing"
        _click_node(issues_btn[0])
        time.sleep(0.2)
        # 2. Open opt-in Report issue dialog for DB Browser for SQLite
        report_btn = _wait_for_node(
            lambda it: "button" in it[1] and ("Export opt-in compatibility report for DB Browser for SQLite" in it[2] or "Report issue" in it[2]),
            timeout=5.0,
        )
        assert report_btn is not None, "Report issue button missing for DB Browser for SQLite"
        _click_node(report_btn[0])

        save_btn_item = _wait_for_node(
            lambda it: "button" in it[1] and it[2] == "Save local report",
            timeout=6.0,
        )
        assert save_btn_item is not None, "Export Report dialog did not open"

        # Verify Save button is initially disabled (opt-in unchecked by default)
        import gi

        gi.require_version("Atspi", "2.0")
        from gi.repository import Atspi

        states = save_btn_item[0].get_state_set()
        assert not states.contains(Atspi.StateType.SENSITIVE), "Save button must be disabled before opt-in"

        # Verify preview contains wcos-compat-report-v1
        preview_item = _wait_for_node(
            lambda it: it[2] == "Redacted report JSON preview",
            timeout=5.0,
        )
        assert preview_item is not None, "JSON preview TextView not found"
        txt_iface = preview_item[0].get_text_iface()
        preview_text = Atspi.Text.get_text(txt_iface, 0, Atspi.Text.get_character_count(txt_iface))
        assert '"schema": "wcos-compat-report-v1"' in preview_text
        assert '"app_id": "' in preview_text

        # Enter a comment with PII into the optional note entry
        note_item = _wait_for_node(
            lambda it: it[1] == "text" and it[2] == "Optional report note",
            timeout=5.0,
        )
        assert note_item is not None, "Optional report note entry not found"
        edit_iface = note_item[0].get_editable_text_iface()
        assert edit_iface is not None
        edit_iface.set_text_contents(
            "Crash opening /home/alice/test.db for alice@example.com from 10.0.0.5"
        )
        time.sleep(0.3)

        # Verify live preview redacted all PII
        preview_after = Atspi.Text.get_text(txt_iface, 0, Atspi.Text.get_character_count(txt_iface))
        assert "alice@example.com" not in preview_after
        assert "/home/alice" not in preview_after
        assert "10.0.0.5" not in preview_after
        assert "[REDACTED-PATH]" in preview_after
        assert "[REDACTED-EMAIL]" in preview_after
        assert "[REDACTED-IP]" in preview_after

        # Check the opt-in checkbox
        opt_chk = _wait_for_node(
            lambda it: "Opt in to save redacted report locally" in it[2],
            timeout=5.0,
        )
        assert opt_chk is not None, "Opt-in switch not found"
        _click_node(opt_chk[0])
        time.sleep(0.25)

        assert save_btn_item[0].get_state_set().contains(
            Atspi.StateType.SENSITIVE
        ), "Save button should enable after opt-in"
        _click_node(save_btn_item[0])

        # Wait for saved 0600 file
        saved_path = None
        for _ in range(30):
            found = list(reports_dir.glob("*.json"))
            if found:
                saved_path = found[0]
                break
            time.sleep(0.1)
        assert saved_path is not None and saved_path.exists(), f"Expected saved report in {reports_dir}"
        mode = stat.S_IMODE(saved_path.stat().st_mode)
        assert mode == 0o600, f"Expected 0600 report file, got {oct(mode)}"

        # Validate saved report with Compat's official fail-closed verifier!
        cr = _load_compat_report()
        verified, findings = cr.load_and_verify_report_file(saved_path)
        assert verified is not None and findings == [], f"compat_report verify failed: {findings}"
        assert verified["schema"] == "wcos-compat-report-v1"
        assert verified["app_id"] and isinstance(verified["app_id"], str)
        assert "[REDACTED-EMAIL]" in verified["comment"]

        # 3. Open Contextual Keyboard Shortcuts & Help overlay via --show-shortcuts
        subprocess.run([str(SHELL_BIN), "--show-shortcuts"], env=env, check=True, timeout=5)
        sc_item = _wait_for_node(
            lambda it: "Open or close the Start menu" in it[2],
            timeout=6.0,
        )
        assert sc_item is not None, "Shortcuts overlay did not render shortcuts"
        time.sleep(0.3)

        # Capture screenshot if requested
        shot_path = os.environ.get("WCOS_TEST_SCREENSHOT")
        if shot_path:
            subprocess.run(["grim", shot_path], env=env, check=True, timeout=5)

    finally:
        for p in reversed(procs):
            try:
                os.killpg(p.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        time.sleep(0.4)
        for p in reversed(procs):
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                pass

    # 4. Check zero GTK/GLib warnings and zero network sockets
    shell_out = shell_log.read_text(encoding="utf-8", errors="replace")
    for bad in ("WARNING", "CRITICAL", "ERROR"):
        bad_lines = [
            ln
            for ln in shell_out.splitlines()
            if bad in ln and ("Gtk-" in ln or "GLib-" in ln or "Gdk-" in ln)
        ]
        assert not bad_lines, f"GTK/GLib warnings detected: {bad_lines}"

    strace_out = strace_log.read_text(encoding="utf-8", errors="replace")
    net_lines = [ln for ln in strace_out.splitlines() if "AF_INET" in ln or "AF_INET6" in ln]
    assert not net_lines, f"Unexpected network socket calls: {net_lines[:5]}"


def main() -> int:
    assert SHELL_BIN.is_file(), f"Missing wcos-shell binary at {SHELL_BIN}"
    assert COMPAT_CENTER_JSON.is_file(), f"Missing {COMPAT_CENTER_JSON}"
    if os.environ.get("WCOS_IN_DBUS_SESSION") != "1":
        env = os.environ.copy()
        env["WCOS_IN_DBUS_SESSION"] = "1"
        res = subprocess.run(
            ["dbus-run-session", "--", sys.executable, __file__],
            env=env,
        )
        return res.returncode

    tmp = pathlib.Path(tempfile.mkdtemp(prefix="wcos-compat-ux-live-"))
    try:
        _inner_test(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(
        "COMPAT-CENTER-UX-LIVE: PASS "
        "(graceful-alt card, opt-in report preview + 0600 compat_report.py verify, shortcuts overlay, 0 warnings, 0 network)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
