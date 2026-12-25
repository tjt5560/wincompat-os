#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for compat/launcher scripts and hung helper.

Covers:
  - compat/launcher/wcos-gate
  - compat/launcher/wcos-open
  - compat/launcher/wcos-run
  - compat/launcher/wcos-run-helper
  - compat/launcher/wcos-scan-step
  - compat/launcher/installer_preflight.py
  - compat/launcher/live_compat_check.py
  - compat/launcher/phase5_compat_preflight.py
  - compat/launcher/hung/Makefile
  - compat/launcher/hung/wcos-hung.c

Zero network, no QEMU, <1 s.
"""

from __future__ import annotations

import ast
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
LAUNCHER = REPO / "compat" / "launcher"

WCOS_GATE = LAUNCHER / "wcos-gate"
WCOS_OPEN = LAUNCHER / "wcos-open"
WCOS_RUN = LAUNCHER / "wcos-run"
WCOS_RUN_HELPER = LAUNCHER / "wcos-run-helper"
WCOS_SCAN_STEP = LAUNCHER / "wcos-scan-step"
INSTALLER_PREFLIGHT = LAUNCHER / "installer_preflight.py"
LIVE_COMPAT_CHECK = LAUNCHER / "live_compat_check.py"
PHASE5_PREFLIGHT = LAUNCHER / "phase5_compat_preflight.py"
HUNG_MAKEFILE = LAUNCHER / "hung" / "Makefile"
HUNG_C = LAUNCHER / "hung" / "wcos-hung.c"

PYTHON_SCRIPTS = (
    WCOS_OPEN,
    WCOS_RUN,
    WCOS_RUN_HELPER,
    WCOS_SCAN_STEP,
    INSTALLER_PREFLIGHT,
    LIVE_COMPAT_CHECK,
    PHASE5_PREFLIGHT,
)

ALL_TARGETS = (
    WCOS_GATE,
    *PYTHON_SCRIPTS,
    HUNG_MAKEFILE,
    HUNG_C,
)

FORBIDDEN_NET_MODULES = frozenset(
    {
        "urllib",
        "urllib3",
        "http",
        "requests",
        "ftplib",
        "smtplib",
        "ssl",
        "aiohttp",
        "httpx",
        "xmlrpc",
    }
)
FORBIDDEN_IP_SOCKET_ATTRS = frozenset(
    {
        "AF_INET",
        "AF_INET6",
        "create_connection",
        "getaddrinfo",
        "gethostbyname",
    }
)
FORBIDDEN_NON_PY_NET_TOKENS = (
    "curl",
    "wget",
    "netcat",
    "socat",
    "http://",
    "https://",
    "winsock",
    "ws2_32",
    "wininet",
    "winhttp",
    "sys/socket.h",
)


def _is_executable(path: Path) -> bool:
    return bool(path.stat().st_mode & stat.S_IXUSR)


class TestLauncherScriptsAndHungHelperContract(unittest.TestCase):
    def test_wcos_gate_syntax_and_fail_closed_behavior(self) -> None:
        self.assertTrue(WCOS_GATE.is_file())
        self.assertTrue(_is_executable(WCOS_GATE), "wcos-gate must be executable")
        src = WCOS_GATE.read_text(encoding="utf-8")
        self.assertTrue(src.startswith("#!/bin/sh\n"))

        chk = subprocess.run(
            ["sh", "-n", str(WCOS_GATE)], capture_output=True, text=True, check=False
        )
        self.assertEqual(chk.returncode, 0, chk.stderr)

        # Fail-closed: no args -> 126.
        r_noargs = subprocess.run(
            [str(WCOS_GATE)], capture_output=True, text=True, check=False
        )
        self.assertEqual(r_noargs.returncode, 126)

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            # Fail-closed: missing command -> 126.
            go_file = t / "go.txt"
            go_file.write_text("go\n", encoding="utf-8")
            r_nocmd = subprocess.run(
                [str(WCOS_GATE), str(go_file), "--"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_nocmd.returncode, 126)

            # Fail-closed: non-"go" token -> 126, command not executed.
            stop_file = t / "stop.txt"
            stop_file.write_text("stop\n", encoding="utf-8")
            r_stop = subprocess.run(
                [str(WCOS_GATE), str(stop_file), "--", "echo", "MUST-NOT-RUN"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_stop.returncode, 126)
            self.assertNotIn("MUST-NOT-RUN", r_stop.stdout)

            # Fail-closed: EOF / empty file -> 126.
            empty_file = t / "empty.txt"
            empty_file.write_text("", encoding="utf-8")
            r_eof = subprocess.run(
                [str(WCOS_GATE), str(empty_file), "--", "echo", "MUST-NOT-RUN"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_eof.returncode, 126)
            self.assertNotIn("MUST-NOT-RUN", r_eof.stdout)

            # Clean "go" via real FIFO -> execs command and returns its exit code & stdout.
            import os, threading
            go_fifo = t / "go.fifo"
            os.mkfifo(go_fifo, 0o600)
            def _feed() -> None:
                with open(go_fifo, "w", encoding="utf-8") as fh:
                    fh.write("go\n")
            feeder = threading.Thread(target=_feed, daemon=True)
            feeder.start()
            r_go = subprocess.run(
                [str(WCOS_GATE), str(go_fifo), "--", "echo", "GATE-OK"],
                capture_output=True,
                text=True,
                check=False,
                timeout=5,
            )
            feeder.join(timeout=2)
            self.assertEqual(r_go.returncode, 0, r_go.stderr)
            self.assertEqual(r_go.stdout.strip(), "GATE-OK")

    def test_launcher_cli_exit_codes_and_dbus_gate_parity(self) -> None:
        for script in PYTHON_SCRIPTS:
            self.assertTrue(script.is_file(), f"missing {script}")
            self.assertTrue(_is_executable(script), f"{script.name} must be executable")
            ast.parse(script.read_text(encoding="utf-8"), filename=str(script))

        # Fail-closed usage exit codes (2) on missing required args.
        for script in (WCOS_SCAN_STEP, WCOS_RUN, INSTALLER_PREFLIGHT):
            res = subprocess.run(
                [sys.executable, str(script)],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(res.returncode, 2, f"{script.name} should exit 2 with no args")

        # Preflight CLIs respond cleanly to --help.
        for script in (INSTALLER_PREFLIGHT, LIVE_COMPAT_CHECK, PHASE5_PREFLIGHT):
            res = subprocess.run(
                [sys.executable, str(script), "--help"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"{script.name} --help failed: {res.stderr}")

        # Cross-script gate, scan-hook, and exit-126 contract parity.
        helper_src = WCOS_RUN_HELPER.read_text(encoding="utf-8")
        self.assertIn("/usr/libexec/wcos/wcos-gate", helper_src)
        self.assertIn("/usr/libexec/wcos/wcos-scan-step", helper_src)
        self.assertIn("/run/wcos-app-display/wayland-0", helper_src)
        self.assertIn("return 126", helper_src)

        scan_src = WCOS_SCAN_STEP.read_text(encoding="utf-8")
        self.assertIn("wcos_scan", scan_src)
        self.assertIn("wcos-run: blocked:", scan_src)
        self.assertIn("return 126", scan_src)

        run_src = WCOS_RUN.read_text(encoding="utf-8")
        self.assertIn("wcos-run: blocked:", run_src)
        self.assertIn("return 126", run_src)

        open_src = WCOS_OPEN.read_text(encoding="utf-8")
        self.assertIn("BLOCKED = 126", open_src)
        self.assertIn("msi-unsupported", open_src)
        self.assertIn("/usr/lib/wcos/wcos-hung.exe", open_src)
        self.assertIn("wcos-hung: responding", open_src)
        self.assertIn("wcos-hung: hung", open_src)

        live_src = LIVE_COMPAT_CHECK.read_text(encoding="utf-8")
        self.assertIn("/usr/bin/wcos-run", live_src)
        self.assertIn("installer_preflight", live_src)

        p5_src = PHASE5_PREFLIGHT.read_text(encoding="utf-8")
        self.assertIn("firstboot_migrate", p5_src)
        self.assertIn("live_compat_check", p5_src)
        self.assertIn("tester_bundle", p5_src)
        self.assertIn("wcos-phase5-compat-preflight-v1", p5_src)

    def test_hung_helper_makefile_and_c_contract(self) -> None:
        mk = HUNG_MAKEFILE.read_text(encoding="utf-8")
        self.assertIn("x86_64-w64-mingw32-gcc", mk)
        self.assertIn("OUT ?= ../work/hung", mk)
        self.assertIn("$(OUT)/wcos-hung.exe: wcos-hung.c", mk)
        for flag in ("-Wall", "-Wextra", "-Werror", "-municode", "-static", "--no-insert-timestamp"):
            self.assertIn(flag, mk, f"hung/Makefile missing {flag}")

        c_src = HUNG_C.read_text(encoding="utf-8")
        for token in (
            "#include <windows.h>",
            "EnumWindows(look, 0)",
            "IsWindowVisible(window)",
            "PROCESS_QUERY_LIMITED_INFORMATION",
            "QueryFullProcessImageNameW",
            "IsHungAppWindow(window)",
            "if (argc != 2",
            "wcos-hung: hung",
            "wcos-hung: responding",
            "wcos-hung: unknown",
        ):
            self.assertIn(token, c_src, f"wcos-hung.c missing {token!r}")

        # wcos-hung.c must be strictly read-only: never send messages or kill processes.
        for forbidden in ("SendMessage", "PostMessage", "TerminateProcess", "DestroyWindow"):
            self.assertNotIn(forbidden, c_src, f"wcos-hung.c must not call {forbidden}")

    def test_spdx_headers_across_all_ten_targets(self) -> None:
        for path in ALL_TARGETS:
            self.assertTrue(path.is_file(), f"missing {path}")
            head = path.read_text(encoding="utf-8")[:300]
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                head,
                f"{path.relative_to(REPO)} missing MPL-2.0 SPDX header",
            )

    def test_zero_network_invariants(self) -> None:
        for py_path in (Path(__file__), *PYTHON_SCRIPTS):
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            imported_socket = False
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        self.assertNotIn(root, FORBIDDEN_NET_MODULES, f"{py_path.name}: {root}")
                        if root == "socket":
                            imported_socket = True
                elif isinstance(node, ast.ImportFrom) and node.module:
                    root = node.module.split(".")[0]
                    self.assertNotIn(root, FORBIDDEN_NET_MODULES, f"{py_path.name}: {root}")
                    if root == "socket":
                        imported_socket = True
                elif isinstance(node, ast.Attribute):
                    self.assertNotIn(
                        node.attr,
                        FORBIDDEN_IP_SOCKET_ATTRS,
                        f"{py_path.name}: IP socket attr {node.attr}",
                    )
            if imported_socket:
                self.assertEqual(
                    py_path,
                    WCOS_RUN_HELPER,
                    f"only wcos-run-helper may import socket (for AF_UNIX): {py_path.name}",
                )
                self.assertIn("socket.AF_UNIX", py_path.read_text(encoding="utf-8"))

        for path in (WCOS_GATE, HUNG_MAKEFILE, HUNG_C):
            lower = path.read_text(encoding="utf-8").lower()
            for tok in FORBIDDEN_NON_PY_NET_TOKENS:
                self.assertNotIn(tok, lower, f"{path.name}: unexpected network token {tok!r}")


if __name__ == "__main__":
    unittest.main()
