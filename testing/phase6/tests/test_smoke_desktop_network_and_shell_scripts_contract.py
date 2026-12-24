#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Phase 6 contract tests for smoke desktop, network, phase1, and shell scripts.

Covers:
  - testing/smoke/desktop/{app-display-wrapper,guest_desktop.py,guest_window.py,wcos-window-check.service}
  - testing/smoke/network/guest_network.py
  - testing/smoke/phase1/pending.sh
  - testing/smoke/{desktop_window.py,explorer_desktop.py,network_quiet.py,shell_scroll.py,shell_themes.py}
"""

from __future__ import annotations

import ast
import configparser
import py_compile
import re
import stat
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

APP_DISPLAY_WRAPPER = REPO_ROOT / "testing" / "smoke" / "desktop" / "app-display-wrapper"
GUEST_DESKTOP_PY = REPO_ROOT / "testing" / "smoke" / "desktop" / "guest_desktop.py"
GUEST_WINDOW_PY = REPO_ROOT / "testing" / "smoke" / "desktop" / "guest_window.py"
WINDOW_CHECK_UNIT = REPO_ROOT / "testing" / "smoke" / "desktop" / "wcos-window-check.service"
GUEST_NETWORK_PY = REPO_ROOT / "testing" / "smoke" / "network" / "guest_network.py"
PHASE1_PENDING_SH = REPO_ROOT / "testing" / "smoke" / "phase1" / "pending.sh"
DESKTOP_WINDOW_PY = REPO_ROOT / "testing" / "smoke" / "desktop_window.py"
EXPLORER_DESKTOP_PY = REPO_ROOT / "testing" / "smoke" / "explorer_desktop.py"
NETWORK_QUIET_PY = REPO_ROOT / "testing" / "smoke" / "network_quiet.py"
SHELL_SCROLL_PY = REPO_ROOT / "testing" / "smoke" / "shell_scroll.py"
SHELL_THEMES_PY = REPO_ROOT / "testing" / "smoke" / "shell_themes.py"

SH_TARGETS = (APP_DISPLAY_WRAPPER, PHASE1_PENDING_SH)
PY_TARGETS = (
    GUEST_DESKTOP_PY,
    GUEST_WINDOW_PY,
    GUEST_NETWORK_PY,
    DESKTOP_WINDOW_PY,
    EXPLORER_DESKTOP_PY,
    NETWORK_QUIET_PY,
    SHELL_SCROLL_PY,
    SHELL_THEMES_PY,
)
EXEC_TARGETS = (APP_DISPLAY_WRAPPER, GUEST_DESKTOP_PY, PHASE1_PENDING_SH, EXPLORER_DESKTOP_PY)
ALL_TARGETS = (*SH_TARGETS, *PY_TARGETS, WINDOW_CHECK_UNIT)

STRICT_ZERO_SOCKET_PY = (GUEST_WINDOW_PY, DESKTOP_WINDOW_PY, EXPLORER_DESKTOP_PY, SHELL_THEMES_PY)
FORBIDDEN_HTTP_NET_MODULES = frozenset(
    {
        "urllib",
        "urllib3",
        "http",
        "requests",
        "httpx",
        "aiohttp",
        "ftplib",
        "smtplib",
        "ssl",
        "xmlrpc",
    }
)


def _imported_roots(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".", 1)[0])
    return roots


class TestSmokeDesktopNetworkAndShellScriptsContract(unittest.TestCase):
    def test_syntax_executable_bits_and_spdx_headers(self) -> None:
        this_file = Path(__file__).resolve()
        for path in (*EXEC_TARGETS, this_file):
            rel = str(path.relative_to(REPO_ROOT))
            with self.subTest(executable=rel):
                self.assertTrue(path.is_file(), f"Missing {rel}")
                self.assertTrue(path.stat().st_mode & stat.S_IXUSR, f"{rel} must be executable")

        for sh_path in SH_TARGETS:
            rel = str(sh_path.relative_to(REPO_ROOT))
            with self.subTest(sh=rel):
                self.assertTrue(sh_path.is_file())
                head = "\n".join(sh_path.read_text(encoding="utf-8").splitlines()[:5])
                self.assertIn("SPDX-License-Identifier:", head)
                cp = subprocess.run(["sh", "-n", str(sh_path)], capture_output=True, text=True, timeout=10, check=False)
                self.assertEqual(cp.returncode, 0, msg=cp.stdout + cp.stderr)

        for py_path in (*PY_TARGETS, this_file):
            rel = str(py_path.relative_to(REPO_ROOT))
            with self.subTest(py=rel):
                self.assertTrue(py_path.is_file())
                head = "\n".join(py_path.read_text(encoding="utf-8").splitlines()[:5])
                self.assertIn("SPDX-License-Identifier:", head)
                py_compile.compile(str(py_path), doraise=True)

    def test_wcos_window_check_unit_and_desktop_wrapper_invariants(self) -> None:
        self.assertTrue(WINDOW_CHECK_UNIT.is_file())
        cfg = configparser.ConfigParser(interpolation=None, strict=False)
        cfg.read_string(WINDOW_CHECK_UNIT.read_text(encoding="utf-8"))
        self.assertIn("Unit", cfg)
        self.assertIn("Service", cfg)
        self.assertNotIn("Install", cfg, "Test-only --extra-units service must not declare [Install]")
        self.assertIn("--extra-units", cfg["Unit"]["Description"])
        after = cfg["Unit"]["After"]
        for dep in ("multi-user.target", "wcos-boot-check.service", "boot-complete.target", "systemd-bless-boot.service"):
            self.assertIn(dep, after)
        self.assertEqual(cfg["Unit"]["Before"], "wcos-selftest.service")
        self.assertEqual(cfg["Service"]["Type"], "oneshot")
        self.assertEqual(cfg["Service"]["ExecStart"], "/usr/bin/python3 /usr/local/sbin/wcos-window-check")
        self.assertEqual(cfg["Service"]["StandardOutput"], "journal+console")
        self.assertEqual(cfg["Service"]["StandardError"], "journal+console")
        self.assertGreater(int(cfg["Service"]["TimeoutStartSec"]), 0)

        wrapper_text = APP_DISPLAY_WRAPPER.read_text(encoding="utf-8")
        self.assertIn("#!/bin/sh", wrapper_text)
        self.assertIn("/run/wcos-desktop-test", wrapper_text)

    def test_host_cli_help_and_phase1_pending_fail_closed_invariants(self) -> None:
        for cli_py, expected_flag in (
            (DESKTOP_WINDOW_PY, "--verdict-only"),
            (EXPLORER_DESKTOP_PY, "--verdict-only"),
            (NETWORK_QUIET_PY, "--image"),
            (SHELL_SCROLL_PY, "--real-display"),
            (SHELL_THEMES_PY, "--verdict-only"),
        ):
            rel = str(cli_py.relative_to(REPO_ROOT))
            with self.subTest(help=rel):
                cp = subprocess.run(
                    [sys.executable, str(cli_py), "--help"],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(cp.returncode, 0, msg=cp.stdout + cp.stderr)
                self.assertIn(expected_flag, cp.stdout)

        pending_text = PHASE1_PENDING_SH.read_text(encoding="utf-8")
        self.assertIn("exit 77", pending_text)
        cp_bad = subprocess.run(
            ["sh", str(PHASE1_PENDING_SH), "unknown-nonexistent-check"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertNotEqual(cp_bad.returncode, 0, "pending.sh must fail closed on unknown check name")

    def test_zero_network_ast_invariants(self) -> None:
        this_file = Path(__file__).resolve()
        for py_path in (*PY_TARGETS, this_file):
            rel = str(py_path.relative_to(REPO_ROOT))
            roots = _imported_roots(py_path)
            with self.subTest(ast=rel):
                self.assertEqual(
                    roots & FORBIDDEN_HTTP_NET_MODULES,
                    set(),
                    f"Forbidden high-level network imports in {rel}: {roots & FORBIDDEN_HTTP_NET_MODULES}",
                )
                if py_path in STRICT_ZERO_SOCKET_PY or py_path == this_file:
                    self.assertNotIn("socket", roots, f"Unexpected socket import in {rel}")

    def test_zero_secrets_and_privacy_lint_hygiene(self) -> None:
        sys.path.insert(0, str(REPO_ROOT / "security" / "scanner-proto"))
        sys.path.insert(0, str(REPO_ROOT / "testing" / "privacy"))
        import privacy_lint  # noqa: E402
        import secret_leak_audit  # noqa: E402

        patterns = privacy_lint.load_patterns(REPO_ROOT / "testing" / "privacy" / "patterns.txt")
        this_file = Path(__file__).resolve()
        for path in (*ALL_TARGETS, this_file):
            rel = str(path.relative_to(REPO_ROOT))
            text = path.read_text(encoding="utf-8")
            with self.subTest(hygiene=rel):
                self.assertEqual(
                    secret_leak_audit.scan_text_for_secrets(text, rel),
                    [],
                    f"Secret finding in {rel}",
                )
                for label, rx in patterns:
                    self.assertIsNone(
                        re.search(rx, text, re.IGNORECASE),
                        f"Privacy lint pattern {label!r} matched in {rel}",
                    )


if __name__ == "__main__":
    unittest.main()
