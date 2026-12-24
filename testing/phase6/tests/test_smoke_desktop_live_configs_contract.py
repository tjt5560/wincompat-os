#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Phase 6 contract tests for testing/smoke/desktop/{session-test.conf,
shell-live.conf, shell-live-wrapper}.

Verifies systemd drop-in schema, cross-file parity with desktop_screenshot.py,
shell_live.py, and guest_shell_live.py, POSIX sh syntax, offline / zero-network
egress invariants, and SPDX headers. Zero network, no QEMU, <1 s.
"""

from __future__ import annotations

import ast
import configparser
import re
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
DESKTOP_DIR = REPO_ROOT / "testing" / "smoke" / "desktop"
SESSION_TEST_CONF = DESKTOP_DIR / "session-test.conf"
SHELL_LIVE_CONF = DESKTOP_DIR / "shell-live.conf"
SHELL_LIVE_WRAPPER = DESKTOP_DIR / "shell-live-wrapper"

DESKTOP_SCREENSHOT_PY = REPO_ROOT / "testing" / "smoke" / "desktop_screenshot.py"
SHELL_LIVE_PY = REPO_ROOT / "testing" / "smoke" / "shell_live.py"
GUEST_SHELL_LIVE_PY = DESKTOP_DIR / "guest_shell_live.py"
SHELL_MAIN_RS = REPO_ROOT / "shell" / "native" / "src" / "main.rs"

FORBIDDEN_NET_MODULES = frozenset(
    {
        "urllib",
        "urllib3",
        "http",
        "requests",
        "httpx",
        "aiohttp",
        "socket",
        "ftplib",
        "smtplib",
        "ssl",
        "xmlrpc",
    }
)

URL_RE = re.compile(r"https?://", re.IGNORECASE)
NET_TOOL_RE = re.compile(
    r"(?:^|[^A-Za-z0-9_/-])(curl|wget|nc|ncat|ssh|scp|rsync|ping|dig|nslookup|socat)(?:$|[^A-Za-z0-9_-])"
)
PROXY_ENV_RE = re.compile(r"\b(HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|NO_PROXY)\b", re.IGNORECASE)


def _parse_dropin(path: Path) -> dict[str, str]:
    parser = configparser.ConfigParser(interpolation=None)
    parser.optionxform = str
    parser.read_string(path.read_text(encoding="utf-8"))
    if parser.sections() != ["Service"]:
        raise AssertionError(f"{path.name}: expected sole [Service] section, got {parser.sections()}")
    return dict(parser.items("Service"))


class TestSmokeDesktopLiveConfigsContract(unittest.TestCase):
    def test_session_test_conf_dropin_and_desktop_screenshot_parity(self) -> None:
        items = _parse_dropin(SESSION_TEST_CONF)
        self.assertEqual(set(items.keys()), {"Environment"})
        self.assertEqual(
            items["Environment"],
            "WCOS_APP_DISPLAY_CMD=/usr/local/libexec/wcos-test/app-display",
        )

        ds_text = DESKTOP_SCREENSHOT_PY.read_text(encoding="utf-8")
        self.assertIn("session-test.conf", ds_text)
        self.assertIn("etc/systemd/system/wcos-desktop.service.d/test.conf", ds_text)
        self.assertIn("usr/local/libexec/wcos-test/app-display", ds_text)

    def test_shell_live_conf_dropin_and_shell_live_parity(self) -> None:
        items = _parse_dropin(SHELL_LIVE_CONF)
        self.assertEqual(set(items.keys()), {"Environment"})
        tokens = items["Environment"].split()
        self.assertEqual(
            tokens,
            [
                "WCOS_SHELL_CMD=/usr/local/libexec/wcos-test/shell",
                "WCOS_SHELL_TIME=12:34",
            ],
        )

        sl_text = SHELL_LIVE_PY.read_text(encoding="utf-8")
        self.assertIn("shell-live.conf", sl_text)
        self.assertIn("shell-live-wrapper", sl_text)
        self.assertIn("etc/systemd/system/wcos-desktop.service.d/test.conf", sl_text)
        self.assertIn("usr/local/libexec/wcos-test/shell", sl_text)

        main_rs = SHELL_MAIN_RS.read_text(encoding="utf-8")
        self.assertIn("WCOS_SHELL_TIME", main_rs)

    def test_shell_live_wrapper_posix_syntax_and_marker_log_parity(self) -> None:
        text = SHELL_LIVE_WRAPPER.read_text(encoding="utf-8")
        lines = text.splitlines()
        self.assertGreaterEqual(len(lines), 4)
        self.assertEqual(lines[0], "#!/bin/sh")

        proc = subprocess.run(
            ["sh", "-n", str(SHELL_LIVE_WRAPPER)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"sh -n failed: {proc.stderr}")

        self.assertIn("echo WCOS-TEST-SHELL-STARTED", text)
        self.assertIn('WAYLAND_DEBUG=client exec /usr/libexec/wcos/wcos-shell "$@"', text)
        self.assertIn('"$XDG_RUNTIME_DIR/wcos-test-shell.err"', text)

        sl_text = SHELL_LIVE_PY.read_text(encoding="utf-8")
        self.assertIn("WCOS-TEST-SHELL-STARTED", sl_text)
        guest_text = GUEST_SHELL_LIVE_PY.read_text(encoding="utf-8")
        self.assertIn("wcos-test-shell.err", guest_text)

    def test_offline_no_network_egress_invariants(self) -> None:
        for path in (SESSION_TEST_CONF, SHELL_LIVE_CONF, SHELL_LIVE_WRAPPER):
            with self.subTest(file=path.name):
                text = path.read_text(encoding="utf-8")
                self.assertIsNone(URL_RE.search(text), f"{path.name} contains an external URL")
                self.assertIsNone(PROXY_ENV_RE.search(text), f"{path.name} contains proxy env var")
                for line in text.splitlines():
                    stripped = line.strip()
                    if not stripped or stripped.startswith("#"):
                        continue
                    self.assertIsNone(
                        NET_TOOL_RE.search(stripped),
                        f"{path.name} references a network tool: {stripped}",
                    )

    def test_spdx_headers_and_zero_network_ast(self) -> None:
        for path in (SESSION_TEST_CONF, SHELL_LIVE_CONF, SHELL_LIVE_WRAPPER, Path(__file__).resolve()):
            with self.subTest(file=path.name):
                head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
                self.assertIn("SPDX-License-Identifier: MPL-2.0", head)

        src = Path(__file__).read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(Path(__file__)))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported & FORBIDDEN_NET_MODULES, set())


if __name__ == "__main__":
    unittest.main()
