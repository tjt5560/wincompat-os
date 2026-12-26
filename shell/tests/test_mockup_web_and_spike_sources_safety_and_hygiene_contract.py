#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root safety, hygiene, and theme-parity contract test for
shell/mockup/{index.html,shell.css,shell.js} and
shell/spike/{gtk/spike_gtk.c,qt/main.cpp,qt/StartPopup.qml,qt/Taskbar.qml,
toplevels/shared_conn.c,toplevels/toplevels.c}.
"""

from __future__ import annotations

import os
import pathlib
import re
import shutil
import subprocess
import unittest


REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]

TARGET_FILES = (
    "shell/mockup/index.html",
    "shell/mockup/shell.css",
    "shell/mockup/shell.js",
    "shell/spike/gtk/spike_gtk.c",
    "shell/spike/qt/main.cpp",
    "shell/spike/qt/StartPopup.qml",
    "shell/spike/qt/Taskbar.qml",
    "shell/spike/toplevels/shared_conn.c",
    "shell/spike/toplevels/toplevels.c",
)

SPIKE_C_CPP_FILES = (
    "shell/spike/gtk/spike_gtk.c",
    "shell/spike/qt/main.cpp",
    "shell/spike/toplevels/shared_conn.c",
    "shell/spike/toplevels/toplevels.c",
)

SPIKE_ALL_FILES = (
    "shell/spike/gtk/spike_gtk.c",
    "shell/spike/qt/main.cpp",
    "shell/spike/qt/StartPopup.qml",
    "shell/spike/qt/Taskbar.qml",
    "shell/spike/toplevels/shared_conn.c",
    "shell/spike/toplevels/toplevels.c",
)


class MockupWebAndSpikeSourcesSafetyAndHygieneTests(unittest.TestCase):
    def _read(self, rel: str) -> str:
        path = REPO_ROOT / rel
        self.assertTrue(path.is_file(), f"missing target file: {rel}")
        self.assertFalse(path.is_symlink(), f"target file must not be a symlink: {rel}")
        return path.read_text(encoding="utf-8")

    def test_spdx_headers_and_json_rs_parity(self) -> None:
        forbidden_host_tokens = (
            "/" + "workspace/wincompat-os",
            "/" + "home/box",
            "/" + "root/wcos",
            "C:\\" + "WCOS-VM",
        )
        for rel in TARGET_FILES:
            src = self._read(rel)
            head = "\n".join(src.splitlines()[:5])
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                head,
                f"{rel} must carry MPL-2.0 SPDX header in top 5 lines",
            )
            for tok in forbidden_host_tokens:
                self.assertNotIn(tok, src, f"{rel} leaked host path token {tok!r}")

        shell_json = (REPO_ROOT / "shell/native/src/json.rs").read_bytes()
        sec_json = (REPO_ROOT / "security/rust-verifier/src/json.rs").read_bytes()
        self.assertEqual(shell_json, sec_json, "shell and security json.rs must remain byte-identical")

    def test_zero_external_network_cdn_or_telemetry_calls_and_strict_csp(self) -> None:
        html = self._read("shell/mockup/index.html")
        csp_match = re.search(
            r'<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"',
            html,
            re.IGNORECASE,
        )
        self.assertIsNotNone(csp_match, "index.html must define a Content-Security-Policy meta tag")
        csp = csp_match.group(1)
        for directive in (
            "default-src 'self'",
            "style-src 'self'",
            "script-src 'self'",
            "connect-src 'none'",
            "object-src 'none'",
            "base-uri 'none'",
        ):
            self.assertIn(directive, csp, f"index.html CSP missing {directive!r}")
        self.assertIsNone(
            re.search(r"https?://", html, re.IGNORECASE),
            "index.html must not reference external http(s) URLs",
        )

        css = self._read("shell/mockup/shell.css")
        self.assertIsNone(
            re.search(r"@import|url\(\s*['\"]?https?://", css, re.IGNORECASE),
            "shell.css must not import or fetch external resources",
        )

        js = self._read("shell/mockup/shell.js")
        forbidden_js = (
            r"\binnerHTML\b",
            r"\bouterHTML\b",
            r"\binsertAdjacentHTML\b",
            r"\bdocument\.write\b",
            r"\beval\s*\(",
            r"\bnew\s+Function\b",
            r"\bfetch\s*\(",
            r"\bXMLHttpRequest\b",
            r"\bWebSocket\b",
            r"\bsendBeacon\b",
            r"\bEventSource\b",
        )
        for pat in forbidden_js:
            self.assertIsNone(
                re.search(pat, js),
                f"shell.js must not use unsafe DOM or network API matching {pat}",
            )
        self.assertIn('search: "none"', js, "shell.js must default search provider to none")
        self.assertIn('rel = "noopener noreferrer"', js, "shell.js external search links must set noopener noreferrer")
        self.assertIn('startsWith("https://")', js, "shell.js must validate https:// search provider prefix")

        # Verify neutral alphabetical provider order.
        provider_ids = re.findall(r'\[\s*"([a-z0-9_-]+)"\s*,\s*"[^"]+"\s*,\s*"https://', js)
        self.assertGreaterEqual(len(provider_ids), 5)
        self.assertEqual(provider_ids, sorted(provider_ids), "search providers must remain in neutral alphabetical order")

        forbidden_spike_net = (
            r"\bQNetworkAccessManager\b",
            r"\bQTcpSocket\b",
            r"\bQUdpSocket\b",
            r"\bXMLHttpRequest\b",
            r"\bQt\.openUrlExternally\b",
            r"\bQProcess\b",
            r"\bsystem\s*\(",
            r"\bpopen\s*\(",
            r"\bcurl_easy_init\b",
            r"\bg_socket_client_new\b",
            r"https?://",
        )
        for rel in SPIKE_ALL_FILES:
            src = self._read(rel)
            for pat in forbidden_spike_net:
                self.assertIsNone(
                    re.search(pat, src, re.IGNORECASE),
                    f"{rel} must not contain network/process pattern {pat}",
                )

    def test_clean_room_branding_and_theme_parity(self) -> None:
        forbidden_branding = (
            r"\bSegoe\s+UI\b",
            r"\bFluent\s+UI\b",
            r"\bCortana\b",
            r"\bCopilot\b",
            r"\bOneDrive\b",
            r"\bWindows\s*1[01]\b",
        )
        for rel in TARGET_FILES:
            src = self._read(rel)
            for pat in forbidden_branding:
                self.assertIsNone(
                    re.search(pat, src, re.IGNORECASE),
                    f"{rel} must not reference vendor branding {pat}",
                )

        # Clean-room font and palette parity across mockup CSS and GTK/Qt spike UIs.
        css = self._read("shell/mockup/shell.css")
        self.assertIn('"Inter"', css)
        self.assertIn('"Noto Sans"', css)
        self.assertIn('"DejaVu Sans"', css)

        gtk_c = self._read("shell/spike/gtk/spike_gtk.c")
        qt_popup = self._read("shell/spike/qt/StartPopup.qml")
        qt_bar = self._read("shell/spike/qt/Taskbar.qml")
        for label, src in (("spike_gtk.c", gtk_c), ("StartPopup.qml", qt_popup), ("Taskbar.qml", qt_bar)):
            self.assertIn("#eef2f7", src, f"{label} missing shared foreground token #eef2f7")
            self.assertIn("#5fb3a1", src, f"{label} missing shared accent token #5fb3a1")
            self.assertIn("Inter", src, f"{label} missing clean-room Inter font family")

    def test_spike_c_cpp_fail_closed_arg_env_and_memory_safety_guards(self) -> None:
        unsafe_c = (
            r"\bstrcpy\s*\(",
            r"\bstrcat\s*\(",
            r"\bsprintf\s*\(",
            r"\bgets\s*\(",
            r"\btmpnam\s*\(",
            r"\bmktemp\s*\(",
            r"\batoi\s*\(",
        )
        for rel in SPIKE_C_CPP_FILES:
            src = self._read(rel)
            for pat in unsafe_c:
                self.assertIsNone(
                    re.search(pat, src),
                    f"{rel} must not call unsafe C function matching {pat}",
                )

        # GTK and Qt spikes must both validate argv, WCOS_SPIKE_EDGE, WCOS_SPIKE_TIME, and null handles.
        gtk_c = self._read("shell/spike/gtk/spike_gtk.c")
        self.assertIn("if (argc <= 0 || !argv)", gtk_c)
        self.assertIn("valid_env_token(e, 16)", gtk_c)
        self.assertIn("valid_env_token(fixed, 32)", gtk_c)
        self.assertIn("GdkDisplay *gd = gdk_display_get_default();", gtk_c)
        self.assertIn("if (gd)", gtk_c)
        self.assertIn("g_object_unref(p);", gtk_c)

        qt_cpp = self._read("shell/spike/qt/main.cpp")
        self.assertIn("if (argc <= 0 || !argv)", qt_cpp)
        self.assertIn("validEnvToken(edgeEnv, 16)", qt_cpp)
        self.assertIn("validEnvToken(rawFixed, 32)", qt_cpp)
        self.assertIn("spike-qt: unknown WCOS_SPIKE_EDGE", qt_cpp)
        self.assertIn("if (!lb) return 1;", qt_cpp)
        self.assertIn("if (!lp) return 1;", qt_cpp)
        self.assertIn("sanitizeLogLine(", qt_cpp)

        # Toplevels C clients must sanitize protocol strings and never dereference a NULL wl_registry.
        shared_c = self._read("shell/spike/toplevels/shared_conn.c")
        self.assertIn("if (argc <= 0 || !argv)", shared_c)
        self.assertIn("sanitize_token(", shared_c)
        self.assertIn("if (!reg)", shared_c)

        tl_c = self._read("shell/spike/toplevels/toplevels.c")
        self.assertIn("if (argc > 1 || (argc > 0 && !argv))", tl_c)
        # Ensure the if (!reg) block does NOT call wl_registry_destroy(reg) on NULL.
        reg_guard = re.search(r"if\s*\(\s*!reg\s*\)\s*\{([^}]*)\}", tl_c, re.DOTALL)
        self.assertIsNotNone(reg_guard, "toplevels.c must guard NULL wl_registry")
        self.assertNotIn(
            "wl_registry_destroy",
            reg_guard.group(1),
            "toplevels.c must not call wl_registry_destroy(NULL) inside if (!reg)",
        )
        self.assertIn("wl_registry_destroy(reg);", tl_c, "toplevels.c must destroy reg on clean exit")
        unk_block = re.search(r'reason=unknown\\n", cmd\);([^}]*)\}', tl_c, re.DOTALL)
        self.assertIsNotNone(unk_block)
        self.assertIn("return true;", unk_block.group(1), "toplevels.c must return early on unknown command")

        # Mockup JS must validate ?time= against Invalid Date and parse ?recommended= explicitly.
        js = self._read("shell/mockup/shell.js")
        self.assertIn("Number.isNaN(parsed.getTime())", js)
        self.assertIn('if (rec === "on")', js)
        self.assertIn('else if (rec === "off")', js)

        node = shutil.which("node")
        if node:
            env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
            env["HOME"] = "/nonexistent"
            proc = subprocess.run(
                [node, "--check", str(REPO_ROOT / "shell/mockup/shell.js")],
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 0, f"node --check failed: {proc.stderr}")


if __name__ == "__main__":
    unittest.main()
