#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract test: security/scanner-proto/ guest suites (guest/README.md,
guest_desktop_status/, guest_phase4_exits/, guest_update_check/) SPDX,
py_compile, test-only systemd unit isolation, offline privacy (zero external
URLs / loopback-only TLS), and zero host-path/PII hygiene.
"""

from __future__ import annotations

import ast
import configparser
import py_compile
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

FORBIDDEN_HTTP_IMPORTS = frozenset(
    {
        "urllib",
        "urllib3",
        "http",
        "requests",
        "httpx",
        "aiohttp",
        "ftplib",
        "smtplib",
        "xmlrpc",
    }
)
URL_RE = re.compile(r"https?://([^\s\"'`>)]+)")
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]*)?\)")


def _tracked_scope() -> list[str]:
    out = subprocess.check_output(
        [
            "git",
            "-C",
            str(REPO_ROOT),
            "ls-files",
            "security/scanner-proto/guest/README.md",
            "security/scanner-proto/guest_desktop_status/",
            "security/scanner-proto/guest_phase4_exits/",
            "security/scanner-proto/guest_update_check/",
        ],
        text=True,
    )
    return [line for line in out.splitlines() if line]


class TestScannerGuestSuitesSpdxUnitsAndOfflinePrivacyContract(unittest.TestCase):
    def test_all_13_guest_suite_files_spdx_modes_py_compile_and_zero_host_paths(self) -> None:
        files = _tracked_scope()
        self.assertGreaterEqual(len(files), 13)
        host_token = "/home/" + "box"

        with tempfile.TemporaryDirectory() as tmpdir:
            for rel in files:
                path = REPO_ROOT / rel
                self.assertTrue(path.is_file(), f"missing file: {rel}")
                text = path.read_text(encoding="utf-8")
                head = text[:512]
                self.assertTrue(
                    "SPDX-License-Identifier: MPL-2.0" in head
                    or "SPDX-License-Identifier: MIT" in head,
                    f"missing MPL-2.0/MIT SPDX header in {rel}",
                )
                self.assertNotIn(host_token, text, f"host path leaked in {rel}")

                mode = path.stat().st_mode & 0o777
                if text.startswith("#!"):
                    self.assertEqual(mode, 0o755, f"shebang script {rel} has mode {oct(mode)}")
                else:
                    self.assertEqual(mode, 0o644, f"non-shebang file {rel} has mode {oct(mode)}")

                if rel.endswith(".py"):
                    out_pyc = Path(tmpdir) / (rel.replace("/", "_") + ".pyc")
                    py_compile.compile(str(path), cfile=str(out_pyc), doraise=True)
                elif rel.endswith(".md"):
                    self.assertTrue(text.splitlines()[0].startswith("# "), f"{rel} must start with # heading")
                    for target in MD_LINK_RE.findall(text):
                        if target.startswith(("http://", "https://", "mailto:")):
                            continue
                        resolved = (path.parent / target).resolve()
                        self.assertTrue(resolved.exists(), f"broken relative link in {rel}: {target}")

    def test_guest_systemd_units_are_test_only_isolated_oneshot_with_bounded_timeouts(self) -> None:
        units = [rel for rel in _tracked_scope() if rel.endswith(".service")]
        self.assertEqual(len(units), 4)

        for rel in units:
            path = REPO_ROOT / rel
            cfg = configparser.ConfigParser(interpolation=None, strict=False)
            cfg.read_string(path.read_text(encoding="utf-8"))

            desc = cfg.get("Unit", "Description")
            self.assertIn("test-only, injected with --extra-units", desc, f"{rel} missing test-only marker")
            self.assertEqual(cfg.get("Unit", "Before"), "wcos-selftest.service")

            self.assertEqual(cfg.get("Service", "Type"), "oneshot")
            self.assertEqual(cfg.get("Service", "StandardOutput"), "journal+console")
            self.assertEqual(cfg.get("Service", "StandardError"), "journal+console")

            timeout = int(cfg.get("Service", "TimeoutStartSec"))
            self.assertGreater(timeout, 0)
            self.assertLessEqual(timeout, 300, f"{rel} TimeoutStartSec too large: {timeout}")

            exec_start = cfg.get("Service", "ExecStart")
            self.assertTrue(exec_start.startswith("/usr/bin/python3 "), f"{rel} unexpected ExecStart: {exec_start}")
            self.assertIn(" -I -B /usr/local/sbin/wcos-", exec_start, f"{rel} must invoke python3 -I -B")

    def test_offline_privacy_invariants_zero_external_urls_and_loopback_only_tls(self) -> None:
        for rel in _tracked_scope():
            path = REPO_ROOT / rel
            text = path.read_text(encoding="utf-8")

            for url_tail in URL_RE.findall(text):
                self.assertTrue(
                    url_tail.startswith(("127.0.0.1", "localhost")),
                    f"non-loopback URL found in {rel}: {url_tail}",
                )

            if rel.endswith(".py"):
                tree = ast.parse(text, filename=str(path))
                imported: set[str] = set()
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            imported.add(alias.name.split(".")[0])
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        imported.add(node.module.split(".")[0])
                self.assertEqual(
                    imported & FORBIDDEN_HTTP_IMPORTS,
                    set(),
                    f"outbound HTTP/client import in {rel}",
                )
                if "ssl" in imported:
                    self.assertEqual(
                        rel,
                        "security/scanner-proto/guest_update_check/guest_update_privacy.py",
                        f"unexpected ssl import in {rel}",
                    )
                    self.assertIn('socket.create_server(("127.0.0.1", 0))', text)


if __name__ == "__main__":
    unittest.main()
