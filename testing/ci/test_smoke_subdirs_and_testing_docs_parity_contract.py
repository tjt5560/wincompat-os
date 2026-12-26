#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract test for testing/smoke/{phase1,network,corpus,desktop}/ and testing root docs."""

import ast
import configparser
import os
import py_compile
import re
import stat
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

TARGET_PATHS = (
    "testing/smoke/phase1",
    "testing/smoke/network",
    "testing/smoke/corpus",
    "testing/smoke/desktop",
    "testing/M1_SPEC.md",
    "testing/README.md",
)

FORBIDDEN_NET_IMPORTS = {
    "aiohttp",
    "ftplib",
    "http",
    "httpx",
    "requests",
    "smtplib",
    "urllib",
    "urllib3",
}

FORBIDDEN_HOST_PATTERNS = (
    re.compile(r"/home/" + "box", re.IGNORECASE),
    re.compile(r"/workspace/" + "wincompat-os", re.IGNORECASE),
    re.compile(r"C:\\" + "Users" + r"\\", re.IGNORECASE),
    re.compile(r"C:/" + "Users/", re.IGNORECASE),
)


def _tracked_targets() -> list[str]:
    out = subprocess.check_output(
        ["git", "ls-files", *TARGET_PATHS],
        cwd=REPO_ROOT,
        text=True,
    )
    return sorted(line.strip() for line in out.splitlines() if line.strip())


class TestSmokeSubdirsAndTestingDocsParityContract(unittest.TestCase):
    def test_spdx_modes_markdown_links_and_zero_host_path_hygiene(self) -> None:
        targets = _tracked_targets()
        self.assertGreaterEqual(len(targets), 21)

        for rel in targets:
            path = REPO_ROOT / rel
            text = path.read_text(encoding="utf-8")
            lines = text.splitlines()
            self.assertTrue(lines, f"{rel} is empty")

            # Valid SPDX header in opening lines.
            head = lines[:10]
            self.assertTrue(
                any("SPDX-License-Identifier:" in line for line in head),
                f"{rel} missing SPDX header",
            )

            # Markdown docs keep line-1 heading + line-2 HTML SPDX + valid relative links.
            if rel.endswith(".md"):
                self.assertTrue(lines[0].startswith("# "), f"{rel} line 1 must be a heading")
                self.assertEqual(
                    lines[1].strip(),
                    "<!-- SPDX-License-Identifier: MPL-2.0 -->",
                    f"{rel} line 2 must carry MPL-2.0 HTML SPDX comment",
                )
                for link in re.findall(r"\[[^\]]+\]\(([^)#]+)", text):
                    if link.startswith(("http://", "https://", "mailto:")):
                        continue
                    self.assertTrue(
                        (path.parent / link).exists(),
                        f"{rel} has broken relative link: {link}",
                    )

            # Every shebang script must be executable (0755).
            if lines[0].startswith("#!"):
                mode = stat.S_IMODE(path.stat().st_mode)
                self.assertEqual(
                    mode,
                    0o755,
                    f"{rel} has shebang but mode is {oct(mode)}, expected 0o755",
                )

            # Zero host-path or PII leaks.
            for pat in FORBIDDEN_HOST_PATTERNS:
                self.assertIsNone(
                    pat.search(text),
                    f"{rel} matched forbidden host/PII pattern {pat.pattern}",
                )

    def test_python_and_shell_syntax_and_offline_import_hygiene(self) -> None:
        targets = _tracked_targets()
        py_count = 0
        sh_count = 0

        for rel in targets:
            path = REPO_ROOT / rel
            text = path.read_text(encoding="utf-8")
            first = text.splitlines()[0]

            if rel.endswith(".py"):
                py_count += 1
                py_compile.compile(str(path), doraise=True)
                tree = ast.parse(text, filename=rel)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            top = alias.name.split(".")[0]
                            self.assertNotIn(
                                top,
                                FORBIDDEN_NET_IMPORTS,
                                f"{rel} imports forbidden network module {alias.name}",
                            )
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        top = node.module.split(".")[0]
                        self.assertNotIn(
                            top,
                            FORBIDDEN_NET_IMPORTS,
                            f"{rel} imports forbidden network module {node.module}",
                        )
            elif first.startswith(("#!/bin/sh", "#!/usr/bin/env sh", "#!/bin/bash", "#!/usr/bin/env bash")):
                sh_count += 1
                for shell in ("sh", "bash"):
                    res = subprocess.run(
                        [shell, "-n", str(path)],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(
                        res.returncode,
                        0,
                        f"{shell} -n failed for {rel}: {res.stderr}",
                    )

        self.assertGreaterEqual(py_count, 6)
        self.assertGreaterEqual(sh_count, 3)

    def test_systemd_units_and_dropins_are_test_only_and_bounded(self) -> None:
        targets = _tracked_targets()
        service_count = 0
        conf_count = 0

        for rel in targets:
            path = REPO_ROOT / rel
            text = path.read_text(encoding="utf-8")

            if rel.endswith(".service"):
                service_count += 1
                cfg = configparser.ConfigParser(interpolation=None, strict=False)
                cfg.read_string(text)
                self.assertIn("Unit", cfg, f"{rel} missing [Unit]")
                self.assertIn("Service", cfg, f"{rel} missing [Service]")
                desc = cfg["Unit"].get("Description", "")
                self.assertIn(
                    "test-only, injected with --extra-units",
                    desc,
                    f"{rel} must declare test-only --extra-units in Description",
                )
                self.assertEqual(cfg["Service"].get("Type"), "oneshot", f"{rel} must be Type=oneshot")
                self.assertEqual(cfg["Service"].get("StandardOutput"), "journal+console")
                self.assertEqual(cfg["Service"].get("StandardError"), "journal+console")
                self.assertTrue(cfg["Service"].get("ExecStart", "").startswith("/usr/bin/python3 "))
                if not rel.endswith("wcos-network-up.service"):
                    self.assertEqual(cfg["Unit"].get("Before"), "wcos-selftest.service")
                    timeout = int(cfg["Service"].get("TimeoutStartSec", "0"))
                    self.assertGreater(timeout, 0, f"{rel} must set positive TimeoutStartSec")
            elif rel.endswith(".conf"):
                conf_count += 1
                self.assertIn("Test-only drop-in for wcos-desktop.service", text)
                cfg = configparser.ConfigParser(interpolation=None, strict=False)
                cfg.read_string(text)
                self.assertEqual(list(cfg.sections()), ["Service"])
                self.assertTrue(cfg["Service"].get("Environment", "").strip())

        self.assertEqual(service_count, 6)
        self.assertEqual(conf_count, 2)


if __name__ == "__main__":
    unittest.main()
