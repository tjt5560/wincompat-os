#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract test for docs/pc-runner, testing/{hooks,preview,rust/deny.toml}, and top-level tooling/specs."""

import ast
import os
import py_compile
import re
import stat
import subprocess
import sys
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

TARGET_FILES = (
    "docs/pc-runner/INSTALL_LOG.md",
    "docs/pc-runner/QUEUE.md",
    "testing/hooks/README.md",
    "testing/hooks/commit-msg",
    "testing/hooks/commit_guard.py",
    "testing/hooks/pre-commit",
    "testing/hooks/pre-merge-commit",
    "testing/hooks/test_hooks.py",
    "testing/preview/check_image_contents.py",
    "testing/preview/test_broker_install.py",
    "testing/preview/test_check_image_contents.py",
    "testing/rust/deny.toml",
    "tools/install-deps.sh",
    "ci/README.md",
    "devex/M1_SPEC.md",
    "legal/README.md",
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

MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


class TestPcRunnerHooksPreviewRustDenyAndToolingParityContract(unittest.TestCase):
    def test_spdx_modes_links_and_zero_host_path_hygiene(self) -> None:
        self.assertEqual(len(TARGET_FILES), 16)
        for rel in TARGET_FILES:
            path = REPO_ROOT / rel
            self.assertTrue(path.is_file(), f"Missing target file: {rel}")
            text = path.read_text(encoding="utf-8")
            lines = text.splitlines()
            self.assertTrue(lines, f"{rel} is empty")
            self.assertTrue(
                any("SPDX-License-Identifier:" in l for l in lines[:10]),
                f"{rel} missing SPDX header",
            )
            mode = stat.S_IMODE(path.stat().st_mode)
            if lines[0].startswith("#!"):
                self.assertEqual(mode, 0o755, f"{rel} has shebang but mode is {oct(mode)}")
            else:
                self.assertEqual(mode, 0o644, f"{rel} without shebang must be 0644, got {oct(mode)}")
            for pat in FORBIDDEN_HOST_PATTERNS:
                self.assertIsNone(
                    pat.search(text),
                    f"{rel} matched forbidden host/PII pattern {pat.pattern}",
                )
            if rel.endswith(".md"):
                for match in MD_LINK_RE.finditer(text):
                    link = match.group(1).strip()
                    if not link or link.startswith(("http://", "https://", "mailto:", "#")):
                        continue
                    target = link.split("#", 1)[0]
                    if target:
                        self.assertTrue(
                            (path.parent / target).exists(),
                            f"{rel} has broken relative link: {link}",
                        )

    def test_python_shell_and_toml_syntax_and_offline_imports(self) -> None:
        for rel in TARGET_FILES:
            path = REPO_ROOT / rel
            text = path.read_text(encoding="utf-8")
            first = text.splitlines()[0] if text else ""
            if rel.endswith(".py"):
                py_compile.compile(str(path), doraise=True)
                tree = ast.parse(text, filename=rel)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS, rel)
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS, rel)
            elif rel.endswith(".sh") or (first.startswith("#!") and ("sh" in first or "bash" in first)):
                shell_bin = "bash" if "bash" in first else "sh"
                res = subprocess.run([shell_bin, "-n", str(path)], capture_output=True, text=True, check=False)
                self.assertEqual(res.returncode, 0, f"{shell_bin} -n failed for {rel}: {res.stderr}")
            elif rel.endswith(".toml"):
                data = tomllib.loads(text)
                self.assertIn("licenses", data, f"{rel} missing [licenses] section")
                self.assertIn("MPL-2.0", data["licenses"].get("allow", []), f"{rel} must allow MPL-2.0")

    def test_check_image_contents_cli_offline_nonroot_help(self) -> None:
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env["HOME"] = "/nonexistent"
        res = subprocess.run(
            [sys.executable, str(REPO_ROOT / "testing/preview/check_image_contents.py"), "--help"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, f"check_image_contents.py --help failed: {res.stderr}")


if __name__ == "__main__":
    unittest.main()
