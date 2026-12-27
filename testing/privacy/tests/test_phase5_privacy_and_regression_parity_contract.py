#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract test for testing/phase5/, testing/privacy/, and testing/regression/."""

import ast
import os
import py_compile
import re
import stat
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

TARGET_DIRS = (
    "testing/phase5",
    "testing/privacy",
    "testing/regression",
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
    # Match real Windows user paths (excluding Wine guest C:\users\wcos-app\)
    re.compile(r"C:\\Users\\(?!wcos-app\\)", re.IGNORECASE),
    re.compile("C:" + "/Users/" + r"(?!wcos-app/)", re.IGNORECASE),
)


def _tracked_targets() -> list[str]:
    out = subprocess.check_output(
        ["git", "ls-files", *TARGET_DIRS],
        cwd=REPO_ROOT,
        text=True,
    )
    return sorted(line.strip() for line in out.splitlines() if line.strip())


class TestPhase5PrivacyAndRegressionParityContract(unittest.TestCase):
    def test_spdx_modes_markdown_links_and_zero_host_path_hygiene(self) -> None:
        targets = _tracked_targets()
        self.assertGreaterEqual(len(targets), 36)

        for rel in targets:
            path = REPO_ROOT / rel
            text = path.read_text(encoding="utf-8")
            lines = text.splitlines()
            self.assertTrue(lines, f"{rel} is empty")
            self.assertTrue(
                any("SPDX-License-Identifier:" in l for l in lines[:10]),
                f"{rel} missing SPDX header",
            )

            if lines[0].startswith("#!"):
                mode = stat.S_IMODE(path.stat().st_mode)
                self.assertEqual(mode, 0o755, f"{rel} has shebang but mode is {oct(mode)}")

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

            if rel != "testing/privacy/patterns.txt":
                for pat in FORBIDDEN_HOST_PATTERNS:
                    self.assertIsNone(
                        pat.search(text),
                        f"{rel} matched forbidden host/PII pattern {pat.pattern}",
                    )

    def test_python_syntax_offline_imports_and_cli_help(self) -> None:
        targets = _tracked_targets()
        py_count = 0
        for rel in targets:
            if not rel.endswith(".py"):
                continue
            py_count += 1
            path = REPO_ROOT / rel
            text = path.read_text(encoding="utf-8")
            py_compile.compile(str(path), doraise=True)
            tree = ast.parse(text, filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS, rel)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS, rel)
        self.assertGreaterEqual(py_count, 5)

        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env["HOME"] = "/nonexistent"
        for cli in (
            "testing/phase5/check_phase5_exits.py",
            "testing/privacy/privacy_lint.py",
        ):
            res = subprocess.run(
                [sys.executable, str(REPO_ROOT / cli), "--help"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"{cli} --help failed: {res.stderr}")

    def test_privacy_patterns_file_and_offline_lint_self_check(self) -> None:
        patterns_path = REPO_ROOT / "testing/privacy/patterns.txt"
        lines = patterns_path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(lines[0].strip(), "# SPDX-License-Identifier: MPL-2.0")
        active = [l.strip() for l in lines if l.strip() and not l.strip().startswith("#")]
        self.assertGreaterEqual(len(active), 5)

        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env["HOME"] = "/nonexistent"
        res = subprocess.run(
            [sys.executable, str(REPO_ROOT / "testing/privacy/privacy_lint.py"), "--no-gitleaks", "--rev", "HEAD"],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)


if __name__ == "__main__":
    unittest.main()
