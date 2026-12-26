#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract test for kernel/baseline/ and kernel/sysext/ parity.

Locks offline invariants for:
  - kernel/baseline/{README.md,BASELINE_REPORT.md,PHASE6_OLDER_HW_REPORT.md,
    compare-baselines.py,measure-hardware-baseline.py,phase6_constrained_tuning.py}
  - kernel/sysext/{README.md,build-gpu-sysext.py,verify-gpu-sysext.py}

Zero network, zero QEMU, zero PYTHONPATH.
"""

from __future__ import annotations

import ast
import os
import re
import stat
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
TARGETS = (
    "kernel/baseline/README.md",
    "kernel/baseline/BASELINE_REPORT.md",
    "kernel/baseline/PHASE6_OLDER_HW_REPORT.md",
    "kernel/baseline/compare-baselines.py",
    "kernel/baseline/measure-hardware-baseline.py",
    "kernel/baseline/phase6_constrained_tuning.py",
    "kernel/sysext/README.md",
    "kernel/sysext/build-gpu-sysext.py",
    "kernel/sysext/verify-gpu-sysext.py",
)
PY_SCRIPTS = tuple(t for t in TARGETS if t.endswith(".py"))
NET_MODULES = {
    "urllib",
    "http",
    "requests",
    "socket",
    "ftplib",
    "smtplib",
    "ssl",
    "httpx",
    "aiohttp",
}
HOST_PATH_RE = re.compile(
    r"/home/" + r"box\b|/cursor/" + r"stores/|/workspace/" + r"wincompat-os"
    r"|" + r"C:\\Users\\" + r"|/Users/" + r"[A-Za-z0-9_.-]+"
)


def _clean_env() -> dict[str, str]:
    env = dict(os.environ)
    env["HOME"] = "/nonexistent"
    env.pop("PYTHONPATH", None)
    return env


class TestBaselineAndSysextSpdxOfflineNonrootParityContract(unittest.TestCase):
    def test_spdx_modes_ast_links_and_zero_host_paths(self) -> None:
        self.assertEqual(len(TARGETS), 9)
        for rel in TARGETS:
            path = REPO_ROOT / rel
            self.assertTrue(path.is_file(), f"missing {rel}")
            text = path.read_text(encoding="utf-8")
            lines = text.splitlines()
            head = "\n".join(lines[:10])
            mode = stat.S_IMODE(path.stat().st_mode)

            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, rel)
            self.assertIsNone(HOST_PATH_RE.search(text), f"host/personal path leak in {rel}")
            self.assertNotIn("-netdev user", text, f"forbidden -netdev user in {rel}")
            self.assertNotIn("-net user", text, f"forbidden -net user in {rel}")

            if rel.endswith(".md"):
                self.assertEqual(mode & 0o111, 0, f"{rel} should not be executable")
                self.assertIn("<!-- SPDX-License-Identifier: MPL-2.0 -->", "\n".join(lines[:3]), rel)
                self.assertTrue(any(ln.startswith("# ") for ln in lines[:5]), f"{rel} missing heading")
                for match in re.finditer(r"\[[^\]]*\]\(([^)#\s]+)", text):
                    href = match.group(1)
                    if "://" not in href and not href.startswith("mailto:"):
                        self.assertTrue((path.parent / href).exists(), f"broken link {href} in {rel}")

            if rel.endswith(".py"):
                self.assertTrue(lines and lines[0].startswith("#!"), f"{rel} missing shebang")
                self.assertTrue(bool(mode & 0o111), f"{rel} expected 0755 mode, got {oct(mode)}")
                tree = ast.parse(text, filename=rel)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            self.assertNotIn(alias.name.split(".")[0], NET_MODULES, rel)
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        self.assertNotIn(node.module.split(".")[0], NET_MODULES, rel)

    def test_offline_nonroot_cli_and_fail_closed_behavior(self) -> None:
        env = _clean_env()
        for rel in PY_SCRIPTS:
            path = REPO_ROOT / rel
            help_rc = subprocess.run(
                [sys.executable, str(path), "--help"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(help_rc.returncode, 0, f"{rel} --help failed: {help_rc.stderr}")

        missing_sysext = subprocess.run(
            [sys.executable, str(REPO_ROOT / "kernel/sysext/verify-gpu-sysext.py"), "/nonexistent-gpu.raw"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(missing_sysext.returncode, 0, "verify-gpu-sysext.py must fail closed on missing image")


if __name__ == "__main__":
    unittest.main()
