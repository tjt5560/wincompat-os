#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract test for kernel specs, preview scripts, and ADRs 0001/0004.

Locks offline invariants for:
  - kernel/M1_SPEC.md
  - kernel/PHASE1_CLOSEOUT.md
  - kernel/preview/{README.md,check_test_only.py,generate-release-notes.sh,
    package-vm-preview.sh,run-wcos-vm.ps1,run-wcos-vm.sh,verify-preview-release.sh}
  - docs/adr/{0001-linux-base-kernel.md,0004-reliability-and-fault-isolation.md}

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
    "kernel/M1_SPEC.md",
    "kernel/PHASE1_CLOSEOUT.md",
    "kernel/preview/README.md",
    "kernel/preview/check_test_only.py",
    "kernel/preview/generate-release-notes.sh",
    "kernel/preview/package-vm-preview.sh",
    "kernel/preview/run-wcos-vm.ps1",
    "kernel/preview/run-wcos-vm.sh",
    "kernel/preview/verify-preview-release.sh",
    "docs/adr/0001-linux-base-kernel.md",
    "docs/adr/0004-reliability-and-fault-isolation.md",
)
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


class TestKernelSpecsPreviewAndAdrs00010004ParityContract(unittest.TestCase):
    def test_spdx_modes_syntax_links_and_zero_host_paths(self) -> None:
        self.assertEqual(len(TARGETS), 11)
        for rel in TARGETS:
            path = REPO_ROOT / rel
            self.assertTrue(path.is_file(), f"missing {rel}")
            text = path.read_text(encoding="utf-8")
            lines = text.splitlines()
            mode = stat.S_IMODE(path.stat().st_mode)

            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(lines[:10]), rel)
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
                        self.assertTrue((path.parent / href).exists(), f"broken relative link {href} in {rel}")

            if rel.endswith(".sh"):
                self.assertTrue(bool(mode & 0o111), f"{rel} expected 0755 mode, got {oct(mode)}")
                self.assertIn("set -euo pipefail", text, f"{rel} missing set -euo pipefail")
                rc = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True, check=False)
                self.assertEqual(rc.returncode, 0, f"bash -n failed for {rel}: {rc.stderr}")

            if rel.endswith(".py"):
                self.assertTrue(bool(mode & 0o111), f"{rel} expected 0755 mode, got {oct(mode)}")
                tree = ast.parse(text, filename=rel)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            self.assertNotIn(alias.name.split(".")[0], NET_MODULES, rel)
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        self.assertNotIn(node.module.split(".")[0], NET_MODULES, rel)

    def test_offline_preview_defaults_and_fail_closed_gate(self) -> None:
        for rel in ("kernel/preview/run-wcos-vm.sh", "kernel/preview/run-wcos-vm.ps1"):
            txt = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertRegex(txt, r"""-nic['"]?,?\s+['"]?none""", f"{rel} must enforce offline -nic none")

        missing_rc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "kernel/preview/check_test_only.py"), "/nonexistent-preview.raw"],
            env=_clean_env(),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(missing_rc.returncode, 0, "check_test_only.py must fail closed on missing image")


if __name__ == "__main__":
    unittest.main()
