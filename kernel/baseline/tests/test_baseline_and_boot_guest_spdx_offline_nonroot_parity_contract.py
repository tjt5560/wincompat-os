#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract test for kernel/baseline/ and kernel/boot/guest/ hygiene & safety.

Locks offline invariants for:
  - kernel/baseline/{BASELINE_REPORT.md,PHASE6_OLDER_HW_REPORT.md,README.md,
    compare-baselines.py,measure-hardware-baseline.py,phase6_constrained_tuning.py}
  - kernel/boot/guest/{wcos-diag.sh,wcos-guest-init,wcos-wine-tests.sh}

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
TARGET_FILES = (
    "kernel/baseline/BASELINE_REPORT.md",
    "kernel/baseline/PHASE6_OLDER_HW_REPORT.md",
    "kernel/baseline/README.md",
    "kernel/baseline/compare-baselines.py",
    "kernel/baseline/measure-hardware-baseline.py",
    "kernel/baseline/phase6_constrained_tuning.py",
    "kernel/boot/guest/wcos-diag.sh",
    "kernel/boot/guest/wcos-guest-init",
    "kernel/boot/guest/wcos-wine-tests.sh",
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


class TestBaselineAndBootGuestSpdxOfflineNonrootParityContract(unittest.TestCase):
    def test_spdx_modes_syntax_links_and_zero_net_or_host_paths(self) -> None:
        for rel in TARGET_FILES:
            path = REPO_ROOT / rel
            self.assertTrue(path.is_file(), f"missing {rel}")
            text = path.read_text(encoding="utf-8")
            lines = text.splitlines()
            head = "\n".join(lines[:10])
            first = lines[0] if lines else ""
            mode = stat.S_IMODE(path.stat().st_mode)

            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, rel)
            self.assertIsNone(HOST_PATH_RE.search(text), f"host/personal path leak in {rel}")

            if rel.endswith(".md"):
                self.assertTrue(first.startswith("# "), f"{rel} must keep line-1 heading")
                self.assertIn("<!-- SPDX-License-Identifier: MPL-2.0 -->", lines[1] if len(lines) > 1 else "")
                for match in re.finditer(r"\[[^\]]*\]\(([^)#\s]+)", text):
                    href = match.group(1)
                    if "://" not in href and not href.startswith("mailto:"):
                        self.assertTrue((path.parent / href).exists(), f"broken link {href} in {rel}")

            if first.startswith("#!"):
                self.assertTrue(bool(mode & 0o111), f"{rel} has shebang but mode {oct(mode)}")

            if rel.endswith(".py"):
                tree = ast.parse(text, filename=rel)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            self.assertNotIn(alias.name.split(".")[0], NET_MODULES, rel)
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        self.assertNotIn(node.module.split(".")[0], NET_MODULES, rel)

            if rel.endswith(".sh") or (first.startswith("#!") and ("bash" in first or "/sh" in first)):
                shell = "bash" if "bash" in first else "sh"
                rc = subprocess.run([shell, "-n", str(path)], capture_output=True, text=True, check=False)
                self.assertEqual(rc.returncode, 0, f"{shell} -n failed for {rel}: {rc.stderr}")

    def test_offline_nic_none_and_nonroot_guest_safety_invariants(self) -> None:
        env = _clean_env()
        for rel in (
            "kernel/baseline/compare-baselines.py",
            "kernel/baseline/measure-hardware-baseline.py",
            "kernel/baseline/phase6_constrained_tuning.py",
        ):
            rc = subprocess.run(
                [sys.executable, str(REPO_ROOT / rel), "--help"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(rc.returncode, 0, f"--help failed for {rel}: {rc.stderr}")

        p6_report = (REPO_ROOT / "kernel/baseline/PHASE6_OLDER_HW_REPORT.md").read_text(encoding="utf-8")
        self.assertIn("-nic none", p6_report)
        self.assertIn("wcos-app", p6_report)

        baseline_report = (REPO_ROOT / "kernel/baseline/BASELINE_REPORT.md").read_text(encoding="utf-8")
        self.assertIn("non-root", baseline_report)

        measure_src = (REPO_ROOT / "kernel/baseline/measure-hardware-baseline.py").read_text(encoding="utf-8")
        self.assertIn("run-wcos-vm.sh", measure_src)
        self.assertNotIn("-netdev user", measure_src)

        guest_init = (REPO_ROOT / "kernel/boot/guest/wcos-guest-init").read_text(encoding="utf-8")
        self.assertIn("APP_USER=wcos-app", guest_init)
        self.assertIn('setpriv --reuid="$APP_USER" --regid="$APP_USER" --init-groups', guest_init)

        wine_tests = (REPO_ROOT / "kernel/boot/guest/wcos-wine-tests.sh").read_text(encoding="utf-8")
        self.assertIn('PHASE1-NONROOT: uid $U PASS', wine_tests)
        self.assertIn('PHASE1-NONROOT: uid 0 FAIL', wine_tests)


if __name__ == "__main__":
    unittest.main()
