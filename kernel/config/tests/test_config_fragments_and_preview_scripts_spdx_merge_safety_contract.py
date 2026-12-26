#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract test for kernel/config/ fragments and kernel/preview/ scripts.

Locks offline invariants for:
  - kernel/config/{wcos.config,gpu-hardware.config,hardware/*.config,
    check_verity_sig.py,merge_hardware_config.py}
  - kernel/preview/{README.md,check_test_only.py,generate-release-notes.sh,
    package-vm-preview.sh,run-wcos-vm.sh,run-wcos-vm.ps1,verify-preview-release.sh}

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
STATIC_TARGETS = (
    "kernel/config/wcos.config",
    "kernel/config/gpu-hardware.config",
    "kernel/config/check_verity_sig.py",
    "kernel/config/merge_hardware_config.py",
    "kernel/preview/README.md",
    "kernel/preview/check_test_only.py",
    "kernel/preview/generate-release-notes.sh",
    "kernel/preview/package-vm-preview.sh",
    "kernel/preview/run-wcos-vm.sh",
    "kernel/preview/run-wcos-vm.ps1",
    "kernel/preview/verify-preview-release.sh",
)
BASH_SCRIPTS = (
    "kernel/preview/generate-release-notes.sh",
    "kernel/preview/package-vm-preview.sh",
    "kernel/preview/run-wcos-vm.sh",
    "kernel/preview/verify-preview-release.sh",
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


class TestConfigFragmentsAndPreviewScriptsSpdxMergeSafetyContract(unittest.TestCase):
    def _all_targets(self) -> list[str]:
        hw = sorted(
            str(p.relative_to(REPO_ROOT))
            for p in (REPO_ROOT / "kernel/config/hardware").glob("*.config")
        )
        self.assertEqual(len(hw), 8, "expected 8 P7-DRV hardware Kconfig fragments")
        return [*STATIC_TARGETS, *hw]

    def test_spdx_modes_syntax_links_and_zero_net_or_host_paths(self) -> None:
        targets = self._all_targets()
        self.assertEqual(len(targets), 19)

        for rel in targets:
            path = REPO_ROOT / rel
            self.assertTrue(path.is_file(), f"missing {rel}")
            text = path.read_text(encoding="utf-8")
            lines = text.splitlines()
            head = "\n".join(lines[:10])
            first = lines[0] if lines else ""
            mode = stat.S_IMODE(path.stat().st_mode)

            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, rel)
            self.assertIsNone(HOST_PATH_RE.search(text), f"host/personal path leak in {rel}")
            self.assertNotIn("-netdev user", text, f"forbidden -netdev user in {rel}")
            self.assertNotIn("-net user", text, f"forbidden -net user in {rel}")

            if rel.endswith(".md"):
                self.assertIn("<!-- SPDX-License-Identifier: MPL-2.0 -->", "\n".join(lines[:3]))
                self.assertTrue(any(ln.startswith("# ") for ln in lines[:5]), f"{rel} missing top-level heading")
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

            if rel in BASH_SCRIPTS:
                self.assertIn("set -euo pipefail", text, f"{rel} missing strict bash mode")
                rc = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True, check=False)
                self.assertEqual(rc.returncode, 0, f"bash -n failed for {rel}: {rc.stderr}")

    def test_kconfig_fragment_merge_and_offline_preview_safety(self) -> None:
        env = _clean_env()

        merge_rc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "kernel/config/merge_hardware_config.py"), "--check"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(merge_rc.returncode, 0, f"merge_hardware_config --check failed: {merge_rc.stderr}")
        self.assertIn("HARDWARE-CONFIG (CHECK): PASS", merge_rc.stdout)
        self.assertIn("fragments=8", merge_rc.stdout)

        verity_rc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "kernel/config/check_verity_sig.py"), "--help"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(verity_rc.returncode, 0, f"check_verity_sig --help failed: {verity_rc.stderr}")

        missing_rc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "kernel/preview/check_test_only.py"), "/nonexistent-wcos-img.raw"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(missing_rc.returncode, 0, "check_test_only.py must fail closed on missing image")

        for rel in ("kernel/preview/run-wcos-vm.sh", "kernel/preview/run-wcos-vm.ps1"):
            txt = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertRegex(txt, r"""-nic['"]?,?\s+['"]?none""", f"{rel} must enforce offline -nic none")


if __name__ == "__main__":
    unittest.main()
