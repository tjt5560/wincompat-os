#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract test for kernel/minipc/ and kernel/boot/ core scripts & docs.

Locks offline invariants for:
  - kernel/minipc/{README.md,.gitignore,make-bundle.sh,run-wcos.ps1,run-wcos.sh,setup-check.ps1}
  - kernel/boot/{README.md,init,verify-config.sh,boot-test.sh,wine-boot-test.sh,run-qemu.sh}

Zero network, zero QEMU, zero PYTHONPATH.
"""

from __future__ import annotations

import re
import stat
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
TARGET_FILES = (
    "kernel/minipc/README.md",
    "kernel/minipc/.gitignore",
    "kernel/minipc/make-bundle.sh",
    "kernel/minipc/run-wcos.ps1",
    "kernel/minipc/run-wcos.sh",
    "kernel/minipc/setup-check.ps1",
    "kernel/boot/README.md",
    "kernel/boot/init",
    "kernel/boot/verify-config.sh",
    "kernel/boot/boot-test.sh",
    "kernel/boot/wine-boot-test.sh",
    "kernel/boot/run-qemu.sh",
)
BASH_SCRIPTS = (
    "kernel/minipc/make-bundle.sh",
    "kernel/minipc/run-wcos.sh",
    "kernel/boot/verify-config.sh",
    "kernel/boot/boot-test.sh",
    "kernel/boot/wine-boot-test.sh",
    "kernel/boot/run-qemu.sh",
)
NIC_NONE_RUNNERS = (
    "kernel/minipc/run-wcos.ps1",
    "kernel/minipc/run-wcos.sh",
    "kernel/boot/wine-boot-test.sh",
    "kernel/boot/run-qemu.sh",
)
HOST_PATH_RE = re.compile(
    r"/home/" + r"box\b|/cursor/" + r"stores/|/workspace/" + r"wincompat-os"
    r"|" + r"C:\\Users\\" + r"|/Users/" + r"[A-Za-z0-9_.-]+"
)


class TestMinipcAndBootScriptsSpdxOfflineNonrootParityContract(unittest.TestCase):
    def test_spdx_modes_syntax_links_and_zero_host_paths(self) -> None:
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
            self.assertNotIn("-netdev user", text, f"forbidden -netdev user in {rel}")
            self.assertNotIn("-net user", text, f"forbidden -net user in {rel}")

            if rel.endswith(".md"):
                self.assertTrue(first.startswith("# "), f"{rel} must keep line-1 heading")
                self.assertIn("<!-- SPDX-License-Identifier: MPL-2.0 -->", lines[1] if len(lines) > 1 else "")
                for match in re.finditer(r"\[[^\]]*\]\(([^)#\s]+)", text):
                    href = match.group(1)
                    if "://" not in href and not href.startswith("mailto:"):
                        self.assertTrue((path.parent / href).exists(), f"broken link {href} in {rel}")

            if first.startswith("#!"):
                self.assertTrue(bool(mode & 0o111), f"{rel} has shebang but mode {oct(mode)}")

            if rel in BASH_SCRIPTS:
                self.assertIn("set -euo pipefail", text, f"{rel} missing strict bash mode")
                rc = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True, check=False)
                self.assertEqual(rc.returncode, 0, f"bash -n failed for {rel}: {rc.stderr}")
            elif rel == "kernel/boot/init":
                rc = subprocess.run(["sh", "-n", str(path)], capture_output=True, text=True, check=False)
                self.assertEqual(rc.returncode, 0, f"sh -n failed for {rel}: {rc.stderr}")

    def test_offline_nic_none_and_nonroot_qemu_runner_safety(self) -> None:
        for rel in NIC_NONE_RUNNERS:
            text = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertRegex(text, r"""-nic['"]?,?\s+['"]?none""", f"{rel} must enforce offline -nic none")

        boot_test = (REPO_ROOT / "kernel/boot/boot-test.sh").read_text(encoding="utf-8")
        self.assertIn('"$HERE/run-qemu.sh"', boot_test)

        wine_boot = (REPO_ROOT / "kernel/boot/wine-boot-test.sh").read_text(encoding="utf-8")
        self.assertIn("-snapshot", wine_boot)
        self.assertIn("normal-user safe", wine_boot)


if __name__ == "__main__":
    unittest.main()
