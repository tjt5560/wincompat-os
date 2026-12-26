#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract test for kernel, drivers, and graphics docs + hardware/sysext cross-check.

Locks offline invariants for:
  - docs/kernel/{GPU_DRIVER_PACKAGING.md,HARDWARE_DRIVER_MATRIX.md}
  - drivers/M1_SPEC.md
  - graphics/M1_SPEC.md
  - Cross-checked against kernel/config/hardware/*.config and kernel/sysext/

Zero network, zero QEMU, zero PYTHONPATH.
"""

from __future__ import annotations

import os
import re
import stat
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
TARGET_DOCS = (
    "docs/kernel/GPU_DRIVER_PACKAGING.md",
    "docs/kernel/HARDWARE_DRIVER_MATRIX.md",
    "drivers/M1_SPEC.md",
    "graphics/M1_SPEC.md",
)
SYSEXT_FILES = (
    "kernel/sysext/README.md",
    "kernel/sysext/build-gpu-sysext.py",
    "kernel/sysext/verify-gpu-sysext.py",
)
HOST_PATH_RE = re.compile(
    r"/home/" + r"box\b|/cursor/" + r"stores/|/workspace/" + r"wincompat-os"
    r"|" + r"C:\\Users\\" + r"|/Users/" + r"[A-Za-z0-9_.-]+"
)


def _clean_env() -> dict[str, str]:
    env = dict(os.environ)
    env["HOME"] = "/nonexistent"
    env.pop("PYTHONPATH", None)
    return env


class TestKernelDriversGraphicsDocsAndHwSysextCrossCheckContract(unittest.TestCase):
    def test_docs_spdx_modes_links_and_zero_host_paths(self) -> None:
        for rel in TARGET_DOCS:
            path = REPO_ROOT / rel
            self.assertTrue(path.is_file(), f"missing {rel}")
            text = path.read_text(encoding="utf-8")
            lines = text.splitlines()
            mode = stat.S_IMODE(path.stat().st_mode)

            self.assertEqual(mode & 0o111, 0, f"{rel} should not be executable")
            self.assertIn("<!-- SPDX-License-Identifier: MPL-2.0 -->", "\n".join(lines[:3]), rel)
            self.assertTrue(any(ln.startswith("# ") for ln in lines[:5]), f"{rel} missing top-level heading")
            self.assertIsNone(HOST_PATH_RE.search(text), f"host/personal path leak in {rel}")

            for match in re.finditer(r"\[[^\]]*\]\(([^)#\s]+)", text):
                href = match.group(1)
                if "://" not in href and not href.startswith("mailto:"):
                    self.assertTrue((path.parent / href).exists(), f"broken relative link {href} in {rel}")

    def test_hardware_matrix_and_gpu_packaging_cross_check_against_fragments_and_sysext(self) -> None:
        hw_dir = REPO_ROOT / "kernel/config/hardware"
        hw_fragments = sorted(hw_dir.glob("*.config"))
        self.assertEqual(len(hw_fragments), 8, "expected 8 hardware Kconfig fragments")

        matrix_text = (REPO_ROOT / "docs/kernel/HARDWARE_DRIVER_MATRIX.md").read_text(encoding="utf-8")
        for frag in hw_fragments:
            frag_text = frag.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(frag_text.splitlines()[:5]), frag.name)
            self.assertIn(frag.name, matrix_text, f"{frag.name} missing from HARDWARE_DRIVER_MATRIX.md")

        gpu_doc_text = (REPO_ROOT / "docs/kernel/GPU_DRIVER_PACKAGING.md").read_text(encoding="utf-8")
        self.assertIn("sysext", gpu_doc_text.lower())
        self.assertIn("opt-in", gpu_doc_text.lower())

        env = _clean_env()
        for rel in SYSEXT_FILES:
            p = REPO_ROOT / rel
            self.assertTrue(p.is_file(), f"missing {rel}")
            head = "\n".join(p.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, rel)
            if rel.endswith(".py"):
                self.assertTrue(bool(stat.S_IMODE(p.stat().st_mode) & 0o111), f"{rel} not executable")
                rc = subprocess.run([sys.executable, str(p), "--help"], env=env, capture_output=True, text=True, check=False)
                self.assertEqual(rc.returncode, 0, f"{rel} --help failed offline: {rc.stderr}")


if __name__ == "__main__":
    unittest.main()
