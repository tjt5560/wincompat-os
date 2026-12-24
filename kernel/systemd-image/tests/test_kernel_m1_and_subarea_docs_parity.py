#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Kernel M1 spec and subarea docs parity test.

Verifies alignment across:
  - kernel/M1_SPEC.md & kernel/boot/README.md <-> kernel/config/wcos.config & kernel/boot/
  - kernel/baseline/{README,BASELINE_REPORT}.md <-> kernel/baseline/ scripts
  - kernel/minipc/README.md, kernel/preview/README.md, kernel/sysext/README.md <-> live scripts
  - kernel/systemd-image/{DESKTOP_PACKAGES,WINE_IN_SYSTEMD_IMAGE}.md <-> build-image.sh & check_test_only.py
  - Zero broken relative Markdown links across all 9 docs and static AST zero-network guarantee.
"""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
KERNEL_DIR = REPO_ROOT / "kernel"

M1_SPEC = KERNEL_DIR / "M1_SPEC.md"
BASELINE_README = KERNEL_DIR / "baseline" / "README.md"
BASELINE_REPORT = KERNEL_DIR / "baseline" / "BASELINE_REPORT.md"
BOOT_README = KERNEL_DIR / "boot" / "README.md"
MINIPC_README = KERNEL_DIR / "minipc" / "README.md"
PREVIEW_README = KERNEL_DIR / "preview" / "README.md"
SYSEXT_README = KERNEL_DIR / "sysext" / "README.md"
DESKTOP_PKGS_DOC = KERNEL_DIR / "systemd-image" / "DESKTOP_PACKAGES.md"
WINE_SYSIMG_DOC = KERNEL_DIR / "systemd-image" / "WINE_IN_SYSTEMD_IMAGE.md"

ALL_DOCS = (
    M1_SPEC,
    BASELINE_README,
    BASELINE_REPORT,
    BOOT_README,
    MINIPC_README,
    PREVIEW_README,
    SYSEXT_README,
    DESKTOP_PKGS_DOC,
    WINE_SYSIMG_DOC,
)

WCOS_CONFIG = KERNEL_DIR / "config" / "wcos.config"
BUILD_IMAGE_SH = KERNEL_DIR / "systemd-image" / "build-image.sh"
CHECK_TEST_ONLY_PY = KERNEL_DIR / "preview" / "check_test_only.py"
MEASURE_BASELINE_PY = KERNEL_DIR / "baseline" / "measure-hardware-baseline.py"
COMPARE_BASELINES_PY = KERNEL_DIR / "baseline" / "compare-baselines.py"
VERIFY_GPU_SYSEXT_PY = KERNEL_DIR / "sysext" / "verify-gpu-sysext.py"

LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")

FORBIDDEN_NET_MODULES = {
    "aiohttp",
    "ftplib",
    "http",
    "httplib",
    "httpx",
    "imaplib",
    "poplib",
    "requests",
    "smtplib",
    "socket",
    "ssl",
    "telnetlib",
    "urllib",
    "urllib3",
    "xmlrpc",
}


class TestKernelM1AndSubareaDocsParity(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.m1_spec = M1_SPEC.read_text(encoding="utf-8")
        cls.baseline_readme = BASELINE_README.read_text(encoding="utf-8")
        cls.baseline_report = BASELINE_REPORT.read_text(encoding="utf-8")
        cls.boot_readme = BOOT_README.read_text(encoding="utf-8")
        cls.minipc_readme = MINIPC_README.read_text(encoding="utf-8")
        cls.preview_readme = PREVIEW_README.read_text(encoding="utf-8")
        cls.sysext_readme = SYSEXT_README.read_text(encoding="utf-8")
        cls.desktop_pkgs = DESKTOP_PKGS_DOC.read_text(encoding="utf-8")
        cls.wine_sysimg = WINE_SYSIMG_DOC.read_text(encoding="utf-8")
        cls.wcos_config = WCOS_CONFIG.read_text(encoding="utf-8")
        cls.build_image = BUILD_IMAGE_SH.read_text(encoding="utf-8")

    def test_kernel_m1_spec_and_boot_readme_parity(self) -> None:
        """Verify kernel/M1_SPEC.md and kernel/boot/README.md align with wcos.config and kernel/boot/."""
        for tok in (
            "kernel/config/wcos.config",
            "verify-config.sh",
            "/dev/ntsync",
            "futex_waitv",
            "modify_ldt",
            "binfmt_misc",
            "WCOS-INIT:",
            "WCOS-BOOT-OK",
        ):
            self.assertIn(tok, self.m1_spec, f"kernel/M1_SPEC.md missing: {tok}")

        for opt in (
            "CONFIG_NTSYNC=y",
            "CONFIG_BINFMT_MISC=y",
            "CONFIG_IA32_EMULATION=y",
            "CONFIG_MODIFY_LDT_SYSCALL=y",
            "CONFIG_PSTORE_RAM=y",
        ):
            self.assertIn(opt, self.wcos_config, f"kernel/config/wcos.config missing: {opt}")

        for script in ("build-kernel.sh", "fetch-distro-kernel.sh", "verify-config.sh", "boot-test.sh"):
            self.assertIn(script, self.boot_readme, f"kernel/boot/README.md missing: {script}")
            self.assertTrue((KERNEL_DIR / "boot" / script).is_file(), f"Missing kernel/boot/{script}")

    def test_baseline_docs_and_scripts_parity(self) -> None:
        """Verify kernel/baseline/{README,BASELINE_REPORT}.md align with baseline scripts."""
        for tok in ("measure-hardware-baseline.py", "test_hardware_baseline.py", "WCOS-BASELINE:"):
            self.assertIn(tok, self.baseline_readme, f"kernel/baseline/README.md missing: {tok}")

        for tok in ("wcos.hardware_baseline.v1", "compare-baselines.py", "30.0 s", "1024.0 MiB", "16.0 GiB", "7.3.9-wcos"):
            self.assertIn(tok, self.baseline_report, f"kernel/baseline/BASELINE_REPORT.md missing: {tok}")

        self.assertTrue(MEASURE_BASELINE_PY.is_file())
        self.assertTrue(COMPARE_BASELINES_PY.is_file())
        self.assertTrue((KERNEL_DIR / "baseline" / "tests" / "test_hardware_baseline.py").is_file())
        self.assertIn("wcos.hardware_baseline.v1", MEASURE_BASELINE_PY.read_text(encoding="utf-8"))
        self.assertIn("wcos.hardware_baseline.v1", COMPARE_BASELINES_PY.read_text(encoding="utf-8"))

    def test_minipc_preview_and_sysext_docs_parity(self) -> None:
        """Verify kernel/{minipc,preview,sysext}/README.md align with their live scripts."""
        for script in ("make-bundle.sh", "run-wcos.ps1", "run-wcos.sh", "setup-check.ps1"):
            self.assertIn(script, self.minipc_readme, f"kernel/minipc/README.md missing: {script}")
            self.assertTrue((KERNEL_DIR / "minipc" / script).is_file(), f"Missing kernel/minipc/{script}")

        for script in (
            "package-vm-preview.sh",
            "verify-preview-release.sh",
            "generate-release-notes.sh",
            "run-wcos-vm.sh",
            "run-wcos-vm.ps1",
        ):
            self.assertIn(script, self.preview_readme, f"kernel/preview/README.md missing: {script}")
            self.assertTrue((KERNEL_DIR / "preview" / script).is_file(), f"Missing kernel/preview/{script}")
        self.assertTrue(CHECK_TEST_ONLY_PY.is_file())

        for script in ("build-gpu-sysext.py", "verify-gpu-sysext.py"):
            self.assertIn(script, self.sysext_readme, f"kernel/sysext/README.md missing: {script}")
            self.assertTrue((KERNEL_DIR / "sysext" / script).is_file(), f"Missing kernel/sysext/{script}")

    def test_desktop_packages_and_wine_in_systemd_image_parity(self) -> None:
        """Verify DESKTOP_PACKAGES.md and WINE_IN_SYSTEMD_IMAGE.md align with build-image.sh and preview guard."""
        for tok in ("liblzo2", "testing-only desktop image", "MPL-2.0"):
            self.assertIn(tok, self.desktop_pkgs, f"DESKTOP_PACKAGES.md missing: {tok}")

        for tok in ("WCOS_WINE=1", "WINE_PKGS", "wine32:i386", "python3-yara", "wcos-systemd-wine.img"):
            self.assertIn(tok, self.wine_sysimg, f"WINE_IN_SYSTEMD_IMAGE.md missing: {tok}")

        for tok in ("WCOS_WINE", "WINE_PKGS", "wine32:i386", "python3-yara", "wcos-systemd-wine.img"):
            self.assertIn(tok, self.build_image, f"build-image.sh missing: {tok}")

        check_test_only_text = CHECK_TEST_ONLY_PY.read_text(encoding="utf-8")
        self.assertIn("test-only", check_test_only_text.lower())

    def test_relative_markdown_links_and_zero_network_ast(self) -> None:
        """Verify zero broken relative Markdown links across all 9 docs and zero network imports via AST."""
        broken: list[str] = []
        for doc in ALL_DOCS:
            text = doc.read_text(encoding="utf-8")
            for target in LINK_RE.findall(text):
                if target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                path_part = target.split("#", 1)[0].strip()
                if not path_part:
                    continue
                resolved = (doc.parent / path_part).resolve()
                if not resolved.exists():
                    broken.append(f"{doc.relative_to(REPO_ROOT)} -> {target}")
        self.assertEqual(broken, [], f"Broken relative Markdown links: {broken}")

        for src in (Path(__file__), CHECK_TEST_ONLY_PY, COMPARE_BASELINES_PY, VERIFY_GPU_SYSEXT_PY):
            tree = ast.parse(src.read_text(encoding="utf-8"), filename=str(src))
            found: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        if top in FORBIDDEN_NET_MODULES:
                            found.add(top)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    if top in FORBIDDEN_NET_MODULES:
                        found.add(top)
            self.assertEqual(found, set(), f"Forbidden network imports in {src}: {sorted(found)}")


if __name__ == "__main__":
    unittest.main()
