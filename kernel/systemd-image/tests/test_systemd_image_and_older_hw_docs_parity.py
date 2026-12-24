#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only systemd-image, open-hook-compare, older-HW report, and installer M1 spec parity test.

Verifies alignment across:
  - kernel/systemd-image/README.md <-> kernel/systemd-image/ scripts, guest units, and CVE exclusions
  - kernel/systemd-image/open-hook-compare/README.md <-> open-hook-guest-test.sh, open_hook.c, ticker.c
  - kernel/baseline/PHASE6_OLDER_HW_REPORT.md <-> kernel/baseline/phase6_constrained_tuning.py
  - installer/M1_SPEC.md <-> installer/repart.d/{10-esp,20-root-a,30-root-b,40-data}.conf
  - Zero broken relative Markdown links across all 4 docs and static AST zero-network guarantee.
"""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SYSIMG_DIR = REPO_ROOT / "kernel" / "systemd-image"
SYSIMG_README = SYSIMG_DIR / "README.md"
BUILD_IMAGE_SH = SYSIMG_DIR / "build-image.sh"
WATCHDOG_CONF = SYSIMG_DIR / "guest" / "10-wcos-watchdog.conf"

OPEN_HOOK_DIR = SYSIMG_DIR / "open-hook-compare"
OPEN_HOOK_README = OPEN_HOOK_DIR / "README.md"
OPEN_HOOK_SCRIPT = OPEN_HOOK_DIR / "open-hook-guest-test.sh"
OPEN_HOOK_C = OPEN_HOOK_DIR / "open_hook.c"
TICKER_C = OPEN_HOOK_DIR / "ticker.c"

OLDER_HW_REPORT = REPO_ROOT / "kernel" / "baseline" / "PHASE6_OLDER_HW_REPORT.md"
TUNING_PY = REPO_ROOT / "kernel" / "baseline" / "phase6_constrained_tuning.py"

INSTALLER_SPEC = REPO_ROOT / "installer" / "M1_SPEC.md"
REPART_DIR = REPO_ROOT / "installer" / "repart.d"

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


class TestSystemdImageAndOlderHwDocsParity(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sysimg_readme = SYSIMG_README.read_text(encoding="utf-8")
        cls.build_image = BUILD_IMAGE_SH.read_text(encoding="utf-8")
        cls.watchdog = WATCHDOG_CONF.read_text(encoding="utf-8")
        cls.open_hook_readme = OPEN_HOOK_README.read_text(encoding="utf-8")
        cls.open_hook_script = OPEN_HOOK_SCRIPT.read_text(encoding="utf-8")
        cls.open_hook_c = OPEN_HOOK_C.read_text(encoding="utf-8")
        cls.older_hw_report = OLDER_HW_REPORT.read_text(encoding="utf-8")
        cls.tuning_py = TUNING_PY.read_text(encoding="utf-8")
        cls.installer_spec = INSTALLER_SPEC.read_text(encoding="utf-8")

    def test_systemd_image_readme_files_and_hardening_parity(self) -> None:
        """Verify kernel/systemd-image/README.md matches live files, layout, and CVE package exclusions."""
        for rel in (
            "build-image.sh",
            "run-uefi-qemu.sh",
            "systemd-boot-test.sh",
            "pstore-test.sh",
            "ab-rollback-test.sh",
            "host-watch.py",
            "late-efi-test.sh",
            "set_status_gids.py",
            "tests/test_units.py",
            "tests/test_bless.py",
        ):
            self.assertTrue((SYSIMG_DIR / rel).is_file(), f"Missing documented file: {rel}")

        for tok in (
            "4f68bce3-0000-4000-8000-0000000000a1",
            "wcos-a+3.conf",
            "wcos-b+3.conf",
            "pstore.backend=ramoops",
            "RuntimeWatchdogSec=30s",
        ):
            self.assertIn(tok, self.sysimg_readme, f"README.md missing: {tok}")

        self.assertIn("4f68bce3-0000-4000-8000-0000000000a1", self.build_image)
        self.assertIn("pstore.backend=ramoops", self.build_image)
        self.assertIn("RuntimeWatchdogSec=30s", self.watchdog)

        # CVE hardening rule in README.md: do not add oomd, homed, or container to PKGS.
        for forbidden_pkg in ("systemd-oomd", "systemd-homed", "systemd-container"):
            self.assertIn(forbidden_pkg, self.sysimg_readme)
            self.assertNotIn(forbidden_pkg, self.build_image, f"{forbidden_pkg} must not be added to build-image.sh")

    def test_open_hook_compare_docs_and_sources_parity(self) -> None:
        """Verify open-hook-compare/README.md aligns with open-hook-guest-test.sh, open_hook.c, and ticker.c."""
        self.assertTrue(TICKER_C.is_file())
        for tok in ("FAN_OPEN_EXEC_PERM", "FAN_OPEN_PERM", "server_gap_ms", "childstart.dll", "open-hook-guest-test.sh"):
            self.assertIn(tok, self.open_hook_readme, f"open-hook-compare/README.md missing: {tok}")

        for tok in ("FAN_OPEN_EXEC_PERM", "FAN_OPEN_PERM"):
            self.assertIn(tok, self.open_hook_c, f"open_hook.c missing: {tok}")

        for tok in ("open_hook.c", "ticker.c", "compat/launcher/guest/child-start", "OPENHOOK: RESULT DONE"):
            self.assertIn(tok, self.open_hook_script, f"open-hook-guest-test.sh missing: {tok}")

    def test_phase6_older_hw_report_and_tuning_module_parity(self) -> None:
        """Verify PHASE6_OLDER_HW_REPORT.md matches kernel/baseline/phase6_constrained_tuning.py."""
        for tok in (
            "SandyBridge",
            "1024M",
            "4096M",
            "quiet loglevel=3",
            "vm.swappiness=10",
            "vm.vfs_cache_pressure=50",
            "vm.dirty_ratio=10",
            "vm.dirty_background_ratio=5",
            "/usr/share/wcos/wine-prefix-template",
            "wineserver -p30",
            "7zip-7zr-26.06",
            "sqlite-tools-3.55.0",
            "jq-1.8.2",
            "ripgrep-16.0.0",
        ):
            self.assertIn(tok, self.older_hw_report, f"PHASE6_OLDER_HW_REPORT.md missing: {tok}")

        for tok in (
            '"vm.swappiness": 10',
            '"vm.vfs_cache_pressure": 50',
            '"vm.dirty_ratio": 10',
            '"vm.dirty_background_ratio": 5',
            "SandyBridge",
            "/usr/share/wcos/wine-prefix-template",
        ):
            self.assertIn(tok, self.tuning_py, f"phase6_constrained_tuning.py missing: {tok}")

    def test_installer_m1_spec_and_repart_ab_layout_parity(self) -> None:
        """Verify installer/M1_SPEC.md aligns with installer/repart.d/ A/B drop-ins and relative links."""
        for tok in (
            "systemd-repart",
            "A/B-ready layout",
            "Local account by default",
            "First-boot privacy screen with everything off",
            "Search provider choice screen",
            "No bundled apps or offers",
        ):
            self.assertIn(tok, self.installer_spec, f"installer/M1_SPEC.md missing: {tok}")

        esp = (REPART_DIR / "10-esp.conf").read_text(encoding="utf-8")
        root_a = (REPART_DIR / "20-root-a.conf").read_text(encoding="utf-8")
        root_b = (REPART_DIR / "30-root-b.conf").read_text(encoding="utf-8")
        data = (REPART_DIR / "40-data.conf").read_text(encoding="utf-8")

        self.assertIn("Type=esp", esp)
        self.assertIn("Label=WCOS-ESP", esp)
        self.assertIn("Format=vfat", esp)
        self.assertIn("SizeMinBytes=512M", esp)

        self.assertIn("Label=wcos-root-a", root_a)
        self.assertIn("UUID=4f68bce3-0000-4000-8000-0000000000a1", root_a)
        self.assertIn("SizeMinBytes=8G", root_a)
        self.assertIn("SizeMaxBytes=8G", root_a)

        self.assertIn("Label=wcos-root-b", root_b)
        self.assertIn("UUID=4f68bce3-0000-4000-8000-0000000000b2", root_b)
        self.assertIn("SizeMinBytes=8G", root_b)
        self.assertIn("SizeMaxBytes=8G", root_b)

        self.assertIn("Label=wcos-data", data)
        self.assertIn("UUID=0fc63daf-0000-4000-8000-00000000da7a", data)
        self.assertIn("FactoryReset=no", data)

        broken: list[str] = []
        for doc in (SYSIMG_README, OPEN_HOOK_README, OLDER_HW_REPORT, INSTALLER_SPEC):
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

    def test_zero_network_imports_ast(self) -> None:
        """Verify zero network module imports in this test and phase6_constrained_tuning.py."""
        for src in (Path(__file__), TUNING_PY):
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
