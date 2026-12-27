# SPDX-License-Identifier: MPL-2.0
"""Host-only contract verifying Live ISO runtime staging manifest parity.

Executes kernel/systemd-image/build-image.sh --stage-system-check-only and
--stage-hw-report-only into temporary rootfs directories and verifies:
  1. All wcos-system-check, compat_system_check, security_system_check,
     live_usb_trust, and org.wcos.SystemCheck.desktop runtime files are staged
     as regular files (non-symlinks) with exact executable/data modes (0755/0644)
     and byte-identical copies of their repo sources.
  2. All wcos-hw-report, wcos_hw_report.py, wcos-hwcheck.py, wcos_sleep_check.py,
     wcos_display_caps.py, and wcos_ab_rollback.py runtime files are staged
     with exact 0755 modes and byte-identical copies of their repo sources.
  3. Read-only manifest parity between kernel/systemd-image/build-image.sh
     (including wcos-hwcheck.service enablement) and installer/make_live_iso.sh.
"""

from __future__ import annotations

import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
BUILD_IMAGE = REPO_ROOT / "kernel" / "systemd-image" / "build-image.sh"
MAKE_LIVE_ISO = REPO_ROOT / "installer" / "make_live_iso.sh"

EXPECTED_SYSTEM_CHECK_FILES: tuple[tuple[str, Path, int], ...] = (
    ("usr/bin/wcos-system-check", REPO_ROOT / "kernel/systemd-image/wcos-system-check", 0o755),
    ("usr/bin/wcos_system_check.py", REPO_ROOT / "kernel/systemd-image/wcos_system_check.py", 0o755),
    ("usr/libexec/wcos/compat_system_check.py", REPO_ROOT / "compat/apps/compat_system_check.py", 0o755),
    ("usr/libexec/wcos/security_system_check.py", REPO_ROOT / "security/scanner-proto/security_system_check.py", 0o755),
    ("usr/libexec/wcos/live_usb_trust.py", REPO_ROOT / "security/scanner-proto/live_usb_trust.py", 0o755),
    ("usr/share/applications/org.wcos.SystemCheck.desktop", REPO_ROOT / "shell/session/applications/org.wcos.SystemCheck.desktop", 0o644),
    ("etc/skel/Desktop/org.wcos.SystemCheck.desktop", REPO_ROOT / "shell/session/applications/org.wcos.SystemCheck.desktop", 0o644),
)

EXPECTED_HW_REPORT_FILES: tuple[tuple[str, Path, int], ...] = (
    ("usr/bin/wcos-hw-report", REPO_ROOT / "kernel/systemd-image/wcos-hw-report", 0o755),
    ("usr/bin/wcos_hw_report.py", REPO_ROOT / "kernel/systemd-image/wcos_hw_report.py", 0o755),
    ("usr/libexec/wcos/wcos-hwcheck.py", REPO_ROOT / "kernel/systemd-image/wcos-hwcheck.py", 0o755),
    ("usr/libexec/wcos/wcos_sleep_check.py", REPO_ROOT / "kernel/systemd-image/wcos_sleep_check.py", 0o755),
    ("usr/libexec/wcos/wcos_display_caps.py", REPO_ROOT / "kernel/systemd-image/wcos_display_caps.py", 0o755),
    ("usr/libexec/wcos/wcos_ab_rollback.py", REPO_ROOT / "kernel/systemd-image/wcos_ab_rollback.py", 0o755),
)


class LiveIsoRuntimeStagingManifestStrictParityContractTest(unittest.TestCase):
    def _synthetic_kernel_env(self, td: Path) -> dict[str, str]:
        # Keep the synthetic kernel outside the staged root filesystem.
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        kernel = Path(holder.name) / "bzImage-wcos"
        kernel.write_bytes(b"synthetic kernel")
        env = os.environ.copy()
        env["KERNEL"] = str(kernel)
        return env

    def _assert_staged_files(
        self,
        root: Path,
        expected: tuple[tuple[str, Path, int], ...],
    ) -> None:
        for rel, src, mode in expected:
            self.assertTrue(src.is_file(), f"Missing repo source: {src}")
            dst = root / rel
            self.assertTrue(dst.exists(), f"Missing staged file: /{rel}")
            st = os.lstat(dst)
            self.assertTrue(stat.S_ISREG(st.st_mode), f"Staged /{rel} is not a regular file")
            self.assertEqual(
                stat.S_IMODE(st.st_mode),
                mode,
                f"Staged /{rel} mode {oct(stat.S_IMODE(st.st_mode))} != {oct(mode)}",
            )
            self.assertEqual(
                dst.read_bytes(),
                src.read_bytes(),
                f"Staged /{rel} content drifted from {src.relative_to(REPO_ROOT)}",
            )

    def test_stage_system_check_only_stages_all_7_runtime_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            res = subprocess.run(
                ["bash", str(BUILD_IMAGE), "--stage-system-check-only", td],
                env=self._synthetic_kernel_env(Path(td)),
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(res.returncode, 0, f"stderr={res.stderr} stdout={res.stdout}")
            self.assertIn("STAGE-SYSTEM-CHECK:", res.stdout)
            self._assert_staged_files(Path(td), EXPECTED_SYSTEM_CHECK_FILES)

    def test_stage_hw_report_only_stages_all_6_hwcheck_runtime_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            res = subprocess.run(
                ["bash", str(BUILD_IMAGE), "--stage-hw-report-only", td],
                env=self._synthetic_kernel_env(Path(td)),
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(res.returncode, 0, f"stderr={res.stderr} stdout={res.stdout}")
            self.assertIn("STAGE-HW-REPORT:", res.stdout)
            self._assert_staged_files(Path(td), EXPECTED_HW_REPORT_FILES)

    def test_build_image_and_make_live_iso_manifest_parity(self) -> None:
        build_txt = BUILD_IMAGE.read_text(encoding="utf-8")
        iso_txt = MAKE_LIVE_ISO.read_text(encoding="utf-8")

        for token in (
            "/usr/bin/wcos-hwcheck",
            "/usr/libexec/wcos/wcos-hwcheck-boot",
            "wcos-hwcheck.service",
            "live_usb_trust.py",
            "org.wcos.SystemCheck.desktop",
        ):
            self.assertIn(token, build_txt, f"build-image.sh missing {token}")

        for token in (
            "/usr/bin/wcos-system-check",
            "/usr/bin/wcos_system_check.py",
            "/usr/share/applications/org.wcos.SystemCheck.desktop",
            "/etc/skel/Desktop/org.wcos.SystemCheck.desktop",
        ):
            self.assertIn(token, iso_txt, f"make_live_iso.sh manifest missing {token}")


if __name__ == "__main__":
    unittest.main()
