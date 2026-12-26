#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract test for kernel/boot/guest/ and kernel/systemd-image/*.sh runners.

Locks offline invariants for:
  - kernel/boot/guest/{wcos-diag.sh,wcos-guest-init,wcos-wine-tests.sh}
  - kernel/systemd-image/{ab-rollback-test.sh,build-image.sh,hwcheck-test.sh,
    late-efi-test.sh,power-loss-test.sh,pstore-test.sh,run-uefi-qemu.sh,
    service-supervision-test.sh,systemd-boot-test.sh,virtio-gpu-test.sh}

Zero network, zero QEMU, zero PYTHONPATH.
"""

from __future__ import annotations

import re
import stat
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
BOOT_GUEST_TARGETS = (
    "kernel/boot/guest/wcos-diag.sh",
    "kernel/boot/guest/wcos-guest-init",
    "kernel/boot/guest/wcos-wine-tests.sh",
)
SYSTEMD_IMAGE_RUNNERS = (
    "kernel/systemd-image/ab-rollback-test.sh",
    "kernel/systemd-image/build-image.sh",
    "kernel/systemd-image/hwcheck-test.sh",
    "kernel/systemd-image/late-efi-test.sh",
    "kernel/systemd-image/power-loss-test.sh",
    "kernel/systemd-image/pstore-test.sh",
    "kernel/systemd-image/run-uefi-qemu.sh",
    "kernel/systemd-image/service-supervision-test.sh",
    "kernel/systemd-image/systemd-boot-test.sh",
    "kernel/systemd-image/virtio-gpu-test.sh",
)
DIRECT_QEMU_RUNNERS = (
    "kernel/systemd-image/hwcheck-test.sh",
    "kernel/systemd-image/power-loss-test.sh",
    "kernel/systemd-image/run-uefi-qemu.sh",
    "kernel/systemd-image/service-supervision-test.sh",
    "kernel/systemd-image/virtio-gpu-test.sh",
)
DELEGATED_QEMU_RUNNERS = (
    "kernel/systemd-image/ab-rollback-test.sh",
    "kernel/systemd-image/late-efi-test.sh",
    "kernel/systemd-image/pstore-test.sh",
    "kernel/systemd-image/systemd-boot-test.sh",
)
HOST_PATH_RE = re.compile(
    r"/home/" + r"box\b|/cursor/" + r"stores/|/workspace/" + r"wincompat-os"
    r"|" + r"C:\\Users\\" + r"|/Users/" + r"[A-Za-z0-9_.-]+"
)


class TestBootGuestAndSystemdImageRunnersSpdxOfflineParityContract(unittest.TestCase):
    def test_spdx_modes_syntax_and_zero_host_paths_or_user_net(self) -> None:
        all_targets = (*BOOT_GUEST_TARGETS, *SYSTEMD_IMAGE_RUNNERS)
        self.assertEqual(len(all_targets), 13)

        for rel in all_targets:
            path = REPO_ROOT / rel
            self.assertTrue(path.is_file(), f"missing {rel}")
            text = path.read_text(encoding="utf-8")
            lines = text.splitlines()
            first = lines[0] if lines else ""
            mode = stat.S_IMODE(path.stat().st_mode)

            self.assertTrue(first.startswith("#!"), f"{rel} missing shebang")
            self.assertTrue(bool(mode & 0o111), f"{rel} expected 0755 mode, got {oct(mode)}")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(lines[:10]), rel)
            self.assertIsNone(HOST_PATH_RE.search(text), f"host/personal path leak in {rel}")
            self.assertNotIn("-netdev user", text, f"forbidden -netdev user in {rel}")
            self.assertNotIn("-net user", text, f"forbidden -net user in {rel}")

            shell = "bash" if "bash" in first else "sh"
            rc = subprocess.run([shell, "-n", str(path)], capture_output=True, text=True, check=False)
            self.assertEqual(rc.returncode, 0, f"{shell} -n failed for {rel}: {rc.stderr}")

            if rel in SYSTEMD_IMAGE_RUNNERS:
                self.assertIn("set -euo pipefail", text, f"{rel} missing set -euo pipefail")

    def test_qemu_runners_enforce_offline_nic_none(self) -> None:
        for rel in DIRECT_QEMU_RUNNERS:
            txt = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertRegex(txt, r"-nic\s+none", f"{rel} must pass -nic none to QEMU")

        for rel in DELEGATED_QEMU_RUNNERS:
            txt = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertIn("run-uefi-qemu.sh", txt, f"{rel} must delegate QEMU boot to run-uefi-qemu.sh")


if __name__ == "__main__":
    unittest.main()
