#!/usr/bin/env python3
"""Fast offline unit tests for kernel/systemd-image/virtio-gpu-test.sh."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "virtio-gpu-test.sh"

GOOD_LOG = """\
[   10.800000] wcos-extra-units[172]: WCOS-EXTRA: started wcos-graphics-probe.service
[   19.032679] wcos-graphics-probe[300]: WCOS-GRAPHICS: drm_card=/dev/dri/card0 major=226 PASS
[   19.073311] wcos-graphics-probe[300]: WCOS-GRAPHICS: drm_driver=virtio-pci
[   19.265174] wcos-graphics-probe[300]: WCOS-GRAPHICS: drm_connector=card0-Virtual-1 status=connected modes=26 first_mode=1280x800 PASS
[   19.700874] wcos-graphics-probe[300]: WCOS-GRAPHICS: evdev_nodes=5 virtio_input=2 PASS
[   20.257678] wcos-graphics-probe[300]: WCOS-GRAPHICS: kconfig drm=y virtio_gpu=y virtio_gpu_kms=y evdev=y virtio_input=y PASS
[   20.259317] wcos-graphics-probe[300]: WCOS-GRAPHICS: verdict=PASS
[   20.600000] wcos-selftest[401]: WCOS-SELFTEST: multi-user.target=active
[   20.650000] wcos-selftest[401]: WCOS-SELFTEST: failed-units=[]
[   21.500000] wcos-selftest[401]: WCOS-SYSTEMD-OK
[   22.700000] reboot: Power down
"""


class VirtioGpuTestHarnessTests(unittest.TestCase):
    def _run_check_logs(self, text: str) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory(prefix="wcos-vgpu-unit-") as td:
            log = Path(td) / "serial.log"
            log.write_text(text, encoding="utf-8")
            return subprocess.run(
                ["bash", str(SCRIPT), "--check-logs", str(log)],
                capture_output=True,
                text=True,
                check=False,
            )

    def test_bash_syntax_and_shellcheck(self) -> None:
        r = subprocess.run(["bash", "-n", str(SCRIPT)], capture_output=True, text=True, check=False)
        self.assertEqual(r.returncode, 0, msg=r.stderr)
        if shutil.which("shellcheck"):
            sc = subprocess.run(["shellcheck", str(SCRIPT)], capture_output=True, text=True, check=False)
            self.assertEqual(sc.returncode, 0, msg=sc.stdout + sc.stderr)

    def test_missing_image_exits_77_skip(self) -> None:
        r = subprocess.run(
            ["bash", str(SCRIPT), "--image", "/nonexistent/wcos-systemd.img"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r.returncode, 77, msg=r.stdout + r.stderr)
        self.assertIn("SKIP:", r.stdout)

    def test_good_graphics_log_passes(self) -> None:
        r = self._run_check_logs(GOOD_LOG)
        self.assertEqual(r.returncode, 0, msg=r.stdout + r.stderr)
        self.assertIn("virtio-gpu-test: 11 passed, 0 failed", r.stdout)

    def test_missing_dri_card0_fails(self) -> None:
        bad = GOOD_LOG.replace("drm_card=/dev/dri/card0 major=226 PASS", "drm_card=missing FAIL")
        r = self._run_check_logs(bad)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("DRM /dev/dri/card0 char device", r.stderr)

    def test_non_virtio_driver_fails(self) -> None:
        bad = GOOD_LOG.replace("drm_driver=virtio-pci", "drm_driver=bochs-drm")
        r = self._run_check_logs(bad)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("DRM card0 driver bound to virtio", r.stderr)

    def test_disconnected_connector_fails(self) -> None:
        bad = GOOD_LOG.replace(
            "drm_connector=card0-Virtual-1 status=connected modes=26 first_mode=1280x800 PASS",
            "drm_connector=none status=disconnected modes=0 FAIL",
        )
        r = self._run_check_logs(bad)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("DRM KMS connector connected with modes", r.stderr)

    def test_missing_evdev_fails(self) -> None:
        bad = GOOD_LOG.replace("evdev_nodes=5 virtio_input=2 PASS", "evdev_nodes=0 virtio_input=0 FAIL")
        r = self._run_check_logs(bad)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("evdev input devices present", r.stderr)

    def test_missing_kconfig_option_fails(self) -> None:
        bad = GOOD_LOG.replace("virtio_gpu_kms=y", "virtio_gpu_kms=n")
        r = self._run_check_logs(bad)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("kernel /proc/config.gz graphics+evdev options =y", r.stderr)

    def test_failed_systemd_unit_fails(self) -> None:
        bad = GOOD_LOG.replace("failed-units=[]", "failed-units=[wcos-graphics-probe.service ]")
        r = self._run_check_logs(bad)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("zero failed systemd units", r.stderr)

    def test_empty_log_dumps_failure_diagnostics(self) -> None:
        r = self._run_check_logs("")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--- virtio-gpu-test failure diagnostics ---", r.stderr)
        self.assertIn("serial.log: 0 bytes, 0 lines", r.stderr)


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(VirtioGpuTestHarnessTests)
    runner = unittest.TextTestRunner(verbosity=1)
    res = runner.run(suite)
    passed = res.testsRun - len(res.failures) - len(res.errors)
    failed = len(res.failures) + len(res.errors)
    print(f"test_virtio_gpu: {passed} passed, {failed} failed")
    raise SystemExit(0 if res.wasSuccessful() else 1)
