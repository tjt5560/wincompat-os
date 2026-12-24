#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Fast offline unit tests for virtio-gpu-test.sh and gpu_timing_probe.py."""

from __future__ import annotations

import errno
import gzip
import json
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SYSTEMD_DIR = Path(__file__).resolve().parents[1]
SCRIPT = SYSTEMD_DIR / "virtio-gpu-test.sh"

sys.path.insert(0, str(SYSTEMD_DIR))
import gpu_timing_probe as probe  # noqa: E402

GOOD_LOG = """\
[   10.800000] wcos-extra-units[172]: WCOS-EXTRA: started wcos-graphics-probe.service
[   19.032679] wcos-graphics-probe[300]: WCOS-GRAPHICS: drm_card=/dev/dri/card0 major=226 PASS
[   19.073311] wcos-graphics-probe[300]: WCOS-GRAPHICS: drm_driver=virtio-pci
[   19.265174] wcos-graphics-probe[300]: WCOS-GRAPHICS: drm_connector=card0-Virtual-1 status=connected modes=26 first_mode=1280x800 PASS
[   19.700874] wcos-graphics-probe[300]: WCOS-GRAPHICS: evdev_nodes=5 virtio_input=2 PASS
[   20.257678] wcos-graphics-probe[300]: WCOS-GRAPHICS: kconfig drm=y virtio_gpu=y virtio_gpu_kms=y evdev=y virtio_input=y PASS
[   20.300000] wcos-graphics-probe[300]: WCOS-GRAPHICS: drm_caps timestamp_monotonic=1 dumb_buffer=1 prime=3 crtc_in_vblank=1 PASS
[   20.305000] wcos-graphics-probe[300]: WCOS-GRAPHICS: vsync mode=software_paced driver=virtio-pci hw_vblank=no PASS
[   20.310000] wcos-graphics-probe[300]: WCOS-GRAPHICS: timer clock_res_ns=1 clocksource=tsc hrtimer=y PASS
[   20.450000] wcos-graphics-probe[300]: WCOS-GRAPHICS: frame_pacing frames=8 target_fps=60.0 fps=59.8 median_ms=16.71 p95_ms=17.02 max_ms=17.15 strict=no PASS
[   20.451000] wcos-graphics-probe[300]: WCOS-GRAPHICS: timing_verdict=PASS
[   20.452000] wcos-graphics-probe[300]: WCOS-GRAPHICS: verdict=PASS
[   20.600000] wcos-selftest[401]: WCOS-SELFTEST: multi-user.target=active
[   20.650000] wcos-selftest[401]: WCOS-SELFTEST: failed-units=[]
[   21.500000] wcos-selftest[401]: WCOS-SYSTEMD-OK
[   22.700000] reboot: Power down
"""


def _make_fake_drm_ioctl(
    caps: dict[int, int],
    vblank_errno: int | None = errno.EOPNOTSUPP,
    vblank_timestamps_us: list[tuple[int, int]] | None = None,
):
    """Build a synthetic ioctl function for DRM_IOCTL_GET_CAP and DRM_IOCTL_WAIT_VBLANK."""
    vblank_idx = [0]

    def fake_ioctl(_fd: int, req: int, buf: bytearray, _mutate: bool = True) -> int:
        if req == probe.DRM_IOCTL_GET_CAP:
            cap_id, _ = struct.unpack("=QQ", buf)
            if cap_id not in caps:
                raise OSError(errno.EINVAL, "Invalid argument")
            buf[:] = struct.pack("=QQ", cap_id, caps[cap_id])
            return 0
        if req == probe.DRM_IOCTL_WAIT_VBLANK:
            if vblank_errno is not None:
                raise OSError(vblank_errno, "vblank error")
            assert vblank_timestamps_us is not None
            idx = vblank_idx[0]
            vblank_idx[0] += 1
            sec, usec = vblank_timestamps_us[idx]
            buf[:] = struct.pack("=IIqq", 0, idx + 1, sec, usec)
            return 0
        raise OSError(errno.ENOTTY, "Unexpected ioctl")

    return fake_ioctl


def _make_fake_clock(step_ns: list[int]):
    """Build a deterministic (clock_ns_fn, sleep_fn) pair driven by explicit frame steps."""
    now = [1_000_000_000]
    idx = [0]

    def clock_ns() -> int:
        return now[0]

    def sleep_fn(_secs: float) -> None:
        i = min(idx[0], len(step_ns) - 1)
        now[0] += step_ns[i]
        idx[0] += 1

    return clock_ns, sleep_fn


def _write_timer_fixtures(td: Path, clocksource: str = "tsc", hrtimer: bool = True) -> tuple[str, str]:
    cs = td / "current_clocksource"
    cs.write_text(clocksource + "\n", encoding="utf-8")
    cfg = td / "config.gz"
    lines = ["CONFIG_DRM=y\n", "CONFIG_DRM_VIRTIO_GPU=y\n"]
    if hrtimer:
        lines.append("CONFIG_HIGH_RES_TIMERS=y\n")
    else:
        lines.append("# CONFIG_HIGH_RES_TIMERS is not set\n")
    with gzip.open(cfg, "wt", encoding="utf-8") as fh:
        fh.writelines(lines)
    return str(cs), str(cfg)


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
        self.assertIn("virtio-gpu-test: 16 passed, 0 failed", r.stdout)

    def test_good_hw_vblank_log_passes(self) -> None:
        hw_log = GOOD_LOG.replace(
            "vsync mode=software_paced driver=virtio-pci hw_vblank=no PASS",
            "vsync mode=hw_vblank driver=i915 hw_vblank=yes hz=60.0 median_ms=16.67 PASS",
        )
        r = self._run_check_logs(hw_log)
        self.assertEqual(r.returncode, 0, msg=r.stdout + r.stderr)
        self.assertIn("virtio-gpu-test: 16 passed, 0 failed", r.stdout)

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

    def test_missing_drm_monotonic_cap_fails(self) -> None:
        bad = GOOD_LOG.replace(
            "drm_caps timestamp_monotonic=1 dumb_buffer=1 prime=3 crtc_in_vblank=1 PASS",
            "drm_caps timestamp_monotonic=0 dumb_buffer=1 prime=3 crtc_in_vblank=1 FAIL",
        )
        r = self._run_check_logs(bad)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("DRM caps (monotonic timestamps + dumb buffer)", r.stderr)

    def test_failed_vsync_probe_fails(self) -> None:
        bad = GOOD_LOG.replace(
            "vsync mode=software_paced driver=virtio-pci hw_vblank=no PASS",
            "vsync mode=error driver=virtio-pci hw_vblank=no FAIL",
        )
        r = self._run_check_logs(bad)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("vsync capability classified", r.stderr)

    def test_missing_hrtimer_fails(self) -> None:
        bad = GOOD_LOG.replace(
            "timer clock_res_ns=1 clocksource=tsc hrtimer=y PASS",
            "timer clock_res_ns=10000000 clocksource=jiffies hrtimer=n FAIL",
        )
        r = self._run_check_logs(bad)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("monotonic timer + hrtimer readiness", r.stderr)

    def test_failed_frame_pacing_fails(self) -> None:
        bad = GOOD_LOG.replace(
            "frame_pacing frames=8 target_fps=60.0 fps=59.8 median_ms=16.71 p95_ms=17.02 max_ms=17.15 strict=no PASS",
            "frame_pacing frames=8 target_fps=60.0 fps=0.0 median_ms=0.0 p95_ms=0.0 max_ms=0.0 strict=no FAIL",
        )
        r = self._run_check_logs(bad)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("60 Hz monotonic frame-pacing probe", r.stderr)

    def test_failed_timing_verdict_fails(self) -> None:
        bad = GOOD_LOG.replace("timing_verdict=PASS", "timing_verdict=FAIL")
        r = self._run_check_logs(bad)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("graphics timing probe overall PASS", r.stderr)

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


class GpuTimingProbeUnitTests(unittest.TestCase):
    GOOD_CAPS = {
        probe.DRM_CAP_TIMESTAMP_MONOTONIC: 1,
        probe.DRM_CAP_DUMB_BUFFER: 1,
        probe.DRM_CAP_PRIME: 3,
        probe.DRM_CAP_CRTC_IN_VBLANK_EVENT: 1,
    }

    def test_virtio_gpu_software_paced_probe_passes_and_matches_log_checker(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-timing-") as td:
            cs, cfg = _write_timer_fixtures(Path(td), clocksource="kvm-clock", hrtimer=True)
            clk, slp = _make_fake_clock([16_666_667] * 8)
            report = probe.run_probe(
                card_path="/dev/dri/card0",
                driver="virtio-pci",
                frames=8,
                target_fps=60.0,
                strict_60fps=True,
                clocksource_path=cs,
                config_gz_path=cfg,
                ioctl_fn=_make_fake_drm_ioctl(self.GOOD_CAPS, vblank_errno=errno.EOPNOTSUPP),
                open_fn=lambda _p, _f: 99,
                close_fn=lambda _fd: None,
                clock_getres_fn=lambda _cid: 1e-9,
                clock_ns_fn=clk,
                sleep_fn=slp,
            )
            self.assertTrue(report["ok"], msg=report)
            self.assertEqual(report["vsync"]["mode"], "software_paced")
            self.assertFalse(report["vsync"]["hw_vblank"])
            self.assertEqual(report["frame_pacing"]["fps"], 60.0)
            self.assertEqual(report["frame_pacing"]["median_ms"], 16.67)

            # Round-trip the formatted lines through virtio-gpu-test.sh --check-logs
            lines = probe.format_graphics_lines(report)
            synth_log = "\n".join([
                "WCOS-EXTRA: started wcos-graphics-probe.service",
                "WCOS-GRAPHICS: drm_card=/dev/dri/card0 major=226 PASS",
                "WCOS-GRAPHICS: drm_driver=virtio-pci",
                "WCOS-GRAPHICS: drm_connector=card0-Virtual-1 status=connected modes=26 first_mode=1280x800 PASS",
                "WCOS-GRAPHICS: evdev_nodes=5 virtio_input=2 PASS",
                "WCOS-GRAPHICS: kconfig drm=y virtio_gpu=y virtio_gpu_kms=y evdev=y virtio_input=y PASS",
                *lines,
                "WCOS-GRAPHICS: verdict=PASS",
                "WCOS-SELFTEST: multi-user.target=active",
                "WCOS-SELFTEST: failed-units=[]",
                "WCOS-SYSTEMD-OK",
                "reboot: Power down",
            ]) + "\n"
            log_path = Path(td) / "serial.log"
            log_path.write_text(synth_log, encoding="utf-8")
            r = subprocess.run(
                ["bash", str(SCRIPT), "--check-logs", str(log_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r.returncode, 0, msg=r.stdout + r.stderr)
            self.assertIn("virtio-gpu-test: 16 passed, 0 failed", r.stdout)

    def test_hw_vblank_60hz_passes(self) -> None:
        # Four consecutive 60 Hz vblank timestamps (16,667 us apart)
        vblanks = [(10, 0), (10, 16667), (10, 33334), (10, 50001)]
        res = probe.probe_vsync(
            driver="i915",
            samples=4,
            require_hw_vblank=True,
            ioctl_fn=_make_fake_drm_ioctl(self.GOOD_CAPS, vblank_errno=None, vblank_timestamps_us=vblanks),
            open_fn=lambda _p, _f: 99,
            close_fn=lambda _fd: None,
        )
        self.assertTrue(res["ok"], msg=res)
        self.assertEqual(res["mode"], "hw_vblank")
        self.assertTrue(res["hw_vblank"])
        self.assertAlmostEqual(res["median_ms"], 16.67, places=2)
        self.assertAlmostEqual(res["hz"], 60.0, places=1)

    def test_require_hw_vblank_rejects_software_paced(self) -> None:
        res = probe.probe_vsync(
            driver="virtio-pci",
            require_hw_vblank=True,
            ioctl_fn=_make_fake_drm_ioctl(self.GOOD_CAPS, vblank_errno=errno.EOPNOTSUPP),
            open_fn=lambda _p, _f: 99,
            close_fn=lambda _fd: None,
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["mode"], "software_paced")
        self.assertEqual(res["error"], "hw_vblank_required")

    def test_vsync_unexpected_errno_fails_closed(self) -> None:
        res = probe.probe_vsync(
            driver="virtio-pci",
            ioctl_fn=_make_fake_drm_ioctl(self.GOOD_CAPS, vblank_errno=errno.EACCES),
            open_fn=lambda _p, _f: 99,
            close_fn=lambda _fd: None,
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["mode"], "error")

    def test_vsync_non_monotonic_timestamps_fail(self) -> None:
        vblanks = [(10, 50000), (10, 50000), (10, 40000), (10, 60000)]
        res = probe.probe_vsync(
            driver="amdgpu",
            samples=4,
            ioctl_fn=_make_fake_drm_ioctl(self.GOOD_CAPS, vblank_errno=None, vblank_timestamps_us=vblanks),
            open_fn=lambda _p, _f: 99,
            close_fn=lambda _fd: None,
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], "non_monotonic_or_out_of_range_vblank")

    def test_drm_caps_requires_monotonic_and_dumb_buffer(self) -> None:
        no_mono = dict(self.GOOD_CAPS)
        no_mono[probe.DRM_CAP_TIMESTAMP_MONOTONIC] = 0
        r1 = probe.probe_drm_caps(
            ioctl_fn=_make_fake_drm_ioctl(no_mono),
            open_fn=lambda _p, _f: 99,
            close_fn=lambda _fd: None,
        )
        self.assertFalse(r1["ok"])
        self.assertIn("timestamp_monotonic!=1", r1["error"])

        no_dumb = dict(self.GOOD_CAPS)
        no_dumb[probe.DRM_CAP_DUMB_BUFFER] = 0
        r2 = probe.probe_drm_caps(
            ioctl_fn=_make_fake_drm_ioctl(no_dumb),
            open_fn=lambda _p, _f: 99,
            close_fn=lambda _fd: None,
        )
        self.assertFalse(r2["ok"])
        self.assertIn("dumb_buffer!=1", r2["error"])

    def test_timer_readiness_rejects_jiffies_coarse_res_and_no_hrtimer(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-timer-") as td:
            cs_bad, cfg_ok = _write_timer_fixtures(Path(td), clocksource="jiffies", hrtimer=True)
            r1 = probe.probe_timer_readiness(
                clocksource_path=cs_bad,
                config_gz_path=cfg_ok,
                clock_getres_fn=lambda _cid: 1e-9,
            )
            self.assertFalse(r1["ok"])
            self.assertIn("clocksource=jiffies", r1["error"])

            cs_ok, cfg_no_hr = _write_timer_fixtures(Path(td), clocksource="tsc", hrtimer=False)
            r2 = probe.probe_timer_readiness(
                clocksource_path=cs_ok,
                config_gz_path=cfg_no_hr,
                clock_getres_fn=lambda _cid: 0.004,  # 4 ms > 1 ms ceiling
            )
            self.assertFalse(r2["ok"])
            self.assertIn("hrtimer=n", r2["error"])
            self.assertIn("clock_res_ns=4000000", r2["error"])

    def test_strict_60fps_detects_slow_frames_and_stalls(self) -> None:
        # 7 normal frames + 1 visible 120 ms stall
        clk, slp = _make_fake_clock([16_666_667] * 7 + [120_000_000])
        res = probe.probe_frame_pacing(
            frames=8,
            target_fps=60.0,
            strict_60fps=True,
            clock_ns_fn=clk,
            sleep_fn=slp,
        )
        self.assertFalse(res["ok"])
        self.assertGreater(res["max_ms"], 100.0)
        self.assertEqual(res["over_33ms"], 1)
        self.assertIn("max_ms=", res["error"])

        # Same trace in non-strict TCG mode records exact numbers without failing
        clk2, slp2 = _make_fake_clock([16_666_667] * 7 + [120_000_000])
        res2 = probe.probe_frame_pacing(
            frames=8,
            target_fps=60.0,
            strict_60fps=False,
            clock_ns_fn=clk2,
            sleep_fn=slp2,
        )
        self.assertTrue(res2["ok"])
        self.assertEqual(res2["over_33ms"], 1)

    def test_live_host_monotonic_pacing_and_json_cli_schema(self) -> None:
        res = probe.probe_frame_pacing(frames=4, target_fps=60.0, strict_60fps=False)
        self.assertTrue(res["ok"], msg=res)
        self.assertEqual(res["frames"], 4)
        self.assertGreater(res["fps"], 0.0)
        # Verify CLI --json exits non-zero cleanly when card does not exist, still valid JSON
        r = subprocess.run(
            [sys.executable, "-W", "error::ResourceWarning", str(SYSTEMD_DIR / "gpu_timing_probe.py"),
             "--card", "/nonexistent/dri/card0", "--frames", "3", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r.returncode, 1, msg=r.stderr)
        data = json.loads(r.stdout)
        self.assertFalse(data["ok"])
        self.assertFalse(data["drm_caps"]["ok"])
        self.assertIn("frame_pacing", data)


if __name__ == "__main__":
    loader = unittest.defaultTestLoader
    suite = unittest.TestSuite([
        loader.loadTestsFromTestCase(VirtioGpuTestHarnessTests),
        loader.loadTestsFromTestCase(GpuTimingProbeUnitTests),
    ])
    runner = unittest.TextTestRunner(verbosity=1)
    res = runner.run(suite)
    passed = res.testsRun - len(res.failures) - len(res.errors)
    failed = len(res.failures) + len(res.errors)
    print(f"test_virtio_gpu: {passed} passed, {failed} failed")
    raise SystemExit(0 if res.wasSuccessful() else 1)
