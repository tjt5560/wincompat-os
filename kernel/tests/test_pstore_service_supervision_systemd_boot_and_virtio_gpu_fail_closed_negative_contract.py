#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract test for:
  - kernel/systemd-image/pstore-test.sh
  - kernel/systemd-image/service-supervision-test.sh
  - kernel/systemd-image/systemd-boot-test.sh
  - kernel/systemd-image/virtio-gpu-test.sh
"""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
PSTORE = REPO_ROOT / "kernel" / "systemd-image" / "pstore-test.sh"
SUPERVISION = REPO_ROOT / "kernel" / "systemd-image" / "service-supervision-test.sh"
SYSTEMD_BOOT = REPO_ROOT / "kernel" / "systemd-image" / "systemd-boot-test.sh"
VIRTIO_GPU = REPO_ROOT / "kernel" / "systemd-image" / "virtio-gpu-test.sh"


def _clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C",
        "LANG": "C",
    }
    if extra:
        env.update(extra)
    return env


def _run_sh(
    script: Path, *args: str, env_extra: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(script), *args],
        env=_clean_env(env_extra),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


class TestPstoreSupervisionSystemdBootAndVirtioGpuContract(unittest.TestCase):
    def setUp(self) -> None:
        self.assertNotEqual(os.geteuid(), 0, "Contract test must run non-root")

    def test_pstore_and_systemd_boot_fail_closed_and_scrubbed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-ps-sb-neg-") as td:
            root = Path(td)
            plain = root / "plain.txt"
            plain.write_text("x", encoding="utf-8")
            sym = root / "sym.log"
            sym.symlink_to(plain)
            fifo = root / "log.fifo"
            os.mkfifo(fifo)
            ro_dir = root / "ro_dir"
            ro_dir.mkdir()
            ro_dir.chmod(0o500)
            work_ok = root / "work_ok"
            work_ok.mkdir()

            try:
                # pstore-test.sh
                self.assertEqual(_run_sh(PSTORE, "--help").returncode, 0)
                self.assertEqual(_run_sh(PSTORE, "--bogus").returncode, 2)
                for bad_env in (
                    {"WORK": str(work_ok), "QEMU_LOG": ""},
                    {"WORK": str(work_ok), "QEMU_LOG": str(sym)},
                    {"WORK": str(work_ok), "QEMU_LOG": str(fifo)},
                    {"WORK": str(work_ok), "QEMU_LOG": str(root)},
                    {"WORK": str(work_ok), "QEMU_LOG": str(plain / "p.log")},
                    {"WORK": str(work_ok), "QEMU_LOG": "/proc/self/cmdline"},
                    {"WORK": str(work_ok), "QEMU_LOG": str(ro_dir / "p.log")},
                    {"WORK": str(plain), "QEMU_LOG": str(work_ok / "p.log")},
                    {"WORK": str(ro_dir), "QEMU_LOG": str(work_ok / "p.log")},
                ):
                    self.assertEqual(_run_sh(PSTORE, env_extra=bad_env).returncode, 2, bad_env)
                ps_scrub = _run_sh(
                    PSTORE,
                    env_extra={"WORK": str(work_ok), "QEMU_LOG": "/home/" + "alice/../evil.log"},
                )
                self.assertEqual(ps_scrub.returncode, 2)
                self.assertNotIn("alice", ps_scrub.stderr)

                # systemd-boot-test.sh
                self.assertEqual(_run_sh(SYSTEMD_BOOT, "--help").returncode, 0)
                self.assertEqual(_run_sh(SYSTEMD_BOOT, "--bogus").returncode, 2)
                self.assertEqual(_run_sh(SYSTEMD_BOOT, "--extra-units").returncode, 2)
                self.assertEqual(_run_sh(SYSTEMD_BOOT, "--extra-units", str(plain)).returncode, 2)
                self.assertEqual(_run_sh(SYSTEMD_BOOT, "--extra-units", str(sym)).returncode, 2)
                self.assertEqual(_run_sh(SYSTEMD_BOOT, "--extra-units", str(plain / "units")).returncode, 2)
                for bad_env in (
                    {"WORK": str(work_ok), "QEMU_SMP": "0"},
                    {"WORK": str(work_ok), "QEMU_SMP": "256"},
                    {"WORK": str(work_ok), "QEMU_LOG": ""},
                    {"WORK": str(work_ok), "QEMU_LOG": str(sym)},
                    {"WORK": str(work_ok), "QEMU_LOG": str(fifo)},
                    {"WORK": str(work_ok), "QEMU_LOG": str(root)},
                    {"WORK": str(work_ok), "QEMU_LOG": str(plain / "s.log")},
                    {"WORK": str(work_ok), "QEMU_LOG": str(ro_dir / "s.log")},
                    {"WORK": str(plain), "QEMU_LOG": str(work_ok / "s.log")},
                    {"WORK": str(ro_dir), "QEMU_LOG": str(work_ok / "s.log")},
                ):
                    self.assertEqual(_run_sh(SYSTEMD_BOOT, env_extra=bad_env).returncode, 2, bad_env)
                sb_scrub = _run_sh(
                    SYSTEMD_BOOT,
                    env_extra={"WORK": str(work_ok), "QEMU_LOG": "/home/" + "alice/../evil.log"},
                )
                self.assertEqual(sb_scrub.returncode, 2)
                self.assertNotIn("alice", sb_scrub.stderr)
            finally:
                ro_dir.chmod(0o700)

    def test_service_supervision_fail_closed_and_check_logs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-sup-neg-") as td:
            root = Path(td)
            plain = root / "plain.txt"
            plain.write_text("x", encoding="utf-8")
            sym = root / "sym.log"
            sym.symlink_to(plain)
            fifo = root / "s.fifo"
            os.mkfifo(fifo)
            ro_dir = root / "ro_logs"
            ro_dir.mkdir()
            ro_dir.chmod(0o500)
            no_read = root / "no_read.log"
            no_read.write_text("x", encoding="utf-8")
            no_read.chmod(0o000)

            good_log = root / "good.log"
            good_log.write_text(
                "WCOS-EXTRA: started wcos-secd-broker.service\n"
                "WCOS-SECD-BROKER: ready pid=42\n"
                "WCOS-SUPERVISION: kill1 restart_ms=300 PASS\n"
                "WCOS-SUPERVISION: kill2 restart_ms=350 PASS\n"
                "WCOS-SUPERVISION: watchdog total_ms=3500 watchdog_log=yes PASS\n"
                "WCOS-SUPERVISION: verdict=PASS service=wcos-secd-broker.service\n"
                "WCOS-SELFTEST: multi-user.target=active\n"
                "WCOS-SELFTEST: failed-units=[]\n"
                "WCOS-SELFTEST: boot-assessment entry=a boot-complete=active bless=good\n"
                "WCOS-SELFTEST: phase1-slot3 firewall=active policy=ok bless=good\n"
                "WCOS-SYSTEMD-OK\n"
                "reboot: Power down\n",
                encoding="utf-8",
            )
            bad_log = root / "bad.log"
            bad_log.write_text(
                good_log.read_text(encoding="utf-8") + "WCOS-SUPERVISION: kill2 FAIL\n",
                encoding="utf-8",
            )

            try:
                self.assertEqual(_run_sh(SUPERVISION, "--help").returncode, 0)
                self.assertEqual(_run_sh(SUPERVISION, "--bogus").returncode, 2)
                self.assertEqual(_run_sh(SUPERVISION, "--accel", "bogus").returncode, 2)
                self.assertEqual(_run_sh(SUPERVISION, "--mem", "0G").returncode, 2)
                self.assertEqual(_run_sh(SUPERVISION, "--smp", "0").returncode, 2)
                self.assertEqual(_run_sh(SUPERVISION, "--timeout", "0").returncode, 2)
                self.assertEqual(_run_sh(SUPERVISION, "--limit-ms", "0").returncode, 2)
                self.assertEqual(_run_sh(SUPERVISION, "--watchdog-sec", "0").returncode, 2)
                self.assertEqual(_run_sh(SUPERVISION, "--log-dir", str(plain), "--check-logs", str(good_log)).returncode, 2)
                self.assertEqual(_run_sh(SUPERVISION, "--log-dir", str(ro_dir), "--check-logs", str(good_log)).returncode, 2)
                self.assertEqual(_run_sh(SUPERVISION, "--log-dir", str(plain / "sub")).returncode, 2)
                self.assertEqual(_run_sh(SUPERVISION, "--image", str(plain / "disk.img")).returncode, 2)
                self.assertEqual(
                    _run_sh(SUPERVISION, "--check-logs", str(good_log), env_extra={"SUPERVISION_FAIL_DIR": str(plain)}).returncode,
                    2,
                )
                self.assertEqual(_run_sh(SUPERVISION, "--check-logs", str(sym)).returncode, 2)
                self.assertEqual(_run_sh(SUPERVISION, "--check-logs", str(fifo)).returncode, 2)
                self.assertEqual(_run_sh(SUPERVISION, "--check-logs", str(root)).returncode, 2)
                self.assertEqual(_run_sh(SUPERVISION, "--check-logs", str(no_read)).returncode, 2)
                self.assertEqual(_run_sh(SUPERVISION, "--check-logs", str(plain / "g.log")).returncode, 2)
                self.assertEqual(_run_sh(SUPERVISION, "--check-logs", "/proc/self/cmdline").returncode, 2)

                skip_scrub = _run_sh(SUPERVISION, "--image", "/home/" + "alice/missing.img")
                self.assertEqual(skip_scrub.returncode, 77)
                self.assertNotIn("alice", skip_scrub.stdout + skip_scrub.stderr)

                ok = _run_sh(SUPERVISION, "--check-logs", str(good_log))
                self.assertEqual(ok.returncode, 0, ok.stderr)
                self.assertEqual(_run_sh(SUPERVISION, "--check-logs", str(bad_log)).returncode, 1)
            finally:
                ro_dir.chmod(0o700)
                no_read.chmod(0o600)

    def test_virtio_gpu_fail_closed_and_check_logs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-vgpu-neg-") as td:
            root = Path(td)
            plain = root / "plain.txt"
            plain.write_text("x", encoding="utf-8")
            sym = root / "sym.log"
            sym.symlink_to(plain)
            fifo = root / "g.fifo"
            os.mkfifo(fifo)
            ro_dir = root / "ro_logs"
            ro_dir.mkdir()
            ro_dir.chmod(0o500)
            no_read = root / "no_read.log"
            no_read.write_text("x", encoding="utf-8")
            no_read.chmod(0o000)

            good_log = root / "gpu_good.log"
            good_log.write_text(
                "WCOS-EXTRA: started wcos-graphics-probe.service\n"
                "WCOS-GRAPHICS: drm_card=/dev/dri/card0 major=226 PASS\n"
                "WCOS-GRAPHICS: drm_driver=virtio_gpu\n"
                "WCOS-GRAPHICS: drm_connector=card0-Virtual-1 status=connected modes=5 first_mode=1280x800 PASS\n"
                "WCOS-GRAPHICS: evdev_nodes=3 virtio_input=2 PASS\n"
                "WCOS-GRAPHICS: kconfig drm=y virtio_gpu=y virtio_gpu_kms=y evdev=y virtio_input=y PASS\n"
                "WCOS-GRAPHICS: drm_caps timestamp_monotonic=1 dumb_buffer=1 prime=1 PASS\n"
                "WCOS-GRAPHICS: vsync mode=software_paced driver=virtio_gpu hw_vblank=no PASS\n"
                "WCOS-GRAPHICS: timer clock_res_ns=1 clocksource=tsc hrtimer=y PASS\n"
                "WCOS-GRAPHICS: frame_pacing frames=12 target_fps=60.0 fps=60.0 median_ms=16.6 p95_ms=16.9 max_ms=17.2 strict=yes PASS\n"
                "WCOS-GRAPHICS: timing_verdict=PASS\n"
                "WCOS-GRAPHICS: verdict=PASS\n"
                "WCOS-SELFTEST: multi-user.target=active\n"
                "WCOS-SELFTEST: failed-units=[]\n"
                "WCOS-SYSTEMD-OK\n"
                "reboot: Power down\n",
                encoding="utf-8",
            )
            bad_log = root / "gpu_bad.log"
            bad_log.write_text("WCOS-GRAPHICS: verdict=FAIL\n", encoding="utf-8")

            try:
                self.assertEqual(_run_sh(VIRTIO_GPU, "--help").returncode, 0)
                self.assertEqual(_run_sh(VIRTIO_GPU, "--bogus").returncode, 2)
                self.assertEqual(_run_sh(VIRTIO_GPU, "--accel", "bogus").returncode, 2)
                self.assertEqual(_run_sh(VIRTIO_GPU, "--mem", "0M").returncode, 2)
                self.assertEqual(_run_sh(VIRTIO_GPU, "--smp", "0").returncode, 2)
                self.assertEqual(_run_sh(VIRTIO_GPU, "--timeout", "0").returncode, 2)
                self.assertEqual(_run_sh(VIRTIO_GPU, "--log-dir", str(plain), "--check-logs", str(good_log)).returncode, 2)
                self.assertEqual(_run_sh(VIRTIO_GPU, "--log-dir", str(ro_dir), "--check-logs", str(good_log)).returncode, 2)
                self.assertEqual(_run_sh(VIRTIO_GPU, "--log-dir", str(plain / "sub")).returncode, 2)
                self.assertEqual(_run_sh(VIRTIO_GPU, "--image", str(plain / "disk.img")).returncode, 2)
                self.assertEqual(
                    _run_sh(VIRTIO_GPU, "--check-logs", str(good_log), env_extra={"GRAPHICS_FAIL_DIR": str(plain)}).returncode,
                    2,
                )
                self.assertEqual(_run_sh(VIRTIO_GPU, "--check-logs", str(sym)).returncode, 2)
                self.assertEqual(_run_sh(VIRTIO_GPU, "--check-logs", str(fifo)).returncode, 2)
                self.assertEqual(_run_sh(VIRTIO_GPU, "--check-logs", str(root)).returncode, 2)
                self.assertEqual(_run_sh(VIRTIO_GPU, "--check-logs", str(no_read)).returncode, 2)
                self.assertEqual(_run_sh(VIRTIO_GPU, "--check-logs", str(plain / "g.log")).returncode, 2)
                self.assertEqual(_run_sh(VIRTIO_GPU, "--check-logs", "/proc/self/cmdline").returncode, 2)

                skip_scrub = _run_sh(VIRTIO_GPU, "--image", "/home/" + "alice/missing.img")
                self.assertEqual(skip_scrub.returncode, 77)
                self.assertNotIn("alice", skip_scrub.stdout + skip_scrub.stderr)

                ok = _run_sh(VIRTIO_GPU, "--check-logs", str(good_log), env_extra={"TMPDIR": str(root)})
                self.assertEqual(ok.returncode, 0, ok.stderr)
                self.assertEqual(_run_sh(VIRTIO_GPU, "--check-logs", str(bad_log), env_extra={"TMPDIR": str(root)}).returncode, 1)
            finally:
                ro_dir.chmod(0o700)
                no_read.chmod(0o600)


if __name__ == "__main__":
    unittest.main()
