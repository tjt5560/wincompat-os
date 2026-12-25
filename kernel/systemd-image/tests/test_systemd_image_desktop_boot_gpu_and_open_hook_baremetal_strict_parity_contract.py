#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 WCOS contributors
"""Bare-metal Live USB / offline fail-closed strict-parity contract for
install-desktop.sh, systemd-boot-test.sh, virtio-gpu-test.sh, and
open-hook-guest-test.sh (host-only, zero network, zero QEMU)."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SYSTEMD_IMG = REPO / "kernel" / "systemd-image"
INSTALL_DESKTOP = SYSTEMD_IMG / "desktop" / "install-desktop.sh"
SYSTEMD_BOOT_TEST = SYSTEMD_IMG / "systemd-boot-test.sh"
VIRTIO_GPU_TEST = SYSTEMD_IMG / "virtio-gpu-test.sh"
OPEN_HOOK_TEST = SYSTEMD_IMG / "open-hook-compare" / "open-hook-guest-test.sh"

ALL_SCRIPTS = (
    INSTALL_DESKTOP,
    SYSTEMD_BOOT_TEST,
    VIRTIO_GPU_TEST,
    OPEN_HOOK_TEST,
)


def _run(
    script: Path,
    args: list[str],
    *,
    env_extra: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        ["bash", str(script), *args],
        text=True,
        capture_output=True,
        env=env,
        timeout=30,
        check=False,
    )


class TestStaticParity(unittest.TestCase):
    def test_spdx_strict_mode_and_syntax(self) -> None:
        for script in ALL_SCRIPTS:
            with self.subTest(script=script.name):
                self.assertTrue(script.is_file(), f"missing {script}")
                text = script.read_text(encoding="utf-8")
                expected_spdx = (
                    "SPDX-License-Identifier: MIT"
                    if script == OPEN_HOOK_TEST
                    else "SPDX-License-Identifier: MPL-2.0"
                )
                self.assertIn(expected_spdx, text[:300])
                self.assertIn("set -euo pipefail", text[:2000])
                for helper in (
                    "_scrub_path()",
                    "_reject_readonly_dir()",
                    "_reject_unreadable_file()",
                    "_reject_unsafe_path()",
                ):
                    self.assertIn(helper, text)
                res = subprocess.run(
                    ["bash", "-n", str(script)],
                    text=True,
                    capture_output=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, res.stderr)

    def test_bounded_reads_and_timeout_caps(self) -> None:
        boot_text = SYSTEMD_BOOT_TEST.read_text(encoding="utf-8")
        self.assertIn("head -c 16777216", boot_text)

        gpu_text = VIRTIO_GPU_TEST.read_text(encoding="utf-8")
        self.assertIn("MAX_LOG_BYTES=16777216", gpu_text)
        self.assertIn("-gt 86400", gpu_text)

        oh_text = OPEN_HOOK_TEST.read_text(encoding="utf-8")
        self.assertIn("-gt 86400", oh_text)


class TestInstallDesktopFailClosed(unittest.TestCase):
    def test_readonly_rootfs_refused_with_zero_residue(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ro_root = Path(td) / "rootfs_ro"
            ro_root.mkdir()
            os.chmod(ro_root, 0o555)
            try:
                res = _run(INSTALL_DESKTOP, [str(ro_root)])
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn("read-only", res.stderr.lower())
                self.assertEqual(list(ro_root.iterdir()), [])
            finally:
                os.chmod(ro_root, 0o755)

    def test_unreadable_shell_and_explorer_bins_refused(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "rootfs"
            root.mkdir()
            secret_bin = Path(td) / "wcos-shell"
            secret_bin.write_bytes(b"\x7fELF")
            os.chmod(secret_bin, 0o000)
            try:
                res = _run(
                    INSTALL_DESKTOP,
                    [str(root)],
                    env_extra={"WCOS_SHELL_BIN": str(secret_bin)},
                )
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn("unreadable", res.stderr.lower())

                res2 = _run(
                    INSTALL_DESKTOP,
                    [str(root)],
                    env_extra={"WCOS_EXPLORER_BIN": str(secret_bin)},
                )
                self.assertEqual(res2.returncode, 2, res2.stderr)
                self.assertIn("unreadable", res2.stderr.lower())
            finally:
                os.chmod(secret_bin, 0o600)

    def test_symlink_fifo_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            real_dir = Path(td) / "real"
            real_dir.mkdir()
            link_dir = Path(td) / "link"
            link_dir.symlink_to(real_dir)
            fifo_path = Path(td) / "fifo"
            os.mkfifo(fifo_path)

            res_link = _run(INSTALL_DESKTOP, [str(link_dir)])
            self.assertEqual(res_link.returncode, 2, res_link.stderr)

            res_fifo = _run(INSTALL_DESKTOP, [str(fifo_path)])
            self.assertEqual(res_fifo.returncode, 2, res_fifo.stderr)

            res_pii = _run(INSTALL_DESKTOP, ["/home/alice_secret/../rootfs"])
            self.assertEqual(res_pii.returncode, 2, res_pii.stderr)
            self.assertNotIn("alice_secret", res_pii.stderr)
            self.assertIn("/<user-dir>", res_pii.stderr)


class TestSystemdBootTestFailClosed(unittest.TestCase):
    def test_readonly_work_and_log_parent_refused_with_zero_residue(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ro_work = Path(td) / "work_ro"
            ro_work.mkdir()
            rw_log_dir = Path(td) / "logs_rw"
            rw_log_dir.mkdir()
            os.chmod(ro_work, 0o555)
            try:
                res = _run(
                    SYSTEMD_BOOT_TEST,
                    [],
                    env_extra={
                        "WORK": str(ro_work),
                        "QEMU_LOG": str(rw_log_dir / "boot.log"),
                    },
                )
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn("read-only", res.stderr.lower())
                self.assertEqual(list(ro_work.iterdir()), [])
                self.assertEqual(list(rw_log_dir.iterdir()), [])
            finally:
                os.chmod(ro_work, 0o755)

            ro_log_dir = Path(td) / "logs_ro"
            ro_log_dir.mkdir()
            os.chmod(ro_log_dir, 0o555)
            try:
                res2 = _run(
                    SYSTEMD_BOOT_TEST,
                    [],
                    env_extra={
                        "WORK": str(ro_work),
                        "QEMU_LOG": str(ro_log_dir / "boot.log"),
                    },
                )
                self.assertEqual(res2.returncode, 2, res2.stderr)
                self.assertIn("read-only", res2.stderr.lower())
                self.assertEqual(list(ro_log_dir.iterdir()), [])
            finally:
                os.chmod(ro_log_dir, 0o755)

    def test_symlink_fifo_smp_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "real.log"
            target.write_text("", encoding="utf-8")
            link = Path(td) / "link.log"
            link.symlink_to(target)
            fifo = Path(td) / "fifo.log"
            os.mkfifo(fifo)

            for bad_log in (link, fifo):
                res = _run(
                    SYSTEMD_BOOT_TEST,
                    [],
                    env_extra={"WORK": td, "QEMU_LOG": str(bad_log)},
                )
                self.assertEqual(res.returncode, 2, res.stderr)

            res_smp = _run(
                SYSTEMD_BOOT_TEST,
                [],
                env_extra={"WORK": td, "QEMU_SMP": "999"},
            )
            self.assertEqual(res_smp.returncode, 2, res_smp.stderr)

            res_pii = _run(
                SYSTEMD_BOOT_TEST,
                [],
                env_extra={"QEMU_LOG": "/home/bob_secret/../boot.log"},
            )
            self.assertEqual(res_pii.returncode, 2, res_pii.stderr)
            self.assertNotIn("bob_secret", res_pii.stderr)
            self.assertIn("/<user-dir>", res_pii.stderr)


class TestVirtioGpuTestFailClosed(unittest.TestCase):
    def test_readonly_log_dir_and_unreadable_inputs_refused(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ro_dir = Path(td) / "logs_ro"
            ro_dir.mkdir()
            os.chmod(ro_dir, 0o555)
            try:
                res = _run(VIRTIO_GPU_TEST, ["--log-dir", str(ro_dir)])
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn("read-only", res.stderr.lower())
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o755)

            unreadable_log = Path(td) / "serial.log"
            unreadable_log.write_text("WCOS-SYSTEMD-OK\n", encoding="utf-8")
            os.chmod(unreadable_log, 0o000)
            try:
                res2 = _run(VIRTIO_GPU_TEST, ["--check-logs", str(unreadable_log)])
                self.assertEqual(res2.returncode, 2, res2.stderr)
                self.assertIn("unreadable", res2.stderr.lower())

                res3 = _run(VIRTIO_GPU_TEST, ["--image", str(unreadable_log)])
                self.assertEqual(res3.returncode, 2, res3.stderr)
                self.assertIn("unreadable", res3.stderr.lower())
            finally:
                os.chmod(unreadable_log, 0o600)

    def test_timeout_cap_missing_image_skip_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            res_to = _run(VIRTIO_GPU_TEST, ["--timeout", "99999"])
            self.assertEqual(res_to.returncode, 2, res_to.stderr)
            self.assertIn("86400", res_to.stderr)

            missing = Path(td) / "nonexistent.img"
            res_skip = _run(VIRTIO_GPU_TEST, ["--image", str(missing)])
            self.assertEqual(res_skip.returncode, 77, res_skip.stderr)

            res_pii = _run(
                VIRTIO_GPU_TEST,
                ["--check-logs", "/home/carol_secret/../serial.log"],
            )
            self.assertEqual(res_pii.returncode, 2, res_pii.stderr)
            self.assertNotIn("carol_secret", res_pii.stderr)
            self.assertIn("/<user-dir>", res_pii.stderr)

    def test_check_logs_pass_and_readonly_tmpdir_refused(self) -> None:
        good_log = "\n".join(
            [
                "WCOS-EXTRA: started wcos-graphics-probe.service",
                "WCOS-GRAPHICS: drm_card=/dev/dri/card0 major=226 PASS",
                "WCOS-GRAPHICS: drm_driver=virtio_gpu",
                "WCOS-GRAPHICS: drm_connector=card0-Virtual-1 status=connected modes=1 first_mode=1280x800 PASS",
                "WCOS-GRAPHICS: evdev_nodes=2 virtio_input=2 PASS",
                "WCOS-GRAPHICS: kconfig drm=y virtio_gpu=y virtio_gpu_kms=y evdev=y virtio_input=y PASS",
                "WCOS-GRAPHICS: drm_caps timestamp_monotonic=1 dumb_buffer=1 cursor=64x64 PASS",
                "WCOS-GRAPHICS: vsync mode=software_paced driver=virtio_gpu hw_vblank=no PASS",
                "WCOS-GRAPHICS: timer clock_res_ns=1 clocksource=kvm-clock hrtimer=y PASS",
                "WCOS-GRAPHICS: frame_pacing frames=60 target_fps=60.0 fps=60.0 median_ms=16.6 p95_ms=16.8 max_ms=17.0 strict=yes PASS",
                "WCOS-GRAPHICS: timing_verdict=PASS",
                "WCOS-GRAPHICS: verdict=PASS",
                "WCOS-SELFTEST: multi-user.target=active",
                "WCOS-SELFTEST: failed-units=[]",
                "WCOS-SYSTEMD-OK",
                "reboot: Power down",
            ]
        ) + "\n"
        with tempfile.TemporaryDirectory() as td:
            log_file = Path(td) / "good.log"
            log_file.write_text(good_log, encoding="utf-8")

            res_ok = _run(VIRTIO_GPU_TEST, ["--check-logs", str(log_file)])
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
            self.assertIn("16 passed, 0 failed", res_ok.stdout)

            ro_tmp = Path(td) / "tmp_ro"
            ro_tmp.mkdir()
            os.chmod(ro_tmp, 0o555)
            try:
                res_ro = _run(
                    VIRTIO_GPU_TEST,
                    ["--check-logs", str(log_file)],
                    env_extra={"TMPDIR": str(ro_tmp)},
                )
                self.assertEqual(res_ro.returncode, 2, res_ro.stderr)
                self.assertIn("read-only", res_ro.stderr.lower())
                self.assertEqual(list(ro_tmp.iterdir()), [])
            finally:
                os.chmod(ro_tmp, 0o755)


class TestOpenHookGuestTestFailClosed(unittest.TestCase):
    def test_readonly_outdir_and_unreadable_image_refused(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            img = Path(td) / "disk.img"
            img.write_bytes(b"fake-img")
            ro_out = Path(td) / "out_ro"
            ro_out.mkdir()
            os.chmod(ro_out, 0o555)
            try:
                res = _run(OPEN_HOOK_TEST, [str(img), str(ro_out)])
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn("read-only", res.stderr.lower())
                self.assertEqual(list(ro_out.iterdir()), [])
            finally:
                os.chmod(ro_out, 0o755)

            os.chmod(img, 0o000)
            rw_out = Path(td) / "out_rw"
            try:
                res2 = _run(OPEN_HOOK_TEST, [str(img), str(rw_out)])
                self.assertEqual(res2.returncode, 2, res2.stderr)
                self.assertIn("unreadable", res2.stderr.lower())
                self.assertFalse(rw_out.exists())
            finally:
                os.chmod(img, 0o600)

    def test_symlink_fifo_timeout_cap_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            img = Path(td) / "disk.img"
            img.write_bytes(b"fake-img")
            link_img = Path(td) / "link.img"
            link_img.symlink_to(img)
            fifo_img = Path(td) / "fifo.img"
            os.mkfifo(fifo_img)
            out_dir = Path(td) / "out"

            for bad in (link_img, fifo_img):
                res = _run(OPEN_HOOK_TEST, [str(bad), str(out_dir)])
                self.assertEqual(res.returncode, 2, res.stderr)

            res_to = _run(
                OPEN_HOOK_TEST,
                [str(img), str(out_dir)],
                env_extra={"QEMU_TIMEOUT": "99999"},
            )
            self.assertEqual(res_to.returncode, 2, res_to.stderr)
            self.assertIn("86400", res_to.stderr)

            res_pii = _run(
                OPEN_HOOK_TEST,
                ["/home/dave_secret/../disk.img", str(out_dir)],
            )
            self.assertEqual(res_pii.returncode, 2, res_pii.stderr)
            self.assertNotIn("dave_secret", res_pii.stderr)
            self.assertIn("/<user-dir>", res_pii.stderr)


if __name__ == "__main__":
    unittest.main()
