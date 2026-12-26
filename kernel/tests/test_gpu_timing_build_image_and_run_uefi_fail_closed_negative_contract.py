#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract test for:
  - kernel/systemd-image/gpu_timing_probe.py
  - kernel/systemd-image/build-image.sh
  - kernel/systemd-image/run-uefi-qemu.sh
"""

from __future__ import annotations

import errno
import importlib.util
import os
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
GPU_PROBE = REPO_ROOT / "kernel" / "systemd-image" / "gpu_timing_probe.py"
BUILD_IMAGE = REPO_ROOT / "kernel" / "systemd-image" / "build-image.sh"
RUN_UEFI = REPO_ROOT / "kernel" / "systemd-image" / "run-uefi-qemu.sh"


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


def _run_py(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        env=_clean_env(),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def _run_sh(script: Path, *args: str, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(script), *args],
        env=_clean_env(env_extra),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def _load_gpu_probe():
    spec = importlib.util.spec_from_file_location("wcos_gpu_timing_probe_test", GPU_PROBE)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestGpuTimingBuildImageAndRunUefiContract(unittest.TestCase):
    def setUp(self) -> None:
        self.assertNotEqual(os.geteuid(), 0, "Contract test must run non-root")

    def test_gpu_timing_probe_fail_closed_and_positive_fixture(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-gpu-probe-neg-") as td:
            root = Path(td)
            plain = root / "plain.txt"
            plain.write_text("x", encoding="utf-8")
            sym = root / "sym_card"
            sym.symlink_to(plain)
            sub = root / "sub"
            sub.mkdir()
            sym_sub = root / "sym_sub"
            sym_sub.symlink_to(sub)
            fifo = root / "card.fifo"
            os.mkfifo(fifo)

            # CLI negative cases (all rc=2)
            self.assertEqual(_run_py(GPU_PROBE, "--bogus").returncode, 2)
            self.assertEqual(_run_py(GPU_PROBE, "--card", "   ").returncode, 2)
            self.assertEqual(_run_py(GPU_PROBE, "--card", "bad\ncard").returncode, 2)
            self.assertEqual(_run_py(GPU_PROBE, "--card", str(root) + "/../etc/hosts").returncode, 2)
            self.assertEqual(_run_py(GPU_PROBE, "--card", str(sym)).returncode, 2)
            self.assertEqual(_run_py(GPU_PROBE, "--card", str(sym_sub / "card0")).returncode, 2)
            self.assertEqual(_run_py(GPU_PROBE, "--card", str(plain / "card0")).returncode, 2)
            self.assertEqual(_run_py(GPU_PROBE, "--card", str(fifo)).returncode, 2)
            self.assertEqual(_run_py(GPU_PROBE, "--card", str(root / "missing"), "--driver", "bad\ndrv").returncode, 2)
            self.assertEqual(_run_py(GPU_PROBE, "--card", str(root / "missing"), "--frames", "-1").returncode, 2)
            self.assertEqual(_run_py(GPU_PROBE, "--card", str(root / "missing"), "--frames", "999999").returncode, 2)
            self.assertEqual(_run_py(GPU_PROBE, "--card", str(root / "missing"), "--target-fps", "nan").returncode, 2)
            self.assertEqual(_run_py(GPU_PROBE, "--card", str(root / "missing"), "--target-fps", "inf").returncode, 2)
            self.assertEqual(_run_py(GPU_PROBE, "--card", str(root / "missing"), "--target-fps", "0").returncode, 2)
            self.assertEqual(_run_py(GPU_PROBE, "--card", str(root / "missing"), "--target-fps", "99999").returncode, 2)

            # Module-level hardening & injected positive fixture
            mod = _load_gpu_probe()
            self.assertIn("[REDACTED]", mod._redact_user_path("/home/" + "alice/secret"))
            self.assertIn("/<user-dir>", mod._redact_user_path("/root/secret"))
            with self.assertRaises(ValueError) as cm:
                mod._validate_no_traversal_or_symlink("/home/" + "alice/../evil", "card_path")
            self.assertNotIn("alice", str(cm.exception))

            for bad_samples in (True, -1, 999999):
                with self.assertRaises(ValueError):
                    mod.probe_vsync(card_path=str(root / "missing"), samples=bad_samples)

            # Positive injected-fixture probe
            cs = root / "current_clocksource"
            cs.write_text("tsc\n", encoding="utf-8")
            import gzip
            cfg_gz = root / "config.gz"
            with gzip.open(cfg_gz, "wt", encoding="utf-8") as fh:
                fh.write("CONFIG_HIGH_RES_TIMERS=y\n")
            now_ns = [1_000_000_000]

            def fake_clock_ns() -> int:
                return now_ns[0]

            def fake_sleep(sec: float) -> None:
                now_ns[0] += int(round(sec * 1e9))

            def fake_ioctl(_fd: int, req: int, buf: bytearray, _mut: bool = True) -> int:
                if req == mod.DRM_IOCTL_GET_CAP:
                    cap_id, _ = struct.unpack("=QQ", buf)
                    buf[:] = struct.pack("=QQ", cap_id, 1)
                    return 0
                if req == mod.DRM_IOCTL_WAIT_VBLANK:
                    raise OSError(errno.EOPNOTSUPP, "no hw vblank")
                raise OSError(errno.EINVAL, "unexpected")

            rep = mod.run_probe(
                card_path=str(root / "virtual_card0"),
                driver="virtio_gpu",
                frames=4,
                target_fps=60.0,
                strict_60fps=True,
                clocksource_path=str(cs),
                config_gz_path=str(cfg_gz),
                ioctl_fn=fake_ioctl,
                open_fn=lambda _p, _f: 99,
                close_fn=lambda _fd: None,
                clock_getres_fn=lambda _c: 1e-9,
                clock_ns_fn=fake_clock_ns,
                sleep_fn=fake_sleep,
            )
            self.assertTrue(rep["ok"], rep)

    def test_build_image_fail_closed_and_stage_hw_report_positive(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-bimg-neg-") as td:
            root = Path(td)
            plain = root / "plain.txt"
            plain.write_text("x", encoding="utf-8")
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(root)
            fifo = root / "out.fifo"
            os.mkfifo(fifo)

            self.assertEqual(_run_sh(BUILD_IMAGE, "--help").returncode, 0)
            self.assertEqual(_run_sh(BUILD_IMAGE, "--bogus").returncode, 2)
            self.assertEqual(_run_sh(BUILD_IMAGE, "--with-gpu-sysext").returncode, 2)
            self.assertEqual(_run_sh(BUILD_IMAGE, "--stage-hw-report-only").returncode, 2)
            self.assertEqual(_run_sh(BUILD_IMAGE, "--gpu-sysext-abi-sha256", "not-hex").returncode, 2)
            self.assertEqual(_run_sh(BUILD_IMAGE, "--gpu-sysext-krelease", "   ").returncode, 2)
            self.assertEqual(_run_sh(BUILD_IMAGE, "--gpu-sysext-krelease", "7.3\nbad").returncode, 2)
            self.assertEqual(_run_sh(BUILD_IMAGE, "--gpu-sysext-krelease", "../evil").returncode, 2)
            self.assertEqual(_run_sh(BUILD_IMAGE, "--gpu-sysext-krelease", "7.3/9").returncode, 2)
            self.assertEqual(_run_sh(BUILD_IMAGE, "--stage-hw-report-only", str(root) + "/../evil").returncode, 2)
            self.assertEqual(_run_sh(BUILD_IMAGE, "--stage-hw-report-only", "/proc/self").returncode, 2)
            self.assertEqual(_run_sh(BUILD_IMAGE, "--stage-hw-report-only", str(sym_dir)).returncode, 2)
            self.assertEqual(_run_sh(BUILD_IMAGE, "--stage-hw-report-only", str(plain / "sub")).returncode, 2)
            self.assertEqual(_run_sh(BUILD_IMAGE, "--stage-hw-report-only", str(fifo)).returncode, 2)
            self.assertEqual(_run_sh(BUILD_IMAGE, "--dry-run", env_extra={"IMG_OUT": str(plain / "img")}).returncode, 2)

            # Invalid env combinations fail closed (rc=1)
            self.assertEqual(_run_sh(BUILD_IMAGE, "--dry-run", env_extra={"AB_TEST": "bogus"}).returncode, 1)
            self.assertEqual(_run_sh(BUILD_IMAGE, "--dry-run", env_extra={"WCOS_WINE": "2"}).returncode, 1)
            self.assertEqual(
                _run_sh(BUILD_IMAGE, "--dry-run", env_extra={"WCOS_DESKTOP": "1", "WCOS_WINE": "0"}).returncode,
                1,
            )

            # Positive zero-sudo offline staging helper
            stage_root = root / "stage_hw"
            stage_root.mkdir()
            ok = _run_sh(BUILD_IMAGE, "--stage-hw-report-only", str(stage_root))
            self.assertEqual(ok.returncode, 0, ok.stderr)
            wrapper = stage_root / "usr" / "bin" / "wcos-hw-report"
            self.assertTrue(wrapper.is_file())
            self.assertEqual(stat.S_IMODE(wrapper.stat().st_mode) & 0o111, 0o111)

    def test_run_uefi_qemu_fail_closed_negative_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-uefi-neg-") as td:
            root = Path(td)
            img = root / "dummy.img"
            img.write_bytes(b"\x00" * 512)
            plain = root / "plain.txt"
            plain.write_text("x", encoding="utf-8")
            sym_img = root / "sym.img"
            sym_img.symlink_to(img)
            fifo_img = root / "fifo.img"
            os.mkfifo(fifo_img)
            log_dir = root / "log_dir"
            log_dir.mkdir()
            ro_dir = root / "ro_dir"
            ro_dir.mkdir()
            ro_dir.chmod(0o500)
            unreadable = root / "no_read.img"
            unreadable.write_bytes(b"\x00" * 64)
            unreadable.chmod(0o000)

            try:
                self.assertEqual(_run_sh(RUN_UEFI, "--help").returncode, 0)
                self.assertEqual(_run_sh(RUN_UEFI, "--bogus").returncode, 2)
                self.assertEqual(_run_sh(RUN_UEFI, str(img), str(plain)).returncode, 2)
                self.assertEqual(_run_sh(RUN_UEFI, "--extra-units").returncode, 2)
                self.assertEqual(_run_sh(RUN_UEFI, "--extra-units", str(plain), str(img)).returncode, 2)
                self.assertEqual(_run_sh(RUN_UEFI, "--extra-units", str(plain / "sub"), str(img)).returncode, 2)

                # Invalid env vars all fail closed with rc=2
                for bad_env in (
                    {"QEMU_ACCEL": "bogus"},
                    {"QEMU_SMP": "0"},
                    {"QEMU_SMP": "256"},
                    {"QEMU_TIMEOUT": "0"},
                    {"QEMU_MEM": "0G"},
                    {"QEMU_STALL_SECS": "-1"},
                    {"QEMU_STALL_MAX": "0"},
                    {"QEMU_REBOOT": "2"},
                ):
                    self.assertEqual(_run_sh(RUN_UEFI, str(img), env_extra=bad_env).returncode, 2, bad_env)

                # Unsafe/bad image targets
                self.assertEqual(_run_sh(RUN_UEFI, str(sym_img)).returncode, 2)
                self.assertEqual(_run_sh(RUN_UEFI, str(root)).returncode, 2)
                self.assertEqual(_run_sh(RUN_UEFI, str(fifo_img)).returncode, 2)
                self.assertEqual(_run_sh(RUN_UEFI, str(plain / "disk.img")).returncode, 2)
                self.assertEqual(_run_sh(RUN_UEFI, str(unreadable)).returncode, 2)
                self.assertEqual(_run_sh(RUN_UEFI, str(root / "missing.img")).returncode, 1)

                # Unsafe/bad QEMU_LOG targets
                self.assertEqual(_run_sh(RUN_UEFI, str(img), env_extra={"QEMU_LOG": str(log_dir)}).returncode, 2)
                self.assertEqual(_run_sh(RUN_UEFI, str(img), env_extra={"QEMU_LOG": str(ro_dir / "s.log")}).returncode, 2)
                self.assertEqual(_run_sh(RUN_UEFI, str(img), env_extra={"QEMU_LOG": str(plain / "s.log")}).returncode, 2)
            finally:
                ro_dir.chmod(0o700)
                unreadable.chmod(0o600)


if __name__ == "__main__":
    unittest.main()
