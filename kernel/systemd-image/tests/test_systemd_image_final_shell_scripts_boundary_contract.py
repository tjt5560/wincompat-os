#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only boundary contract for the remaining systemd-image shell scripts.

Covers fail-closed path/symlink/ancestor/traversal/FIFO/virtual-FS guards,
strict option/numeric validation, bounded log reads, safe 0700/0600 temp dirs,
and EXIT INT TERM cleanup traps across:
  - kernel/systemd-image/service-supervision-test.sh
  - kernel/systemd-image/virtio-gpu-test.sh
  - kernel/systemd-image/desktop/install-desktop.sh
  - kernel/systemd-image/open-hook-compare/open-hook-guest-test.sh
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
SUPERVISION = REPO / "kernel" / "systemd-image" / "service-supervision-test.sh"
VIRTIO_GPU = REPO / "kernel" / "systemd-image" / "virtio-gpu-test.sh"
INSTALL_DESKTOP = REPO / "kernel" / "systemd-image" / "desktop" / "install-desktop.sh"
OPEN_HOOK = REPO / "kernel" / "systemd-image" / "open-hook-compare" / "open-hook-guest-test.sh"
ALL_SCRIPTS = (SUPERVISION, VIRTIO_GPU, INSTALL_DESKTOP, OPEN_HOOK)


def _run(cmd: list[str], env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        cmd,
        cwd=str(REPO),
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )


class TestSystemdImageFinalShellScriptsBoundaryContract(unittest.TestCase):
    def test_bash_syntax_and_hardening_invariants(self) -> None:
        for script in ALL_SCRIPTS:
            with self.subTest(script=script.name):
                res = _run(["bash", "-n", str(script)])
                self.assertEqual(res.returncode, 0, res.stderr)
                src = script.read_text(encoding="utf-8")
                self.assertIn("SPDX-License-Identifier:", src)
                self.assertIn("_reject_unsafe_path()", src)
                self.assertIn("realpath -m", src)
                self.assertIn("EXIT INT TERM", src)

        self.assertIn('chmod 700 "$TMP"', SUPERVISION.read_text(encoding="utf-8"))
        self.assertIn("MAX_LOG_BYTES=16777216", SUPERVISION.read_text(encoding="utf-8"))

        self.assertIn('chmod 700 "$TMP"', VIRTIO_GPU.read_text(encoding="utf-8"))
        self.assertIn('chmod 600 "$clean"', VIRTIO_GPU.read_text(encoding="utf-8"))
        self.assertIn('head -c "$MAX_LOG_BYTES"', VIRTIO_GPU.read_text(encoding="utf-8"))

        self.assertIn('chmod 700 "$HUNG"', INSTALL_DESKTOP.read_text(encoding="utf-8"))

        oh_src = OPEN_HOOK.read_text(encoding="utf-8")
        self.assertIn('mktemp -d "$OUT/stage.XXXXXX"', oh_src)
        self.assertIn('chmod 700 "$STAGE"', oh_src)
        self.assertIn('head -c 16777216 "$OUT/serial.log"', oh_src)

    def test_service_supervision_rejects_bad_args_env_and_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym"
            sym_dir.symlink_to(real_dir)
            fifo_file = root / "sup.fifo"
            os.mkfifo(fifo_file)
            reg_log = root / "sup.log"
            reg_log.write_text("ok\n", encoding="utf-8")
            sym_log = root / "sym.log"
            sym_log.symlink_to(reg_log)

            cases: list[tuple[list[str], dict[str, str]]] = [
                (["--image"], {}),
                (["--limit-ms"], {}),
                (["--accel", "bogus"], {}),
                (["--mem", "0"], {}),
                (["--smp", "0"], {}),
                (["--smp", "256"], {}),
                (["--timeout", "abc"], {}),
                (["--limit-ms", "0"], {}),
                (["--watchdog-sec", "0"], {}),
                (["--check-logs", str(fifo_file)], {}),
                (["--check-logs", str(sym_log)], {}),
                (["--check-logs", str(sym_dir / "sup.log")], {}),
                (["--check-logs", "/proc/version"], {}),
                (["--check-logs", str(root / ".." / "escape.log")], {}),
                (["--image", str(fifo_file)], {}),
                (["--log-dir", "/sys/kernel"], {}),
            ]
            for args, env_extra in cases:
                with self.subTest(args=args, env=env_extra):
                    res = _run(["bash", str(SUPERVISION), *args], env_extra=env_extra)
                    self.assertEqual(res.returncode, 2, f"stdout={res.stdout!r} stderr={res.stderr!r}")

    def test_virtio_gpu_rejects_bad_args_env_and_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym"
            sym_dir.symlink_to(real_dir)
            fifo_file = root / "gpu.fifo"
            os.mkfifo(fifo_file)
            reg_log = root / "gpu.log"
            reg_log.write_text("ok\n", encoding="utf-8")
            sym_log = root / "sym.log"
            sym_log.symlink_to(reg_log)

            cases: list[tuple[list[str], dict[str, str]]] = [
                (["--image"], {}),
                (["--check-logs"], {}),
                (["--accel", "hvf"], {}),
                (["--mem", "-10"], {}),
                (["--smp", "999"], {}),
                (["--timeout", "0"], {}),
                (["--check-logs", str(fifo_file)], {}),
                (["--check-logs", str(sym_log)], {}),
                (["--check-logs", str(sym_dir / "gpu.log")], {}),
                (["--check-logs", "/proc/cpuinfo"], {}),
                (["--check-logs", str(root / ".." / "x.log")], {}),
                (["--image", "/dev/null"], {}),
                (["--log-dir", str(sym_dir)], {}),
            ]
            for args, env_extra in cases:
                with self.subTest(args=args, env=env_extra):
                    res = _run(["bash", str(VIRTIO_GPU), *args], env_extra=env_extra)
                    self.assertEqual(res.returncode, 2, f"stdout={res.stdout!r} stderr={res.stderr!r}")

    def test_install_desktop_rejects_bad_args_env_and_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym"
            sym_dir.symlink_to(real_dir)
            fifo_bin = root / "bin.fifo"
            os.mkfifo(fifo_bin)

            cases: list[tuple[list[str], dict[str, str]]] = [
                ([], {}),
                (["--packages", "extra"], {}),
                ([str(sym_dir)], {}),
                ([str(sym_dir / "rootfs")], {}),
                (["/proc"], {}),
                ([str(root / ".." / "escape")], {}),
                (["--check"], {"WCOS_SHELL_BIN": str(fifo_bin)}),
                (["--check"], {"WCOS_SHELL_BIN": "/dev/null"}),
                (["--check"], {"WCOS_EXPLORER_BIN": str(sym_dir / "explorer")}),
            ]
            for args, env_extra in cases:
                with self.subTest(args=args, env=env_extra):
                    res = _run(["bash", str(INSTALL_DESKTOP), *args], env_extra=env_extra)
                    self.assertEqual(res.returncode, 2, f"stdout={res.stdout!r} stderr={res.stderr!r}")

    def test_open_hook_guest_test_rejects_bad_args_env_and_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym"
            sym_dir.symlink_to(real_dir)
            fifo_img = root / "oh.fifo"
            os.mkfifo(fifo_img)
            img = root / "disk.img"
            img.write_bytes(b"img")
            sym_img = root / "sym.img"
            sym_img.symlink_to(img)

            cases: list[tuple[list[str], dict[str, str]]] = [
                ([], {}),
                ([str(img)], {}),
                ([str(sym_img), str(real_dir)], {}),
                ([str(fifo_img), str(real_dir)], {}),
                (["/dev/null", str(real_dir)], {}),
                ([str(img), str(sym_dir)], {}),
                ([str(img), "/proc/self"], {}),
                ([str(img), str(root / ".." / "escape")], {}),
                ([str(img), str(real_dir)], {"CHILD_START_ROOT": str(sym_dir)}),
                ([str(img), str(real_dir)], {"QEMU_TIMEOUT": "0"}),
            ]
            for args, env_extra in cases:
                with self.subTest(args=args, env=env_extra):
                    res = _run(["bash", str(OPEN_HOOK), *args], env_extra=env_extra)
                    self.assertEqual(res.returncode, 2, f"stdout={res.stdout!r} stderr={res.stderr!r}")


if __name__ == "__main__":
    unittest.main()
