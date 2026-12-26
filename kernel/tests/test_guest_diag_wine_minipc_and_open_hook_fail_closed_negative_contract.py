#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract test for:
  - kernel/boot/guest/wcos-diag.sh
  - kernel/boot/guest/wcos-wine-tests.sh
  - kernel/minipc/run-wcos.sh
  - kernel/systemd-image/open-hook-compare/open-hook-guest-test.sh
"""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
WCOS_DIAG = REPO_ROOT / "kernel" / "boot" / "guest" / "wcos-diag.sh"
WCOS_WINE = REPO_ROOT / "kernel" / "boot" / "guest" / "wcos-wine-tests.sh"
RUN_WCOS = REPO_ROOT / "kernel" / "minipc" / "run-wcos.sh"
OPEN_HOOK = REPO_ROOT / "kernel" / "systemd-image" / "open-hook-compare" / "open-hook-guest-test.sh"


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


def _run(
    shell: str, script: Path, *args: str, env_extra: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [shell, str(script), *args],
        env=_clean_env(env_extra),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


class TestGuestDiagWineMinipcAndOpenHookContract(unittest.TestCase):
    def setUp(self) -> None:
        self.assertNotEqual(os.geteuid(), 0, "Contract test must run non-root")

    def test_wcos_diag_and_wcos_wine_tests_fail_closed_and_scrubbed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-guest-neg-") as td:
            root = Path(td)
            plain = root / "plain.txt"
            plain.write_text("x", encoding="utf-8")
            sym = root / "sym_dir"
            sym.symlink_to(root)
            fifo = root / "p.fifo"
            os.mkfifo(fifo)
            ro_dir = root / "ro_home"
            ro_dir.mkdir()
            ro_dir.chmod(0o500)
            ok_home = root / "ok_home"
            ok_home.mkdir()

            try:
                # wcos-diag.sh
                self.assertEqual(_run("sh", WCOS_DIAG, "--help").returncode, 0)
                self.assertEqual(_run("sh", WCOS_DIAG, "--bogus").returncode, 2)
                for bad_env in (
                    {"HOME": ""},
                    {"HOME": str(plain)},
                    {"HOME": str(sym)},
                    {"HOME": str(fifo)},
                    {"HOME": str(plain / "sub")},
                    {"HOME": "/proc/self"},
                    {"HOME": str(ok_home), "WINEPREFIX": str(plain)},
                    {"HOME": str(ok_home), "WINEPREFIX": str(plain / "pfx")},
                    {"HOME": str(ok_home), "WINEPREFIX": "/proc/self"},
                ):
                    self.assertEqual(_run("sh", WCOS_DIAG, env_extra=bad_env).returncode, 2, bad_env)
                d_scrub = _run("sh", WCOS_DIAG, env_extra={"HOME": "/home/" + "alice/../evil"})
                self.assertEqual(d_scrub.returncode, 2)
                self.assertNotIn("alice", d_scrub.stderr)

                # wcos-wine-tests.sh
                self.assertEqual(_run("sh", WCOS_WINE, "--help").returncode, 0)
                self.assertEqual(_run("sh", WCOS_WINE, "--bogus").returncode, 2)
                for bad_env in (
                    {"WCOS_NO_WINE_TEMPLATE": "2"},
                    {"HOME": ""},
                    {"HOME": str(plain)},
                    {"HOME": str(sym)},
                    {"HOME": str(fifo)},
                    {"HOME": str(plain / "sub")},
                    {"HOME": str(ro_dir)},
                    {"HOME": str(ok_home), "WINEPREFIX": str(plain)},
                    {"HOME": str(ok_home), "WINEPREFIX": str(plain / "pfx")},
                    {"HOME": str(ok_home), "WCOS_WINE_TEMPLATE": str(plain)},
                    {"HOME": str(ok_home), "WCOS_WINE_TEMPLATE": str(sym)},
                    {"HOME": str(ok_home), "WCOS_WINE_TEMPLATE": str(plain / "tpl")},
                    {"HOME": str(ok_home), "WCOS_WINE_TEMPLATE": "/proc/self"},
                ):
                    self.assertEqual(_run("sh", WCOS_WINE, env_extra=bad_env).returncode, 2, bad_env)
                w_scrub = _run("sh", WCOS_WINE, env_extra={"HOME": "/home/" + "alice/../evil"})
                self.assertEqual(w_scrub.returncode, 2)
                self.assertNotIn("alice", w_scrub.stderr)
            finally:
                ro_dir.chmod(0o700)

    def test_run_wcos_fail_closed_and_scrubbed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-minipc-neg-") as td:
            root = Path(td)
            plain = root / "plain.txt"
            plain.write_text("x", encoding="utf-8")
            sym = root / "sym_dir"
            sym.symlink_to(root)
            fifo = root / "p.fifo"
            os.mkfifo(fifo)
            ro_dir = root / "ro_results"
            ro_dir.mkdir()
            ro_dir.chmod(0o500)
            ok_results = root / "results"
            ok_results.mkdir()

            try:
                self.assertEqual(_run("bash", RUN_WCOS, "--help").returncode, 0)
                self.assertEqual(_run("bash", RUN_WCOS).returncode, 2)
                self.assertEqual(_run("bash", RUN_WCOS, "--bogus").returncode, 2)
                self.assertEqual(_run("bash", RUN_WCOS, "--test", "bogus").returncode, 2)
                self.assertEqual(_run("bash", RUN_WCOS, "--test", "boot", "--accel", "bogus").returncode, 2)
                self.assertEqual(_run("bash", RUN_WCOS, "--test", "boot", "--smp", "0").returncode, 2)
                self.assertEqual(_run("bash", RUN_WCOS, "--test", "boot", "--smp", "256").returncode, 2)
                self.assertEqual(_run("bash", RUN_WCOS, "--test", "boot", "--mem", "0G").returncode, 2)
                self.assertEqual(_run("bash", RUN_WCOS, "--test", "boot", "--timeout", "0").returncode, 2)
                self.assertEqual(_run("bash", RUN_WCOS, "--test", "boot", "--wait-idle", "999999").returncode, 2)
                self.assertEqual(_run("bash", RUN_WCOS, "--test", "boot", "--bundle", str(plain), "--results", str(ok_results), "--live-log", "none").returncode, 2)
                self.assertEqual(_run("bash", RUN_WCOS, "--test", "boot", "--bundle", str(plain / "b"), "--results", str(ok_results), "--live-log", "none").returncode, 2)
                self.assertEqual(_run("bash", RUN_WCOS, "--test", "boot", "--bundle", str(sym), "--results", str(ok_results), "--live-log", "none").returncode, 2)
                self.assertEqual(_run("bash", RUN_WCOS, "--test", "boot", "--bundle", str(root), "--results", str(plain), "--live-log", "none").returncode, 2)
                self.assertEqual(_run("bash", RUN_WCOS, "--test", "boot", "--bundle", str(root), "--results", str(ro_dir), "--live-log", "none").returncode, 2)
                self.assertEqual(_run("bash", RUN_WCOS, "--test", "boot", "--bundle", str(root), "--results", str(plain / "r"), "--live-log", "none").returncode, 2)
                self.assertEqual(_run("bash", RUN_WCOS, "--test", "boot", "--bundle", str(root), "--results", str(ok_results), "--live-log", str(root)).returncode, 2)
                self.assertEqual(_run("bash", RUN_WCOS, "--test", "boot", "--bundle", str(root), "--results", str(ok_results), "--live-log", str(fifo)).returncode, 2)
                self.assertEqual(_run("bash", RUN_WCOS, "--test", "boot", "--bundle", str(root), "--results", str(ok_results), "--live-log", str(plain / "live.log")).returncode, 2)

                cpu_scrub = _run("bash", RUN_WCOS, "--test", "boot", "--cpu", "/home/" + "alice/bad cpu")
                self.assertEqual(cpu_scrub.returncode, 2)
                self.assertNotIn("alice", cpu_scrub.stderr)
            finally:
                ro_dir.chmod(0o700)

    def test_open_hook_guest_test_fail_closed_and_scrubbed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-oh-neg-") as td:
            root = Path(td)
            img = root / "disk.img"
            img.write_bytes(b"\x00" * 64)
            plain = root / "plain.txt"
            plain.write_text("x", encoding="utf-8")
            sym = root / "sym.img"
            sym.symlink_to(img)
            fifo = root / "img.fifo"
            os.mkfifo(fifo)
            ro_dir = root / "ro_out"
            ro_dir.mkdir()
            ro_dir.chmod(0o500)
            no_read = root / "no_read.img"
            no_read.write_bytes(b"\x00" * 64)
            no_read.chmod(0o000)
            ok_out = root / "out"
            ok_out.mkdir()

            try:
                self.assertEqual(_run("bash", OPEN_HOOK, "--help").returncode, 0)
                self.assertEqual(_run("bash", OPEN_HOOK).returncode, 2)
                self.assertEqual(_run("bash", OPEN_HOOK, "--bogus", str(ok_out)).returncode, 2)
                self.assertEqual(_run("bash", OPEN_HOOK, str(sym), str(ok_out)).returncode, 2)
                self.assertEqual(_run("bash", OPEN_HOOK, str(fifo), str(ok_out)).returncode, 2)
                self.assertEqual(_run("bash", OPEN_HOOK, str(root), str(ok_out)).returncode, 2)
                self.assertEqual(_run("bash", OPEN_HOOK, str(no_read), str(ok_out)).returncode, 2)
                self.assertEqual(_run("bash", OPEN_HOOK, str(plain / "disk.img"), str(ok_out)).returncode, 2)
                self.assertEqual(_run("bash", OPEN_HOOK, "/proc/self/cmdline", str(ok_out)).returncode, 2)
                self.assertEqual(_run("bash", OPEN_HOOK, str(img), str(plain)).returncode, 2)
                self.assertEqual(_run("bash", OPEN_HOOK, str(img), str(ro_dir)).returncode, 2)
                self.assertEqual(_run("bash", OPEN_HOOK, str(img), str(plain / "out")).returncode, 2)
                self.assertEqual(_run("bash", OPEN_HOOK, str(img), str(ok_out), env_extra={"CHILD_START_ROOT": str(plain)}).returncode, 2)
                self.assertEqual(_run("bash", OPEN_HOOK, str(img), str(ok_out), env_extra={"CHILD_START_ROOT": str(plain / "cs")}).returncode, 2)
                self.assertEqual(_run("bash", OPEN_HOOK, str(img), str(ok_out), env_extra={"QEMU_TIMEOUT": ""}).returncode, 2)
                self.assertEqual(_run("bash", OPEN_HOOK, str(img), str(ok_out), env_extra={"QEMU_TIMEOUT": "0"}).returncode, 2)
                self.assertEqual(_run("bash", OPEN_HOOK, str(img), str(ok_out), env_extra={"QEMU_TIMEOUT": "999999"}).returncode, 2)

                scrub = _run("bash", OPEN_HOOK, "/home/" + "alice/../evil.img", str(ok_out))
                self.assertEqual(scrub.returncode, 2)
                self.assertNotIn("alice", scrub.stderr)
            finally:
                ro_dir.chmod(0o700)
                no_read.chmod(0o600)


if __name__ == "__main__":
    unittest.main()
