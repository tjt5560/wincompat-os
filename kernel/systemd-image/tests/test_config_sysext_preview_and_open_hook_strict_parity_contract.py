#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Strict boundary-parity contract tests for the final 6 kernel/ scripts.

Covers:
  - kernel/config/check_verity_sig.py
  - kernel/config/merge_hardware_config.py
  - kernel/preview/check_test_only.py
  - kernel/sysext/build-gpu-sysext.py
  - kernel/sysext/verify-gpu-sysext.py
  - kernel/systemd-image/open-hook-compare/open-hook-guest-test.sh

Host-only, zero network, zero QEMU.
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
CHECK_VERITY = REPO_ROOT / "kernel" / "config" / "check_verity_sig.py"
MERGE_HW = REPO_ROOT / "kernel" / "config" / "merge_hardware_config.py"
CHECK_TEST_ONLY = REPO_ROOT / "kernel" / "preview" / "check_test_only.py"
BUILD_SYSEXT = REPO_ROOT / "kernel" / "sysext" / "build-gpu-sysext.py"
VERIFY_SYSEXT = REPO_ROOT / "kernel" / "sysext" / "verify-gpu-sysext.py"
OPEN_HOOK_SH = REPO_ROOT / "kernel" / "systemd-image" / "open-hook-compare" / "open-hook-guest-test.sh"

PY_SCRIPTS = (
    CHECK_VERITY,
    MERGE_HW,
    CHECK_TEST_ONLY,
    BUILD_SYSEXT,
    VERIFY_SYSEXT,
)


def _run_py(script: pathlib.Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )


def _run_sh(
    script: pathlib.Path,
    *args: str,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    merged = dict(os.environ)
    if env:
        merged.update(env)
    return subprocess.run(
        ["bash", str(script), *args],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
        env=merged,
    )


class TestConfigSysextPreviewAndOpenHookStrictParityContract(unittest.TestCase):
    def test_spdx_syntax_and_guard_tokens(self) -> None:
        for script in PY_SCRIPTS:
            text = script.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:240], str(script))
            self.assertIn("0x7F", text, str(script))
            self.assertIn("S_ISFIFO", text, str(script))
            self.assertIn("O_NOFOLLOW", text, str(script))

        sh_text = OPEN_HOOK_SH.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier:", sh_text[:240])
        self.assertIn("set -euo pipefail", sh_text)
        self.assertIn("IFS=$'\\n\\t'", sh_text)
        self.assertIn("umask 077", sh_text)
        self.assertIn("[[:cntrl:]]", sh_text)
        self.assertIn("[[:space:]]", sh_text)
        res = subprocess.run(
            ["bash", "-n", str(OPEN_HOOK_SH)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_check_verity_sig_and_merge_hardware_config_strict_cli_refusals(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fifo = root / "pipe"
            os.mkfifo(fifo)
            valid = root / "frag.config"
            valid.write_text("# empty\n", encoding="utf-8")

            for bad in ("", "   ", "/tmp/bad\x7f.config", str(fifo), "/proc/self/cmdline", str(root / "a" / ".." / "b")):
                r = _run_py(CHECK_VERITY, bad)
                self.assertEqual(r.returncode, 2, f"verity bad={bad!r}: rc={r.returncode} stderr={r.stderr}")
            r = _run_py(CHECK_VERITY, "--kconfig", "", str(valid))
            self.assertEqual(r.returncode, 2, r.stderr)

            for bad in ("", "   ", "/tmp/bad\x7f.config", str(fifo), "/proc/self/cmdline"):
                r = _run_py(MERGE_HW, "--check", "--base", bad)
                self.assertEqual(r.returncode, 2, f"merge --base bad={bad!r}: rc={r.returncode} stderr={r.stderr}")
            r = _run_py(MERGE_HW, "--list", "--hardware-dir", "")
            self.assertEqual(r.returncode, 2, r.stderr)
            r = _run_py(MERGE_HW, "--merge", "--out", "")
            self.assertEqual(r.returncode, 2, r.stderr)

    def test_check_test_only_strict_path_refusals(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fifo = root / "pipe"
            os.mkfifo(fifo)
            for bad in ("", "   ", "/tmp/bad\x7f.img", str(fifo), "/dev/null", str(root / "a" / ".." / "b")):
                r = _run_py(CHECK_TEST_ONLY, bad)
                self.assertEqual(r.returncode, 2, f"check_test_only bad={bad!r}: rc={r.returncode} stderr={r.stderr}")

    def test_sysext_build_and_verify_strict_cli_refusals(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fifo = root / "pipe"
            os.mkfifo(fifo)
            mods = root / "mods"
            mods.mkdir()
            out = root / "out"

            for bad in ("", "   ", "/tmp/bad\x7f", str(fifo), "/proc/self"):
                r = _run_py(
                    BUILD_SYSEXT,
                    "--branch", "nvidia-open",
                    "--driver-version", "580.95.05",
                    "--kernel-release", "7.3.9-wcos",
                    "--modules-dir", bad,
                    "--output-dir", str(out),
                )
                self.assertEqual(r.returncode, 2, f"build --modules-dir bad={bad!r}: rc={r.returncode} stderr={r.stderr}")

            r = _run_py(
                BUILD_SYSEXT,
                "--branch", "nvidia-open",
                "--driver-version", "580.95.05",
                "--kernel-release", "7.3.9-wcos",
                "--modules-dir", str(mods),
                "--output-dir", "",
            )
            self.assertEqual(r.returncode, 2, r.stderr)

            for bad in ("", "   ", "/tmp/bad\x7f.raw", str(fifo), "/proc/self/cmdline"):
                r = _run_py(VERIFY_SYSEXT, bad)
                self.assertEqual(r.returncode, 2, f"verify bad={bad!r}: rc={r.returncode} stderr={r.stderr}")
            r = _run_py(VERIFY_SYSEXT, str(mods), "--expected-abi-sha256", "not-hex")
            self.assertEqual(r.returncode, 2, r.stderr)
            r = _run_py(VERIFY_SYSEXT, str(mods), "--expected-kernel-release", "bad\x7frel")
            self.assertEqual(r.returncode, 2, r.stderr)

    def test_open_hook_guest_test_sh_strict_cli_and_env_refusals(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fifo = root / "pipe"
            os.mkfifo(fifo)
            img = root / "disk.img"
            img.write_bytes(b"\x00" * 64)
            out = root / "out"

            bad_cases = [
                ("", str(out)),
                ("   ", str(out)),
                ("/tmp/bad\x01.img", str(out)),
                (str(fifo), str(out)),
                ("/proc/self/cmdline", str(out)),
                (str(img), ""),
                (str(img), "   "),
                (str(img), str(fifo)),
                (str(img), str(root / "a" / ".." / "b")),
            ]
            for args in bad_cases:
                r = _run_sh(OPEN_HOOK_SH, *args)
                self.assertEqual(r.returncode, 2, f"open-hook args={args!r}: rc={r.returncode} stderr={r.stderr}")
            for env_bad in (
                {"CHILD_START_ROOT": ""},
                {"CHILD_START_ROOT": "   "},
                {"CHILD_START_ROOT": str(fifo)},
                {"QEMU_TIMEOUT": ""},
                {"QEMU_TIMEOUT": "0"},
            ):
                r = _run_sh(OPEN_HOOK_SH, str(img), str(out), env=env_bad)
                self.assertEqual(r.returncode, 2, f"open-hook env={env_bad!r}: rc={r.returncode} stderr={r.stderr}")


if __name__ == "__main__":
    unittest.main()
