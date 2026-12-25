#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Strict boundary-parity contract tests for 6 kernel/minipc & kernel/preview shell scripts.

Covers:
  - kernel/minipc/make-bundle.sh
  - kernel/minipc/run-wcos.sh
  - kernel/preview/generate-release-notes.sh
  - kernel/preview/package-vm-preview.sh
  - kernel/preview/run-wcos-vm.sh
  - kernel/preview/verify-preview-release.sh

Host-only, zero network, zero QEMU.
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
MAKE_BUNDLE = REPO_ROOT / "kernel" / "minipc" / "make-bundle.sh"
RUN_WCOS = REPO_ROOT / "kernel" / "minipc" / "run-wcos.sh"
GEN_RELNOTES = REPO_ROOT / "kernel" / "preview" / "generate-release-notes.sh"
PKG_PREVIEW = REPO_ROOT / "kernel" / "preview" / "package-vm-preview.sh"
RUN_WCOS_VM = REPO_ROOT / "kernel" / "preview" / "run-wcos-vm.sh"
VERIFY_RELEASE = REPO_ROOT / "kernel" / "preview" / "verify-preview-release.sh"

ALL_SCRIPTS = (
    MAKE_BUNDLE,
    RUN_WCOS,
    GEN_RELNOTES,
    PKG_PREVIEW,
    RUN_WCOS_VM,
    VERIFY_RELEASE,
)


def _run(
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


class TestMinipcAndPreviewScriptsStrictParityContract(unittest.TestCase):
    def test_strict_shell_headers_syntax_and_guard_tokens(self) -> None:
        for script in ALL_SCRIPTS:
            text = script.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:240], str(script))
            self.assertIn("set -euo pipefail", text, str(script))
            self.assertIn("IFS=$'\\n\\t'", text, str(script))
            self.assertIn("umask 077", text, str(script))
            self.assertIn("[[:cntrl:]]", text, str(script))
            self.assertIn("[[:space:]]", text, str(script))
            self.assertIn("[ -p \"$p\" ] || [ -S \"$p\" ] || [ -b \"$p\" ] || [ -c \"$p\" ]", text, str(script))
            res = subprocess.run(
                ["bash", "-n", str(script)],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"bash -n failed for {script}: {res.stderr}")

    def test_make_bundle_strict_cli_and_env_refusals(self) -> None:
        r = _run(MAKE_BUNDLE, "--help")
        self.assertEqual(r.returncode, 0, r.stderr)
        r = _run(MAKE_BUNDLE, "--unknown-flag")
        self.assertEqual(r.returncode, 2, r.stderr)
        for bad_level in ("", "0", "20", "abc", "1\n"):
            r = _run(MAKE_BUNDLE, env={"BUNDLE_COMPRESS_LEVEL": bad_level})
            self.assertEqual(r.returncode, 2, f"level={bad_level!r}: {r.stderr}")

    def test_run_wcos_strict_cli_and_path_refusals(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fifo = root / "pipe"
            os.mkfifo(fifo)
            sym = root / "sym"
            sym.symlink_to(root)

            bad_cases = [
                ("--test", "boot", "--bundle", ""),
                ("--test", "boot", "--bundle", "   "),
                ("--test", "boot", "--bundle", "/tmp/bad\x01dir"),
                ("--test", "boot", "--bundle", "/proc/self"),
                ("--test", "boot", "--bundle", str(root / "a" / ".." / "b")),
                ("--test", "boot", "--bundle", str(sym)),
                ("--test", "boot", "--bundle", str(fifo)),
                ("--test", "boot", "--results", ""),
                ("--test", "boot", "--results", "   "),
                ("--test", "boot", "--live-log", ""),
                ("--test", "boot", "--live-log", str(fifo)),
                ("--test", "boot", "--mem", ""),
                ("--test", "boot", "--timeout", ""),
            ]
            for args in bad_cases:
                r = _run(RUN_WCOS, *args)
                self.assertEqual(r.returncode, 2, f"args={args!r}: rc={r.returncode} stderr={r.stderr}")

    def test_generate_release_notes_strict_cli_and_path_refusals(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fifo = root / "pipe"
            os.mkfifo(fifo)
            real = root / "fake.tar.zst"
            real.write_bytes(b"x")

            bad_cases = [
                ("--output",),
                ("--output", "", str(real)),
                ("--output", "   ", str(real)),
                ("--output", "/tmp/bad\x01.md", str(real)),
                ("--output", str(fifo), str(real)),
                ("--output", "/dev/null", str(real)),
                (str(fifo),),
                ("   ",),
                ("/tmp/bad\x01.tar.zst",),
            ]
            for args in bad_cases:
                r = _run(GEN_RELNOTES, *args)
                self.assertEqual(r.returncode, 2, f"args={args!r}: rc={r.returncode} stderr={r.stderr}")
            r = _run(GEN_RELNOTES, str(real), env={"TMPDIR": ""})
            self.assertEqual(r.returncode, 2, r.stderr)

    def test_package_vm_preview_strict_cli_and_env_refusals(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fifo = root / "pipe"
            os.mkfifo(fifo)
            real = root / "real.img"
            real.write_bytes(b"\x00" * 64)

            bad_cases = [
                ("--dry-run", "--image", ""),
                ("--dry-run", "--image", "   "),
                ("--dry-run", "--image", "/tmp/bad\x01.img"),
                ("--dry-run", "--image", str(fifo)),
                ("--dry-run", "--out-dir", ""),
                ("--dry-run", "--out-dir", "   "),
                ("--dry-run", "--verify", ""),
                ("--dry-run", "--gpu-sysext", ""),
                ("--dry-run", "--gpu-sysext-abi-file", ""),
                ("--dry-run", "--gpu-sysext-abi-sha256", ""),
                ("--dry-run", "--compress", ""),
                ("--dry-run", "--from-git-ref", ""),
            ]
            for args in bad_cases:
                r = _run(PKG_PREVIEW, *args)
                self.assertEqual(r.returncode, 2, f"args={args!r}: rc={r.returncode} stderr={r.stderr}")
            for env_bad in ({"SOURCE_DATE_EPOCH": ""}, {"TMPDIR": ""}, {"TMPDIR": "/proc/self"}):
                r = _run(PKG_PREVIEW, "--dry-run", "--image", str(real), env=env_bad)
                self.assertEqual(r.returncode, 2, f"env={env_bad!r}: rc={r.returncode} stderr={r.stderr}")

    def test_run_wcos_vm_and_verify_preview_release_strict_refusals(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fifo = root / "pipe"
            os.mkfifo(fifo)
            real = root / "real.img"
            real.write_bytes(b"\x00" * 64)

            vm_bad_cases = [
                ("--persist", ""),
                ("--persist", "   "),
                ("--persist", str(fifo)),
                ("--serial-log", ""),
                ("--serial-log", "/tmp/bad\x01.log"),
                ("--serial-log", str(fifo)),
                ("--mem", ""),
                ("--accel", ""),
                ("",),
                ("   ",),
                (str(fifo),),
            ]
            for args in vm_bad_cases:
                r = _run(RUN_WCOS_VM, *args)
                self.assertEqual(r.returncode, 2, f"vm args={args!r}: rc={r.returncode} stderr={r.stderr}")
            for env_bad in ({"OVMF_CODE": ""}, {"OVMF_VARS": ""}, {"TMPDIR": ""}):
                r = _run(RUN_WCOS_VM, "--check", str(real), env=env_bad)
                self.assertEqual(r.returncode, 2, f"vm env={env_bad!r}: rc={r.returncode} stderr={r.stderr}")

            ver_bad_cases = [
                ("--expected-kernel-abi-file", "", str(real)),
                ("--expected-kernel-abi-file", "   ", str(real)),
                ("--expected-kernel-abi-file", str(fifo), str(real)),
                ("--expected-kernel-abi-sha256", "", str(real)),
                ("   ",),
                ("/tmp/bad\x01.tar.zst",),
                (str(fifo),),
            ]
            for args in ver_bad_cases:
                r = _run(VERIFY_RELEASE, *args)
                self.assertEqual(r.returncode, 2, f"verify args={args!r}: rc={r.returncode} stderr={r.stderr}")
            r = _run(VERIFY_RELEASE, str(real), env={"TMPDIR": ""})
            self.assertEqual(r.returncode, 2, r.stderr)


if __name__ == "__main__":
    unittest.main()
