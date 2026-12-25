#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Strict boundary-parity contract tests for all 6 kernel/boot/tests/ shell harnesses.

Covers:
  - kernel/boot/tests/test-boot-test-console.sh
  - kernel/boot/tests/test-boot-test-initrd-line.sh
  - kernel/boot/tests/test-initramfs-distro-module.sh
  - kernel/boot/tests/test-initramfs-no-stale-ko.sh
  - kernel/boot/tests/test-nonroot-guest.sh
  - kernel/boot/tests/test-wine-prefix-template.sh

Host-only, zero network, zero QEMU.
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
TESTS_DIR = REPO_ROOT / "kernel" / "boot" / "tests"

ZERO_ARG_HARNESSES = (
    TESTS_DIR / "test-boot-test-console.sh",
    TESTS_DIR / "test-boot-test-initrd-line.sh",
    TESTS_DIR / "test-nonroot-guest.sh",
    TESTS_DIR / "test-wine-prefix-template.sh",
)
DISTRO_MOD = TESTS_DIR / "test-initramfs-distro-module.sh"
NO_STALE_KO = TESTS_DIR / "test-initramfs-no-stale-ko.sh"
ALL_HARNESSES = ZERO_ARG_HARNESSES + (DISTRO_MOD, NO_STALE_KO)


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
        timeout=20,
        check=False,
        env=merged,
    )


class TestBootTestHarnessesStrictParityContract(unittest.TestCase):
    def test_spdx_syntax_and_strict_parity_tokens(self) -> None:
        for script in ALL_HARNESSES:
            text = script.read_text(encoding="utf-8")
            self.assertTrue(text.startswith("#!/usr/bin/env bash\n"), str(script))
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:240], str(script))
            self.assertIn("set -euo pipefail", text, str(script))
            self.assertIn("IFS=$'\\n\\t'", text, str(script))
            self.assertIn("umask 077", text, str(script))
            self.assertIn("EXIT INT TERM", text, str(script))
            self.assertIn("[[:cntrl:]]", text, str(script))
            self.assertIn("[[:space:]]", text, str(script))
            res = subprocess.run(
                ["bash", "-n", str(script)],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"{script}: {res.stderr}")

    def test_zero_arg_harnesses_refuse_unexpected_cli_and_unsafe_env(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fifo = root / "pipe"
            os.mkfifo(fifo)
            link = root / "link"
            link.symlink_to(root)
            bad_paths = (
                "",
                "   ",
                "/tmp/bad\x01dir",
                str(root / "a" / ".." / "b"),
                "/proc/self",
                str(fifo),
                str(link),
            )
            for script in ZERO_ARG_HARNESSES:
                r = _run(script, "--unexpected")
                self.assertEqual(r.returncode, 2, f"{script.name} cli: rc={r.returncode} stderr={r.stderr}")
                for bad in bad_paths:
                    r = _run(script, env={"TMPDIR": bad})
                    self.assertEqual(
                        r.returncode,
                        2,
                        f"{script.name} TMPDIR={bad!r}: rc={r.returncode} stderr={r.stderr}",
                    )
            for bad in bad_paths:
                r = _run(TESTS_DIR / "test-nonroot-guest.sh", env={"TESTS_OVERRIDE": bad})
                self.assertEqual(
                    r.returncode,
                    2,
                    f"test-nonroot-guest.sh TESTS_OVERRIDE={bad!r}: rc={r.returncode} stderr={r.stderr}",
                )

    def test_path_arg_harnesses_refuse_excess_args_and_unsafe_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            fifo = root / "pipe"
            os.mkfifo(fifo)
            link = root / "link"
            link.symlink_to(root)
            bad_paths = (
                "",
                "   ",
                "/tmp/bad\x01.cpio.gz",
                str(root / "a" / ".." / "b"),
                "/dev/null",
                str(fifo),
                str(link),
            )
            self.assertEqual(_run(DISTRO_MOD, "a", "b", "c").returncode, 2)
            self.assertEqual(_run(NO_STALE_KO, "a", "b").returncode, 2)
            for bad in bad_paths:
                self.assertEqual(_run(DISTRO_MOD, bad).returncode, 2, f"distro arg1={bad!r}")
                self.assertEqual(_run(DISTRO_MOD, str(root / "ok.cpio.gz"), bad).returncode, 2, f"distro arg2={bad!r}")
                self.assertEqual(_run(DISTRO_MOD, env={"TMPDIR": bad}).returncode, 2, f"distro TMPDIR={bad!r}")
                self.assertEqual(_run(NO_STALE_KO, bad).returncode, 2, f"stale arg1={bad!r}")
                self.assertEqual(_run(NO_STALE_KO, env={"TMPDIR": bad}).returncode, 2, f"stale TMPDIR={bad!r}")

    def test_all_six_harnesses_pass_live(self) -> None:
        for script in ALL_HARNESSES:
            r = _run(script)
            self.assertIn(
                r.returncode,
                (0, 77),
                f"{script.name} live run failed (rc={r.returncode}):\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}",
            )


if __name__ == "__main__":
    unittest.main()
