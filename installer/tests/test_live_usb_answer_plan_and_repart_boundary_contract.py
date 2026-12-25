#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only boundary contract for installer/live_usb_builder.py, answer_file.py,
install_plan.py, and repart_validate.py.

Zero network, zero QEMU. Exercises fail-closed path/symlink/ancestor/traversal/FIFO/
virtual-FS/control-char guards, bounded O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC|O_NOCTTY reads,
strict duplicate-key/NaN/Infinity JSON rejection + allow_nan=False outputs, 0o700/0o600
atomic writes, and clean exit 2 on unsafe CLI arguments.
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "installer"))

import answer_file as af  # noqa: E402
import install_plan as ip  # noqa: E402
import live_usb_builder as lub  # noqa: E402
import repart_validate as rv  # noqa: E402

LIVE_USB = REPO / "installer" / "live_usb_builder.py"
ANSWER_FILE = REPO / "installer" / "answer_file.py"
INSTALL_PLAN = REPO / "installer" / "install_plan.py"
REPART_VALIDATE = REPO / "installer" / "repart_validate.py"
ALL_MODULES = (LIVE_USB, ANSWER_FILE, INSTALL_PLAN, REPART_VALIDATE)


def _run(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, *args],
        cwd=str(REPO),
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )


class TestLiveUsbAnswerPlanAndRepartBoundaryContract(unittest.TestCase):
    def test_spdx_and_hardening_invariants(self) -> None:
        for mod_path in ALL_MODULES:
            with self.subTest(module=mod_path.name):
                src = mod_path.read_text(encoding="utf-8")
                self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
                self.assertIn("O_NOFOLLOW", src)
                self.assertIn("O_NONBLOCK", src)
                self.assertIn("O_CLOEXEC", src)
                self.assertIn("O_NOCTTY", src)
                self.assertIn("allow_nan=False", src)

    def test_live_usb_builder_cli_and_range_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real_sub = root / "sub"
            real_sub.mkdir()
            sym_sub = root / "sym-sub"
            sym_sub.symlink_to(real_sub)
            fifo = root / "pipe.img"
            os.mkfifo(fifo)

            bad_cases = [
                [str(LIVE_USB), "build-usb", "--dry-run", "--output-image", "/dev/null"],
                [str(LIVE_USB), "build-usb", "--dry-run", "--output-image", "/proc/self/img"],
                [str(LIVE_USB), "build-usb", "--dry-run", "--output-image", str(sym_sub / "u.img")],
                [str(LIVE_USB), "build-usb", "--dry-run", "--output-image", str(root / ".." / "u.img")],
                [str(LIVE_USB), "build-usb", "--dry-run", "--output-image", str(root / "u.img"), "--size-mib", "1"],
                [str(LIVE_USB), "build-usb", "--dry-run", "--output-image", str(root / "bad\n.img")],
            ]
            for cmd in bad_cases:
                with self.subTest(cmd=cmd):
                    res = _run(cmd)
                    self.assertEqual(res.returncode, 2, f"stdout={res.stdout!r} stderr={res.stderr!r}")

            with self.assertRaises(rv.UnsafeTargetError):
                lub._sha256_file_range(fifo, 0, 16)
            with self.assertRaises(ValueError):
                lub._strict_json_loads('{"a": 1, "a": 2}', "test")
            with self.assertRaises(ValueError):
                lub._strict_json_loads('{"x": NaN}', "test")

    def test_answer_file_cli_and_read_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real = root / "ans.toml"
            real.write_text("", encoding="utf-8")
            sym = root / "sym.toml"
            sym.symlink_to(real)
            fifo = root / "ans.fifo"
            os.mkfifo(fifo)

            bad_cases = [
                [str(ANSWER_FILE), "validate-answer", str(sym)],
                [str(ANSWER_FILE), "validate-answer", str(fifo)],
                [str(ANSWER_FILE), "validate-answer", "/proc/version"],
                [str(ANSWER_FILE), "validate-answer", str(root / ".." / "ans.toml")],
                [str(ANSWER_FILE), "validate-answer", str(root / "bad\n.toml")],
                [str(ANSWER_FILE), "check-packages", str(fifo)],
            ]
            for cmd in bad_cases:
                with self.subTest(cmd=cmd):
                    res = _run(cmd)
                    self.assertEqual(res.returncode, 2, f"stdout={res.stdout!r} stderr={res.stderr!r}")

            with self.assertRaises(af.AnswerFileError):
                af.read_safe_regular_text(fifo)

    def test_install_plan_cli_strict_json_and_atomic_write(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real_dir = root / "dir"
            real_dir.mkdir()
            sym_dir = root / "sym-dir"
            sym_dir.symlink_to(real_dir)
            fifo = root / "fixture.fifo"
            os.mkfifo(fifo)

            # Duplicate keys and NaN in fixture JSON must fail closed
            dup_fix = root / "dup.json"
            dup_fix.write_text('{"total_bytes": 100, "total_bytes": 200}', encoding="utf-8")
            nan_fix = root / "nan.json"
            nan_fix.write_text('{"total_bytes": NaN}', encoding="utf-8")
            with self.assertRaises(ip.InstallPlanError):
                ip.load_disk_fixture_json(dup_fix)
            with self.assertRaises(ip.InstallPlanError):
                ip.load_disk_fixture_json(nan_fix)
            with self.assertRaises((ip.InstallPlanError, rv.UnsafeTargetError)):
                ip.load_disk_fixture_json(fifo)

            # CLI unsafe keys_dir / fixture returns exit 2
            res = _run([
                str(INSTALL_PLAN),
                "--answer", str(root / "ans.toml"),
                "--fixture", str(fifo),
                "--bundle-dir", str(real_dir),
                "--keys-dir", str(sym_dir),
                "--target-image", str(root / "t.img"),
                "--metadata-dir", str(root / "meta"),
            ])
            self.assertEqual(res.returncode, 2, f"stdout={res.stdout!r} stderr={res.stderr!r}")

            # Atomic JSON write enforces 0o700 dir and 0o600 file, and refuses NaN
            meta_dir = root / "atomic-meta"
            written = ip._atomic_write_json(meta_dir, "state.json", {"ok": True})
            self.assertEqual(meta_dir.stat().st_mode & 0o777, 0o700)
            self.assertEqual(written.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(ValueError):
                ip._atomic_write_json(meta_dir, "bad.json", {"x": float("nan")})

    def test_repart_validate_cli_and_path_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real_dir = root / "repart"
            real_dir.mkdir()
            sym_dir = root / "sym-repart"
            sym_dir.symlink_to(real_dir)
            fifo = root / "10-esp.conf"
            os.mkfifo(fifo)

            bad_cases = [
                [str(REPART_VALIDATE), "--repart-dir", str(sym_dir)],
                [str(REPART_VALIDATE), "--repart-dir", "/proc/self"],
                [str(REPART_VALIDATE), "--dry-run-image", "/dev/null"],
                [str(REPART_VALIDATE), "--dry-run-image", str(root / ".." / "gpt.img")],
                [str(REPART_VALIDATE), "--dry-run-image", str(root / "bad\n.img")],
            ]
            for cmd in bad_cases:
                with self.subTest(cmd=cmd):
                    res = _run(cmd)
                    self.assertEqual(res.returncode, 2, f"stdout={res.stdout!r} stderr={res.stderr!r}")

            with self.assertRaises(ValueError):
                rv.parse_repart_file(fifo)


if __name__ == "__main__":
    unittest.main()
