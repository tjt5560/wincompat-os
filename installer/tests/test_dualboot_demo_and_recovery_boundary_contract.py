#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only boundary contract tests for kvm_dualboot_proof, phase6_demo_proof, and recovery_verify."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
INSTALLER_DIR = REPO_ROOT / "installer"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from installer import kvm_dualboot_proof as kdp  # noqa: E402
from installer import phase6_demo_proof as p6d  # noqa: E402
from installer import recovery_verify as rvy  # noqa: E402


def _run_cli(script: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=str(REPO_ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=30,
        check=False,
    )


class TestKvmDualbootProofBoundary(unittest.TestCase):
    def test_source_flags_and_allow_nan_contract(self) -> None:
        src = (INSTALLER_DIR / "kvm_dualboot_proof.py").read_text(encoding="utf-8")
        self.assertIn('"O_NOFOLLOW"', src)
        self.assertIn('"O_NONBLOCK"', src)
        self.assertIn('"O_CLOEXEC"', src)
        self.assertIn('"O_NOCTTY"', src)
        self.assertIn("allow_nan=False", src)
        self.assertIn("MAX_HASH_FILE_BYTES", src)

    def test_reject_unsafe_paths_and_fifo(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-kdp-bnd-") as td:
            root = Path(td)
            real = root / "real.bin"
            real.write_bytes(b"abc123")
            sym = root / "sym.bin"
            sym.symlink_to(real)
            real_dir = root / "real_dir"
            real_dir.mkdir()
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)
            fifo = root / "pipe.fifo"
            os.mkfifo(fifo)

            for bad in (
                Path("   "),
                Path(f"{td}/bad\x00dir"),
                Path(f"{td}/bad\x01dir"),
                Path(f"{td}/bad\x7fdir"),
                Path(f"{td}/../escape"),
                Path("/dev/null"),
                Path("/proc/self/cmdline"),
                Path("/sys/kernel/notes"),
                sym,
                sym_dir / "child.json",
                fifo,
            ):
                with self.assertRaises(kdp.ProofError, msg=f"expected ProofError for {bad!r}"):
                    kdp._reject_unsafe_path(bad, allow_missing=True)

            with self.assertRaises(kdp.ProofError):
                kdp._sha256_slice(real, -1, 4)
            with self.assertRaises(kdp.ProofError):
                kdp._sha256_slice(real, 0, kdp.MAX_HASH_FILE_BYTES + 1)

    def test_dry_run_mode_0700_0600_and_cli_exit_2_on_unsafe_args(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-kdp-cli-") as td:
            out_dir = Path(td) / "ev"
            cp = _run_cli(
                INSTALLER_DIR / "kvm_dualboot_proof.py",
                ["--dry-run", "--evidence-dir", str(out_dir)],
            )
            self.assertEqual(cp.returncode, 0, cp.stderr)
            self.assertEqual(stat.S_IMODE(out_dir.stat().st_mode), 0o700)
            summary_json = out_dir / "kvm_dualboot_summary.json"
            self.assertTrue(summary_json.is_file())
            self.assertEqual(stat.S_IMODE(summary_json.stat().st_mode), 0o600)

            for bad_dir in ("/dev/null", "/proc/self", f"{td}/../escape", f"{td}/bad\x07dir"):
                cp_bad = _run_cli(
                    INSTALLER_DIR / "kvm_dualboot_proof.py",
                    ["--dry-run", "--evidence-dir", bad_dir],
                )
                self.assertEqual(cp_bad.returncode, 2, f"expected rc=2 for {bad_dir!r}: {cp_bad.stderr}")

            # Invalid --live-iso-sha256 / --runs on --kvm-run exit 2 cleanly.
            dummy = Path(td) / "dummy.bin"
            dummy.write_bytes(b"x")
            cp_runs = _run_cli(
                INSTALLER_DIR / "kvm_dualboot_proof.py",
                [
                    "--kvm-run",
                    "--evidence-dir",
                    str(out_dir),
                    "--kernel",
                    str(dummy),
                    "--initramfs",
                    str(dummy),
                    "--systemd-boot",
                    str(dummy),
                    "--ovmf-code",
                    str(dummy),
                    "--ovmf-vars",
                    str(dummy),
                    "--runs",
                    "0",
                ],
            )
            self.assertEqual(cp_runs.returncode, 2)
            cp_sha = _run_cli(
                INSTALLER_DIR / "kvm_dualboot_proof.py",
                [
                    "--kvm-run",
                    "--evidence-dir",
                    str(out_dir),
                    "--kernel",
                    str(dummy),
                    "--initramfs",
                    str(dummy),
                    "--systemd-boot",
                    str(dummy),
                    "--ovmf-code",
                    str(dummy),
                    "--ovmf-vars",
                    str(dummy),
                    "--live-iso-sha256",
                    "not-a-hex-sha",
                ],
            )
            self.assertEqual(cp_sha.returncode, 2)


class TestPhase6DemoProofBoundary(unittest.TestCase):
    def _write_valid_inputs(self, root: Path) -> tuple[Path, Path, Path, Path]:
        iso_log = root / "iso.log"
        iso_log.write_text("WCOS-BOOT-OK\n", encoding="utf-8")
        wine_log = root / "wine.log"
        wine_log.write_text(
            "\n".join(
                [
                    "PHASE6-DEMO-GUEST: uname=7.3.9-wcos uid=1000 wine=wine-9.0",
                    "PHASE6-DEMO-NET: PASS offline loopback-only",
                    "PHASE6-DEMO-WINEBOOT: PASS",
                    "PHASE6-DEMO-APP 7zip PASS 42ms",
                    "PHASE6-DEMO-SUMMARY: passed=1 failed=0",
                    "PHASE6-DEMO-DONE: rc=0",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        meta = root / "meta.json"
        meta.write_text(
            json.dumps(
                {
                    "iso_boot_rc": 0,
                    "wine_boot_rc": 0,
                    "iso_boot_ms": 1200,
                    "wine_boot_ms": 3400,
                    "kernel_version": "7.3.9-wcos",
                    "iso_sha256": "a" * 64,
                    "bzimage_sha256": "b" * 64,
                }
            ),
            encoding="utf-8",
        )
        cc = root / "compat_center.json"
        cc.write_text(json.dumps({"apps": [{"id": "7zip", "status": "Works"}]}), encoding="utf-8")
        return iso_log, wine_log, meta, cc

    def test_source_flags_and_allow_nan_contract(self) -> None:
        src = (INSTALLER_DIR / "phase6_demo_proof.py").read_text(encoding="utf-8")
        self.assertIn('"O_NOFOLLOW"', src)
        self.assertIn('"O_NONBLOCK"', src)
        self.assertIn('"O_CLOEXEC"', src)
        self.assertIn('"O_NOCTTY"', src)
        self.assertIn("allow_nan=False", src)
        self.assertIn("object_pairs_hook", src)
        self.assertIn("parse_constant", src)

    def test_control_chars_fifo_strict_json_bool_and_label_refusal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-p6d-bnd-") as td:
            root = Path(td)
            iso_log, wine_log, meta, cc = self._write_valid_inputs(root)
            fifo = root / "pipe.fifo"
            os.mkfifo(fifo)
            sym = root / "sym.log"
            sym.symlink_to(iso_log)

            for bad in (
                Path("   "),
                Path(f"{td}/bad\x00.log"),
                Path(f"{td}/bad\x02.log"),
                Path(f"{td}/bad\x7f.log"),
                Path(f"{td}/../escape.log"),
                Path("/dev/null"),
                Path("/proc/self/cmdline"),
                Path("/sys/kernel/notes"),
                sym,
            ):
                with self.assertRaises(ValueError, msg=f"expected ValueError for {bad!r}"):
                    p6d._reject_unsafe_path(bad, "test")

            with self.assertRaises(ValueError):
                p6d._read_regular_bytes(fifo, "fifo")

            # Strict JSON rejects duplicate keys and NaN.
            with self.assertRaises(ValueError):
                p6d._strict_json_loads('{"a": 1, "a": 2}', "dup")
            with self.assertRaises(ValueError):
                p6d._strict_json_loads('{"a": NaN}', "nan")

            # Bool in integer metadata field is refused.
            bad_meta = root / "bool_meta.json"
            bad_meta.write_text(json.dumps({"iso_boot_rc": False, "wine_boot_rc": 0}), encoding="utf-8")
            with self.assertRaises(ValueError):
                p6d.parse_demo_logs(
                    iso_log_path=iso_log,
                    wine_log_path=wine_log,
                    meta_path=bad_meta,
                    compat_center_path=cc,
                )

            # Unsafe artifact label is refused.
            for bad_label in ("", "../escape.log", "a/b.log", "bad\x07.log"):
                with self.assertRaises(ValueError):
                    p6d.parse_demo_logs(
                        iso_log_path=iso_log,
                        wine_log_path=wine_log,
                        meta_path=meta,
                        compat_center_path=cc,
                        recorded_artifact_label=bad_label,
                    )

            # Valid CLI writes 0700 parent + 0600 file; unsafe CLI args exit 2.
            out_path = root / "out_dir" / "evidence.json"
            cp = _run_cli(
                INSTALLER_DIR / "phase6_demo_proof.py",
                [
                    "--iso-log",
                    str(iso_log),
                    "--wine-log",
                    str(wine_log),
                    "--meta",
                    str(meta),
                    "--compat-center",
                    str(cc),
                    "--out",
                    str(out_path),
                ],
            )
            self.assertEqual(cp.returncode, 0, cp.stderr)
            self.assertEqual(stat.S_IMODE(out_path.parent.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(out_path.stat().st_mode), 0o600)

            cp_bad = _run_cli(
                INSTALLER_DIR / "phase6_demo_proof.py",
                [
                    "--iso-log",
                    str(fifo),
                    "--wine-log",
                    str(wine_log),
                    "--meta",
                    str(meta),
                    "--compat-center",
                    str(cc),
                    "--out",
                    str(out_path),
                ],
            )
            self.assertEqual(cp_bad.returncode, 2)


class TestRecoveryVerifyBoundary(unittest.TestCase):
    def test_source_flags_and_allow_nan_contract(self) -> None:
        src = (INSTALLER_DIR / "recovery_verify.py").read_text(encoding="utf-8")
        self.assertIn('"O_NOFOLLOW"', src)
        self.assertIn('"O_NONBLOCK"', src)
        self.assertIn('"O_CLOEXEC"', src)
        self.assertIn('"O_NOCTTY"', src)
        self.assertIn("allow_nan=False", src)
        self.assertIn("_strict_json_loads", src)

    def test_safe_metadata_dir_fifo_control_chars_and_hash_guards(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-rvy-bnd-") as td:
            root = Path(td)
            real = root / "disk.img"
            real.write_bytes(b"0123456789abcdef")
            sym = root / "sym.img"
            sym.symlink_to(real)
            fifo = root / "pipe.fifo"
            os.mkfifo(fifo)
            real_dir = root / "real_dir"
            real_dir.mkdir()
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)

            for bad in (
                Path("   "),
                Path(f"{td}/bad\x00dir"),
                Path(f"{td}/bad\x01dir"),
                Path(f"{td}/bad\x7fdir"),
                Path(f"{td}/../escape"),
                Path("/dev/null"),
                Path("/proc/self"),
                Path("/sys/kernel"),
                sym,
                sym_dir / "child",
                fifo,
            ):
                with self.assertRaises(rvy.rv.UnsafeTargetError, msg=f"expected UnsafeTargetError for {bad!r}"):
                    rvy._assert_safe_metadata_dir(bad, label="test")

            with self.assertRaises(rvy.rv.UnsafeTargetError):
                rvy._sha256_file_range(sym, 0, 8)
            with self.assertRaises(rvy.rv.UnsafeTargetError):
                rvy._sha256_sparse_head_and_gpt(fifo)
            with self.assertRaises(ValueError):
                rvy._sha256_file_range(real, -1, 4)

    def test_cli_exit_2_on_unsafe_paths_for_all_subcommands(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-rvy-cli-") as td:
            root = Path(td)
            fifo = root / "pipe.fifo"
            os.mkfifo(fifo)

            for args in (
                ["diagnose", "--metadata-dir", "/dev/null"],
                ["diagnose", "--metadata-dir", f"{td}/bad\x07dir"],
                ["diagnose", "--metadata-dir", str(fifo)],
                ["plan-live-usb", "--output-image", "/dev/null"],
                ["plan-live-usb", "--output-image", f"{td}/../escape.img"],
                [
                    "fault-matrix",
                    "--answer",
                    "/dev/null",
                    "--fixture",
                    str(root / "f.json"),
                    "--bundle-dir",
                    str(root),
                    "--keys-dir",
                    str(root),
                ],
                [
                    "fault-matrix",
                    "--answer",
                    str(root / "a.toml"),
                    "--fixture",
                    str(root / "f.json"),
                    "--bundle-dir",
                    str(root),
                    "--keys-dir",
                    f"{td}/bad\x03keys",
                ],
            ):
                cp = _run_cli(INSTALLER_DIR / "recovery_verify.py", args)
                self.assertEqual(cp.returncode, 2, f"expected rc=2 for {args!r}: {cp.stderr}")


if __name__ == "__main__":
    unittest.main()
