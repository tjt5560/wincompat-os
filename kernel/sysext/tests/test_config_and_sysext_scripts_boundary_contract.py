#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only boundary contract for kernel/config and kernel/sysext Python scripts.

Covers fail-closed path/symlink/ancestor/traversal/FIFO/virtual-FS/control-char guards,
bounded O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC|O_NOCTTY reads, strict duplicate-key/NaN/Infinity
JSON rejection + allow_nan=False output, 0700/0600 atomic writes, and clean exit 2 on
unsafe CLI args across:
  - kernel/config/check_verity_sig.py
  - kernel/config/merge_hardware_config.py
  - kernel/sysext/build-gpu-sysext.py
  - kernel/sysext/verify-gpu-sysext.py
"""

from __future__ import annotations

import importlib.util
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
CHECK_VERITY = REPO / "kernel" / "config" / "check_verity_sig.py"
MERGE_HW = REPO / "kernel" / "config" / "merge_hardware_config.py"
BUILD_SYSEXT = REPO / "kernel" / "sysext" / "build-gpu-sysext.py"
VERIFY_SYSEXT = REPO / "kernel" / "sysext" / "verify-gpu-sysext.py"
ALL_SCRIPTS = (CHECK_VERITY, MERGE_HW, BUILD_SYSEXT, VERIFY_SYSEXT)


def _run(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, *args],
        cwd=str(REPO),
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )


def _load_mod(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestConfigAndSysextScriptsBoundaryContract(unittest.TestCase):
    def test_spdx_and_hardening_invariants(self) -> None:
        for script in ALL_SCRIPTS:
            with self.subTest(script=script.name):
                src = script.read_text(encoding="utf-8")
                self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
                self.assertIn("_assert_safe_path", src)
                self.assertIn("O_NOFOLLOW", src)
                self.assertIn("O_NONBLOCK", src)
                self.assertIn("O_CLOEXEC", src)
                self.assertIn("O_NOCTTY", src)

        for json_script in (MERGE_HW, BUILD_SYSEXT, VERIFY_SYSEXT):
            with self.subTest(json_script=json_script.name):
                src = json_script.read_text(encoding="utf-8")
                self.assertIn("allow_nan=False", src)

        verify_src = VERIFY_SYSEXT.read_text(encoding="utf-8")
        self.assertIn("object_pairs_hook", verify_src)
        self.assertIn("parse_constant", verify_src)

    def test_check_verity_sig_rejects_unsafe_paths_and_fifos(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real_cfg = root / "frag.config"
            real_cfg.write_text("CONFIG_DM_VERITY=y\n", encoding="utf-8")
            sym_cfg = root / "sym.config"
            sym_cfg.symlink_to(real_cfg)
            fifo_cfg = root / "frag.fifo"
            os.mkfifo(fifo_cfg)

            cases = [
                [str(CHECK_VERITY), str(sym_cfg)],
                [str(CHECK_VERITY), str(fifo_cfg)],
                [str(CHECK_VERITY), "/proc/version"],
                [str(CHECK_VERITY), "/dev/null"],
                [str(CHECK_VERITY), str(root / ".." / "escape.config")],
                [str(CHECK_VERITY), "--kconfig", str(fifo_cfg), str(real_cfg)],
                [str(CHECK_VERITY), "--resolved", str(sym_cfg), str(real_cfg)],
            ]
            for cmd in cases:
                with self.subTest(cmd=cmd):
                    res = _run(cmd)
                    self.assertEqual(res.returncode, 2, f"stdout={res.stdout!r} stderr={res.stderr!r}")

    def test_merge_hardware_config_rejects_unsafe_paths_and_preserves_0600(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real_dir = root / "hw"
            real_dir.mkdir()
            sym_dir = root / "sym-hw"
            sym_dir.symlink_to(real_dir)
            fifo_p = root / "base.fifo"
            os.mkfifo(fifo_p)

            cases = [
                [str(MERGE_HW), "--list", "--hardware-dir", str(sym_dir)],
                [str(MERGE_HW), "--list", "--hardware-dir", "/sys/kernel"],
                [str(MERGE_HW), "--check", "--base", str(fifo_p)],
                [str(MERGE_HW), "--check", "--base", "/proc/cpuinfo"],
                [str(MERGE_HW), "--merge", "--out", "/dev/null"],
                [str(MERGE_HW), "--merge", "--out", str(root / ".." / "out.config")],
            ]
            for cmd in cases:
                with self.subTest(cmd=cmd):
                    res = _run(cmd)
                    self.assertEqual(res.returncode, 2, f"stdout={res.stdout!r} stderr={res.stderr!r}")

            out_file = root / "sub" / "merged.config"
            ok_res = _run([str(MERGE_HW), "--merge", "--out", str(out_file)])
            self.assertEqual(ok_res.returncode, 0, ok_res.stderr)
            self.assertEqual(out_file.stat().st_mode & 0o777, 0o600)
            self.assertEqual(out_file.parent.stat().st_mode & 0o777, 0o700)

    def test_build_and_verify_gpu_sysext_boundary_and_strict_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            mods = root / "mods"
            mods.mkdir()
            for name in ("nvidia.ko", "nvidia-modeset.ko", "nvidia-drm.ko", "nvidia-uvm.ko"):
                (mods / name).write_bytes(b"ELF-stub-" + name.encode("ascii"))
            sym_mods = root / "sym-mods"
            sym_mods.symlink_to(mods)
            fifo_abi = root / "abi.fifo"
            os.mkfifo(fifo_abi)
            out_dir = root / "out"

            bad_build_cases = [
                [
                    str(BUILD_SYSEXT),
                    "--branch", "nvidia-open",
                    "--driver-version", "580.95.05",
                    "--kernel-release", "7.3.9-wcos",
                    "--modules-dir", str(sym_mods),
                    "--output-dir", str(out_dir),
                    "--format", "dir",
                ],
                [
                    str(BUILD_SYSEXT),
                    "--branch", "nvidia-open",
                    "--driver-version", "580.95.05",
                    "--kernel-release", "7.3.9-wcos",
                    "--modules-dir", str(mods),
                    "--abi-file", str(fifo_abi),
                    "--output-dir", str(out_dir),
                    "--format", "dir",
                ],
                [
                    str(BUILD_SYSEXT),
                    "--branch", "nvidia-open",
                    "--driver-version", "580.95.05",
                    "--kernel-release", "7.3.9-wcos",
                    "--modules-dir", str(mods),
                    "--output-dir", "/dev/shm/bad-sysext",
                    "--format", "dir",
                ],
            ]
            for cmd in bad_build_cases:
                with self.subTest(cmd=cmd):
                    res = _run(cmd)
                    self.assertEqual(res.returncode, 2, f"stdout={res.stdout!r} stderr={res.stderr!r}")

            # Build valid dir artifact and verify it passes, then tamper manifest with duplicate key & NaN
            ok_build = _run([
                str(BUILD_SYSEXT),
                "--branch", "nvidia-open",
                "--driver-version", "580.95.05",
                "--kernel-release", "7.3.9-wcos",
                "--modules-dir", str(mods),
                "--output-dir", str(out_dir),
                "--format", "dir",
                "--json",
            ])
            self.assertEqual(ok_build.returncode, 0, ok_build.stderr)
            ext_dir = out_dir / "wcos-nvidia-open-580.95.05-7.3.9-wcos"
            self.assertEqual(out_dir.stat().st_mode & 0o777, 0o700)
            self.assertEqual((out_dir / f"{ext_dir.name}.manifest.json").stat().st_mode & 0o777, 0o600)

            ok_verify = _run([str(VERIFY_SYSEXT), str(ext_dir), "--expected-kernel-release", "7.3.9-wcos", "--json"])
            self.assertEqual(ok_verify.returncode, 0, ok_verify.stderr)

            # Unsafe CLI paths to verify-gpu-sysext.py exit 2
            sym_ext = root / "sym-ext"
            sym_ext.symlink_to(ext_dir)
            for bad_art in (str(sym_ext), "/proc/self", str(root / ".." / "escape")):
                res = _run([str(VERIFY_SYSEXT), bad_art])
                self.assertEqual(res.returncode, 2, f"bad_art={bad_art} stderr={res.stderr!r}")

            # Strict JSON rejection on duplicate keys and NaN/Infinity
            vmod = _load_mod("verify_gpu_sysext_mod", VERIFY_SYSEXT)
            with self.assertRaises(ValueError):
                vmod._strict_json_loads('{"a": 1, "a": 2}', "manifest")
            with self.assertRaises(ValueError):
                vmod._strict_json_loads('{"x": NaN}', "manifest")
            with self.assertRaises(ValueError):
                vmod._strict_json_loads('{"x": Infinity}', "manifest")


if __name__ == "__main__":
    unittest.main()
