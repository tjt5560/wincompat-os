#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 WCOS contributors
"""Bare-metal Live USB / clean git-archive / offline fail-closed strict-parity
contract across kernel/baseline/{compare-baselines,measure-hardware-baseline,
phase6_constrained_tuning}.py, kernel/config/{check_verity_sig,
merge_hardware_config}.py, and kernel/sysext/{build-gpu-sysext,
verify-gpu-sysext}.py (host-only, zero network, zero QEMU)."""

from __future__ import annotations

import errno
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[3]

ALL_TARGETS = (
    "kernel/baseline/compare-baselines.py",
    "kernel/baseline/measure-hardware-baseline.py",
    "kernel/baseline/phase6_constrained_tuning.py",
    "kernel/config/check_verity_sig.py",
    "kernel/config/merge_hardware_config.py",
    "kernel/sysext/build-gpu-sysext.py",
    "kernel/sysext/verify-gpu-sysext.py",
)

WRITER_TARGETS = (
    "kernel/baseline/compare-baselines.py",
    "kernel/baseline/measure-hardware-baseline.py",
    "kernel/baseline/phase6_constrained_tuning.py",
    "kernel/config/merge_hardware_config.py",
    "kernel/sysext/build-gpu-sysext.py",
)


def _load_module(rel: str):
    path = REPO / rel
    mod_name = "wcos_parity_" + re.sub(r"[^a-zA-Z0-9_]", "_", rel)
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run_py(
    script: Path,
    args: list[str],
    *,
    cwd: Path,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["HOME"] = "/nonexistent"
    return subprocess.run(
        [sys.executable, str(script), *args],
        text=True,
        capture_output=True,
        env=env,
        cwd=str(cwd),
        timeout=30,
        check=False,
    )


class TestStaticAndHelperParity(unittest.TestCase):
    def test_spdx_executable_and_unified_guards(self) -> None:
        for rel in ALL_TARGETS:
            with self.subTest(script=rel):
                p = REPO / rel
                self.assertTrue(p.is_file())
                self.assertTrue(bool(p.stat().st_mode & 0o111), f"{rel} not +x")
                text = p.read_text(encoding="utf-8")
                m = re.search(r"SPDX-License-Identifier:\s*(\S+)", text[:400])
                self.assertIsNotNone(m)
                assert m is not None
                self.assertEqual(m.group(1), "MPL-2.0")
                self.assertIn('home|Users|run[/\\\\]media|media|mnt', text)
                self.assertIn("[A-Za-z]:[/\\\\]+Users[/\\\\]+", text)
                self.assertIn("0o444", text)
                self.assertIn('replace("\\\\", "/")', text)
                if rel in WRITER_TARGETS:
                    self.assertIn("ST_RDONLY", text)
                    self.assertIn("0o222", text)
                    self.assertIn("is_symlink()", text)
                    self.assertIn("EOPNOTSUPP", text)

    def test_unified_pii_scrubbing_all_seven_modules(self) -> None:
        samples = [
            ("/home/alice_secret/a", "alice_secret"),
            ("/Users/bob_secret/b", "bob_secret"),
            ("/run/media/carol_secret/usb/c", "carol_secret"),
            ("/media/dave_secret/d", "dave_secret"),
            ("/mnt/eve_secret/e", "eve_secret"),
            (r"C:\Users\frank_secret\f", "frank_secret"),
            (r"C:\\Users\\grace_secret\\g", "grace_secret"),
            ("D:/Users/heidi_secret/h", "heidi_secret"),
        ]
        for rel in ALL_TARGETS:
            mod = _load_module(rel)
            with self.subTest(script=rel):
                for raw, secret in samples:
                    scrubbed = mod._redact_user_path(raw)
                    self.assertNotIn(secret, scrubbed, f"{rel} leaked {secret}: {scrubbed}")
                    self.assertIn("[REDACTED]", scrubbed)

    def test_fat32_tolerant_fchmod_all_five_writers(self) -> None:
        for rel in WRITER_TARGETS:
            mod = _load_module(rel)
            with self.subTest(script=rel):
                for code in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL):
                    with mock.patch("os.fchmod", side_effect=OSError(code, "fat32")):
                        mod._best_effort_fchmod(99, 0o600)
                with mock.patch("os.fchmod", side_effect=OSError(errno.EIO, "io")):
                    with self.assertRaises(OSError):
                        mod._best_effort_fchmod(99, 0o600)


class TestCleanNonGitArchiveLiveFailClosedParity(unittest.TestCase):
    def _make_clean_export(self, root: Path) -> Path:
        export = root / "wcos-archive"
        for rel in ALL_TARGETS:
            dst = export / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO / rel, dst)
        self.assertFalse((export / ".git").exists())
        return export

    def test_baseline_scripts_clean_archive_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tpath = Path(td)
            export = self._make_clean_export(tpath)

            ro_parent = tpath / "ro_base"
            ro_parent.mkdir()
            nested_out = ro_parent / "sub" / "out.md"

            unr = tpath / "unreadable.json"
            unr.write_text("{}", encoding="utf-8")
            unr.chmod(0o000)

            fifo = tpath / "in.fifo"
            os.mkfifo(fifo)

            try:
                # 1. compare-baselines.py
                cb = export / "kernel/baseline/compare-baselines.py"
                res = _run_py(cb, [r"C:\Users\alice\..\in.json"], cwd=export)
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertNotIn("alice", res.stderr)
                self.assertIn("[REDACTED]", res.stderr)

                res = _run_py(cb, ["/mnt/bob/../in.json"], cwd=export)
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertNotIn("bob", res.stderr)
                self.assertIn("[REDACTED]", res.stderr)

                res = _run_py(cb, [str(unr), "--out", str(tpath / "x.md")], cwd=export)
                self.assertEqual(res.returncode, 2, res.stderr)

                res = _run_py(cb, [str(fifo), "--out", str(tpath / "x.md")], cwd=export)
                self.assertEqual(res.returncode, 2, res.stderr)

                # 2. measure-hardware-baseline.py
                mh = export / "kernel/baseline/measure-hardware-baseline.py"
                res = _run_py(mh, ["--from-log", "D:/Users/carol/../serial.log"], cwd=export)
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertNotIn("carol", res.stderr)
                self.assertIn("[REDACTED]", res.stderr)

                res = _run_py(mh, ["--from-log", str(unr)], cwd=export)
                self.assertEqual(res.returncode, 2, res.stderr)

                res = _run_py(mh, ["--from-log", str(fifo)], cwd=export)
                self.assertEqual(res.returncode, 2, res.stderr)

                valid_log = tpath / "serial.log"
                valid_log.write_text("Linux version 7.3.9-wcos\n", encoding="utf-8")
                ro_parent.chmod(0o555)
                try:
                    res = _run_py(
                        mh,
                        ["--from-log", str(valid_log), "--json-out", str(ro_parent / "sub" / "out.json")],
                        cwd=export,
                    )
                    self.assertEqual(res.returncode, 2, res.stderr)
                    self.assertEqual(list(ro_parent.iterdir()), [])
                finally:
                    ro_parent.chmod(0o755)

                # 3. phase6_constrained_tuning.py
                ct = export / "kernel/baseline/phase6_constrained_tuning.py"
                res = _run_py(ct, ["--baseline-dir", r"/mnt/dave\..\base"], cwd=export)
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertNotIn("dave", res.stderr)
                self.assertIn("[REDACTED]", res.stderr)

                bdir = tpath / "bdir"
                bdir.mkdir()
                wt = bdir / "wall_times.txt"
                wt.write_text("before 1000\n", encoding="utf-8")
                wt.chmod(0o000)
                try:
                    res = _run_py(ct, ["--baseline-dir", str(bdir)], cwd=export)
                    self.assertEqual(res.returncode, 2, res.stderr)
                finally:
                    wt.chmod(0o644)

                res = _run_py(ct, ["--baseline-dir", str(fifo)], cwd=export)
                self.assertEqual(res.returncode, 2, res.stderr)

                ro_parent.chmod(0o555)
                try:
                    res = _run_py(
                        ct,
                        ["--baseline-dir", str(bdir), "--out", str(nested_out)],
                        cwd=export,
                    )
                    self.assertEqual(res.returncode, 2, res.stderr)
                    self.assertEqual(list(ro_parent.iterdir()), [])
                finally:
                    ro_parent.chmod(0o755)
            finally:
                unr.chmod(0o644)

    def test_config_and_sysext_scripts_clean_archive_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tpath = Path(td)
            export = self._make_clean_export(tpath)

            ro_parent = tpath / "ro_cfg"
            ro_parent.mkdir()

            unr = tpath / "unr.cfg"
            unr.write_text("CONFIG_FOO=y\n", encoding="utf-8")
            unr.chmod(0o000)

            fifo = tpath / "cfg.fifo"
            os.mkfifo(fifo)

            base_cfg = tpath / "base.config"
            base_cfg.write_text("CONFIG_A=y\n", encoding="utf-8")
            frags_dir = tpath / "frags"
            frags_dir.mkdir()
            (frags_dir / "01-net.config").write_text("CONFIG_B=m\n", encoding="utf-8")

            mods_dir = tpath / "mods"
            mods_dir.mkdir()
            (mods_dir / "dummy.ko").write_bytes(b"\x7fELF" + b"\x00" * 60)

            try:
                # 4. check_verity_sig.py
                cv = export / "kernel/config/check_verity_sig.py"
                res = _run_py(cv, [r"C:\Users\eve\..\wcos.config"], cwd=export)
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertNotIn("eve", res.stderr)
                self.assertIn("[REDACTED]", res.stderr)

                res = _run_py(cv, [str(unr)], cwd=export)
                self.assertEqual(res.returncode, 2, res.stderr)

                res = _run_py(cv, [str(fifo)], cwd=export)
                self.assertEqual(res.returncode, 2, res.stderr)

                # 5. merge_hardware_config.py
                mc = export / "kernel/config/merge_hardware_config.py"
                res = _run_py(mc, ["--base", r"/mnt/frank\..\wcos.config", "--check"], cwd=export)
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertNotIn("frank", res.stderr)
                self.assertIn("[REDACTED]", res.stderr)

                res = _run_py(mc, ["--base", str(unr), "--fragments-dir", str(frags_dir), "--check"], cwd=export)
                self.assertEqual(res.returncode, 2, res.stderr)

                ro_parent.chmod(0o555)
                try:
                    res = _run_py(
                        mc,
                        [
                            "--base", str(base_cfg),
                            "--fragments-dir", str(frags_dir),
                            "--merge",
                            "--out", str(ro_parent / "sub" / "merged.config"),
                        ],
                        cwd=export,
                    )
                    self.assertEqual(res.returncode, 2, res.stderr)
                    self.assertEqual(list(ro_parent.iterdir()), [])
                finally:
                    ro_parent.chmod(0o755)

                # 6. build-gpu-sysext.py
                bg = export / "kernel/sysext/build-gpu-sysext.py"
                res = _run_py(
                    bg,
                    [
                        "--branch", "nvidia-open",
                        "--driver-version", "570.124",
                        "--kernel-release", "7.3.9-wcos",
                        "--modules-dir", str(mods_dir),
                        "--output-dir", r"D:/Users/grace/../out",
                        "--format", "dir",
                    ],
                    cwd=export,
                )
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertNotIn("grace", res.stderr)
                self.assertIn("[REDACTED]", res.stderr)

                res = _run_py(
                    bg,
                    [
                        "--branch", "nvidia-open",
                        "--driver-version", "570.124",
                        "--kernel-release", "7.3.9-wcos",
                        "--modules-dir", str(mods_dir),
                        "--abi-file", str(unr),
                        "--output-dir", str(tpath / "out_abi"),
                        "--format", "dir",
                    ],
                    cwd=export,
                )
                self.assertEqual(res.returncode, 2, res.stderr)

                ro_parent.chmod(0o555)
                try:
                    res = _run_py(
                        bg,
                        [
                            "--branch", "nvidia-open",
                            "--driver-version", "570.124",
                            "--kernel-release", "7.3.9-wcos",
                            "--modules-dir", str(mods_dir),
                            "--output-dir", str(ro_parent / "sub" / "sysext_out"),
                            "--format", "dir",
                        ],
                        cwd=export,
                    )
                    self.assertEqual(res.returncode, 2, res.stderr)
                    self.assertEqual(list(ro_parent.iterdir()), [])
                finally:
                    ro_parent.chmod(0o755)

                # 7. verify-gpu-sysext.py
                vg = export / "kernel/sysext/verify-gpu-sysext.py"
                res = _run_py(vg, [r"/mnt/heidi\..\gpu.raw"], cwd=export)
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertNotIn("heidi", res.stderr)
                self.assertIn("[REDACTED]", res.stderr)

                res = _run_py(vg, [str(unr)], cwd=export)
                self.assertNotEqual(res.returncode, 0, res.stdout + res.stderr)

                res = _run_py(vg, ["--abi-file", str(unr), str(base_cfg)], cwd=export)
                self.assertEqual(res.returncode, 2, res.stderr)

                res = _run_py(vg, [str(fifo)], cwd=export)
                self.assertEqual(res.returncode, 2, res.stderr)
            finally:
                unr.chmod(0o644)


if __name__ == "__main__":
    unittest.main()
