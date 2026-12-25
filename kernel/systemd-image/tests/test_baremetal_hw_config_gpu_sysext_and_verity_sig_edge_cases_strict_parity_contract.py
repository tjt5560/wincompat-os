#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed edge-case contract tests for
merge_hardware_config.py, build-gpu-sysext.py, verify-gpu-sysext.py, and check_verity_sig.py.
"""

from __future__ import annotations

import ast
import errno
import importlib.util
import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
MERGE_SCRIPT = REPO_ROOT / "kernel" / "config" / "merge_hardware_config.py"
VERITY_SCRIPT = REPO_ROOT / "kernel" / "config" / "check_verity_sig.py"
BUILD_SYSEXT_SCRIPT = REPO_ROOT / "kernel" / "sysext" / "build-gpu-sysext.py"
VERIFY_SYSEXT_SCRIPT = REPO_ROOT / "kernel" / "sysext" / "verify-gpu-sysext.py"


def _load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run_cli(script: pathlib.Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-W", "error::ResourceWarning", str(script), *args],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


def _make_valid_modules(mod_dir: pathlib.Path, readonly: bool = False) -> None:
    mod_dir.mkdir(parents=True, exist_ok=True)
    for stem in ("nvidia", "nvidia-modeset", "nvidia-drm", "nvidia-uvm"):
        f = mod_dir / f"{stem}.ko.zst"
        f.write_bytes(f"fake-{stem}-module-bytes".encode("utf-8"))
        if readonly:
            os.chmod(f, 0o444)


class BaremetalHwConfigGpuSysextAndVeritySigEdgeCasesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.merge_mod = _load_module("merge_hardware_config_bm", MERGE_SCRIPT)
        cls.verity_mod = _load_module("check_verity_sig_bm", VERITY_SCRIPT)
        cls.build_mod = _load_module("build_gpu_sysext_bm", BUILD_SYSEXT_SCRIPT)
        cls.verify_mod = _load_module("verify_gpu_sysext_bm", VERIFY_SYSEXT_SCRIPT)

    # ── 1. merge_hardware_config.py ─────────────────────────────────────────

    def test_merge_hw_config_corrupt_fragment_and_traversal_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            base = REPO_ROOT / "kernel" / "config" / "wcos.config"
            hw_dir = root / "hw"
            hw_dir.mkdir()
            (hw_dir / "bad.config").write_text("NOT_A_VALID_KCONFIG_LINE\n", encoding="utf-8")
            out = root / "merged.config"

            res = _run_cli(
                MERGE_SCRIPT,
                ["--merge", "--base", str(base), "--hardware-dir", str(hw_dir), "--out", str(out), "--json"],
            )
            self.assertEqual(res.returncode, 1)
            self.assertNotIn("Traceback", res.stderr)
            self.assertFalse(out.exists())
            doc = json.loads(res.stdout)
            self.assertFalse(doc["ok"])

            # Path traversal with /home/alice PII is scrubbed
            res2 = _run_cli(
                MERGE_SCRIPT,
                ["--list", "--hardware-dir", "/home/alice/../etc", "--json"],
            )
            self.assertEqual(res2.returncode, 2)
            self.assertNotIn("Traceback", res2.stderr)
            doc2 = json.loads(res2.stdout)
            self.assertFalse(doc2["ok"])
            self.assertNotIn("alice", doc2["errors"][0])
            self.assertIn("[REDACTED]", doc2["errors"][0])

    def test_merge_hw_config_readonly_and_fat32_output_handling(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            ro_dir = root / "home" / "alice" / "ro_out"
            ro_dir.mkdir(parents=True)
            out_file = ro_dir / "merged.config"

            ro_vfs = mock.Mock(f_flag=getattr(os, "ST_RDONLY", 1))
            with mock.patch.object(os, "statvfs", return_value=ro_vfs):
                with self.assertRaisesRegex(ValueError, "read-only"):
                    self.merge_mod.write_atomic(out_file, "CONFIG_X=y\n")
            self.assertEqual(list(ro_dir.iterdir()), [])

            # FAT32/exFAT EOPNOTSUPP on fchmod succeeds cleanly
            with mock.patch.object(os, "fchmod", side_effect=OSError(errno.EOPNOTSUPP, "FAT32")):
                self.merge_mod.write_atomic(out_file, "CONFIG_X=y\n")
            self.assertEqual(out_file.read_text(encoding="utf-8"), "CONFIG_X=y\n")

    def test_merge_hw_config_unreadable_hw_dir_oserror_returns_clean_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            hw_dir = pathlib.Path(td) / "home" / "bob" / "hw"
            hw_dir.mkdir(parents=True)
            buf_out = io.StringIO()
            with (
                mock.patch.object(
                    self.merge_mod,
                    "list_fragments",
                    side_effect=PermissionError(errno.EACCES, "denied", str(hw_dir)),
                ),
                redirect_stdout(buf_out),
            ):
                rc = self.merge_mod.main(["--list", "--hardware-dir", str(hw_dir), "--json"])
            self.assertEqual(rc, 2)
            doc = json.loads(buf_out.getvalue())
            self.assertFalse(doc["ok"])
            self.assertNotIn("bob", doc["errors"][0])
            self.assertIn("[REDACTED]", doc["errors"][0])

    # ── 2. build-gpu-sysext.py ──────────────────────────────────────────────

    def test_build_gpu_sysext_readonly_output_dir_fails_closed_zero_partial_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            mod_dir = root / "mods"
            _make_valid_modules(mod_dir)
            out_dir = root / "home" / "carol" / "ro_out"
            out_dir.mkdir(parents=True)

            ro_vfs = mock.Mock(f_flag=getattr(os, "ST_RDONLY", 1))
            buf_err = io.StringIO()
            with (
                mock.patch.object(os, "statvfs", return_value=ro_vfs),
                redirect_stderr(buf_err),
            ):
                rc = self.build_mod.main([
                    "--branch", "nvidia-open",
                    "--driver-version", "580.95.05",
                    "--kernel-release", "7.3.9-wcos",
                    "--modules-dir", str(mod_dir),
                    "--output-dir", str(out_dir),
                    "--format", "dir",
                ])
            self.assertEqual(rc, 2)
            self.assertNotIn("carol", buf_err.getvalue())
            self.assertIn("[REDACTED]", buf_err.getvalue())
            self.assertEqual(list(out_dir.iterdir()), [])

    def test_build_gpu_sysext_failed_dir_and_raw_builds_leave_zero_partial_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            mod_dir = root / "mods"
            _make_valid_modules(mod_dir)
            userspace = root / "userspace"
            userspace.mkdir()
            # Symlink inside userspace triggers ValueError mid-stage
            (userspace / "bad_link").symlink_to("/etc/hostname")
            out_dir = root / "out"
            out_dir.mkdir()

            res = _run_cli(
                BUILD_SYSEXT_SCRIPT,
                [
                    "--branch", "nvidia-open",
                    "--driver-version", "580.95.05",
                    "--kernel-release", "7.3.9-wcos",
                    "--modules-dir", str(mod_dir),
                    "--userspace-dir", str(userspace),
                    "--output-dir", str(out_dir),
                    "--format", "dir",
                ],
            )
            self.assertEqual(res.returncode, 2)
            self.assertNotIn("Traceback", res.stderr)
            self.assertEqual(list(out_dir.iterdir()), [])

            # Failed mke2fs leaves zero partial .raw or .tmp files
            stage = root / "stage"
            stage.mkdir()
            (stage / "a").write_text("x", encoding="utf-8")
            raw_path = out_dir / "test.raw"
            fake_fail = mock.Mock(returncode=1, stderr="simulated mke2fs error")
            with (
                mock.patch.object(self.build_mod, "find_tool", return_value="/usr/sbin/mke2fs"),
                mock.patch.object(self.build_mod.subprocess, "run", return_value=fake_fail),
            ):
                with self.assertRaises(RuntimeError):
                    self.build_mod.build_ext4_raw(stage, raw_path)
            self.assertEqual(list(out_dir.iterdir()), [])

    def test_build_gpu_sysext_fat32_fchmod_and_0444_modules_succeed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            mod_dir = root / "mods"
            _make_valid_modules(mod_dir, readonly=True)
            out_dir = root / "out"
            out_dir.mkdir()
            buf_out = io.StringIO()
            try:
                with (
                    mock.patch.object(os, "fchmod", side_effect=OSError(errno.EOPNOTSUPP, "FAT32")),
                    redirect_stdout(buf_out),
                ):
                    rc = self.build_mod.main([
                        "--branch", "nvidia-open",
                        "--driver-version", "580.95.05",
                        "--kernel-release", "7.3.9-wcos",
                        "--modules-dir", str(mod_dir),
                        "--output-dir", str(out_dir),
                        "--format", "dir",
                        "--json",
                    ])
                self.assertEqual(rc, 0)
                doc = json.loads(buf_out.getvalue())
                self.assertEqual(doc["status"], "ok")
                self.assertTrue(pathlib.Path(doc["artifact_path"]).is_dir())
            finally:
                for f in mod_dir.iterdir():
                    os.chmod(f, 0o600)

    # ── 3. verify-gpu-sysext.py ─────────────────────────────────────────────

    def test_verify_gpu_sysext_missing_debugfs_fails_closed_without_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            raw_file = pathlib.Path(td) / "wcos-nvidia-open-580.95.05-7.3.9-wcos.raw"
            raw_file.write_bytes(b"not-a-real-ext4")
            with mock.patch.object(self.verify_mod, "find_tool", return_value=None):
                report = self.verify_mod.verify_artifact(raw_file)
            self.assertEqual(report["status"], "fail")
            self.assertTrue(any(c["name"] == "artifact_reader" and not c["ok"] for c in report["checks"]))

    def test_verify_gpu_sysext_corrupt_manifest_and_traversal_pii_redacted(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            mod_dir = root / "mods"
            _make_valid_modules(mod_dir)
            out_dir = root / "out"
            res_build = _run_cli(
                BUILD_SYSEXT_SCRIPT,
                [
                    "--branch", "nvidia-open",
                    "--driver-version", "580.95.05",
                    "--kernel-release", "7.3.9-wcos",
                    "--modules-dir", str(mod_dir),
                    "--output-dir", str(out_dir),
                    "--format", "dir",
                ],
            )
            self.assertEqual(res_build.returncode, 0, res_build.stderr)

            ext_dir = out_dir / "wcos-nvidia-open-580.95.05-7.3.9-wcos"
            mf = ext_dir / "usr" / "share" / "wcos-gpu" / "wcos-nvidia-open-580.95.05-7.3.9-wcos.manifest.json"
            mf.write_text("{corrupt", encoding="utf-8")

            res_v = _run_cli(VERIFY_SYSEXT_SCRIPT, [str(ext_dir), "--json"])
            self.assertEqual(res_v.returncode, 1)
            self.assertNotIn("Traceback", res_v.stderr)
            doc = json.loads(res_v.stdout)
            self.assertEqual(doc["status"], "fail")

            # Path traversal with /home/dave PII is redacted
            res_pii = _run_cli(VERIFY_SYSEXT_SCRIPT, ["/home/dave/../etc/passwd"])
            self.assertEqual(res_pii.returncode, 2)
            self.assertNotIn("Traceback", res_pii.stderr)
            self.assertNotIn("dave", res_pii.stderr)
            self.assertIn("[REDACTED]", res_pii.stderr)

    # ── 4. check_verity_sig.py ──────────────────────────────────────────────

    def test_check_verity_sig_missing_corrupt_traversal_and_missing_dep_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            corrupt = root / "corrupt.config"
            corrupt.write_bytes(b"\xff\xfe\xfd")
            res_corrupt = _run_cli(VERITY_SCRIPT, [str(corrupt)])
            self.assertEqual(res_corrupt.returncode, 2)
            self.assertNotIn("Traceback", res_corrupt.stderr)

            # Traversal with /home/eve PII is redacted
            res_pii = _run_cli(VERITY_SCRIPT, ["/home/eve/../etc/passwd"])
            self.assertEqual(res_pii.returncode, 2)
            self.assertNotIn("Traceback", res_pii.stderr)
            self.assertNotIn("eve", res_pii.stderr)
            self.assertIn("[REDACTED]", res_pii.stderr)

            # Force requested without DM_VERITY_VERIFY_ROOTHASH_SIG fails closed with exit 1
            frag = root / "force_only.config"
            frag.write_text("CONFIG_DM_VERITY=y\nCONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG_FORCE=y\n", encoding="utf-8")
            res_fail = _run_cli(VERITY_SCRIPT, [str(frag)])
            self.assertEqual(res_fail.returncode, 1)
            self.assertNotIn("Traceback", res_fail.stderr)

    # ── 5. Static hygiene (SPDX + zero network imports) ─────────────────────

    def test_spdx_headers_and_zero_network_imports(self) -> None:
        files = (
            MERGE_SCRIPT,
            VERITY_SCRIPT,
            BUILD_SYSEXT_SCRIPT,
            VERIFY_SYSEXT_SCRIPT,
            pathlib.Path(__file__).resolve(),
        )
        forbidden_mods = {"urllib", "requests", "http", "socket", "ftplib", "smtplib", "httpx", "aiohttp"}
        for path in files:
            text = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:300], f"missing MPL-2.0 SPDX in {path.name}")
            tree = ast.parse(text, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        self.assertNotIn(top, forbidden_mods, f"forbidden import {alias.name!r} in {path.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".", 1)[0]
                    self.assertNotIn(top, forbidden_mods, f"forbidden import {node.module!r} in {path.name}")


if __name__ == "__main__":
    unittest.main()
