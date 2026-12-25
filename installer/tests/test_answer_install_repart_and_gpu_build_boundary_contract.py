# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560 and WCOS contributors.
"""Host-only boundary contract tests for installer/answer_file.py,
installer/install_plan.py, installer/repart_validate.py, and
kernel/sysext/build-gpu-sysext.py.

Covers:
  - Symlink, symlinked-ancestor, '..' traversal, FIFO, and /dev|/proc|/sys refusal
  - Strict duplicate-key and non-finite (NaN/Infinity) JSON rejection
  - Bounded O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC regular-file reads
  - 0600/0700 atomic writes for install_plan metadata and GPU sysext sidecars
  - Zero network imports, zero shell=True, strict MPL-2.0 SPDX headers
"""

from __future__ import annotations

import ast
import importlib.util
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from installer import answer_file as af
from installer import install_plan as ip
from installer import repart_validate as rv

TARGETS = [
    REPO_ROOT / "installer" / "answer_file.py",
    REPO_ROOT / "installer" / "install_plan.py",
    REPO_ROOT / "installer" / "repart_validate.py",
    REPO_ROOT / "kernel" / "sysext" / "build-gpu-sysext.py",
]

NETWORK_MODULES = {
    "socket", "http", "urllib", "requests", "ftplib", "smtplib",
    "ssl", "xmlrpc", "aiohttp", "httpx", "paramiko",
}


def _load_build_gpu_sysext():
    mod_path = REPO_ROOT / "kernel" / "sysext" / "build-gpu-sysext.py"
    spec = importlib.util.spec_from_file_location("wcos_build_gpu_sysext_test", mod_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestAnswerInstallRepartAndGpuBuildBoundaryContract(unittest.TestCase):
    def test_spdx_zero_network_and_no_shell_true(self) -> None:
        for path in TARGETS:
            text = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:400], str(path))
            tree = ast.parse(text, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], NETWORK_MODULES, str(path))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], NETWORK_MODULES, str(path))
                elif isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant):
                            self.assertFalse(kw.value.value, f"shell=True forbidden in {path}")

    def test_answer_file_refuses_traversal_symlink_ancestor_fifo_and_dev(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-af-bnd-") as tmp:
            root = Path(tmp)
            real_dir = root / "real"
            real_dir.mkdir()
            valid = real_dir / "answer.toml"
            valid.write_text('schema_version = 1\n', encoding="utf-8")

            link_dir = root / "linkdir"
            link_dir.symlink_to(real_dir)
            with self.assertRaises(af.AnswerFileError):
                af.read_safe_regular_text(link_dir / "answer.toml")

            with self.assertRaises(af.AnswerFileError):
                af.read_safe_regular_text(real_dir / ".." / "real" / "answer.toml")

            fifo = root / "pipe.toml"
            os.mkfifo(fifo)
            with self.assertRaises(af.AnswerFileError):
                af.read_safe_regular_text(fifo)

            with self.assertRaises(af.AnswerFileError):
                af.read_safe_regular_text(Path("/proc/version"))

    def test_install_plan_strict_json_and_0600_0700_atomic_write(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-ip-bnd-") as tmp:
            root = Path(tmp)
            dup = root / "dup.json"
            dup.write_text('{"total_bytes": 100, "total_bytes": 200}\n', encoding="utf-8")
            with self.assertRaises(ip.InstallPlanError):
                ip.load_disk_fixture_json(dup)

            nan_f = root / "nan.json"
            nan_f.write_text('{"total_bytes": NaN, "free_bytes": 0, "partitions": []}\n', encoding="utf-8")
            with self.assertRaises(ip.InstallPlanError):
                ip.load_disk_fixture_json(nan_f)

            meta_dir = root / "meta"
            written = ip._atomic_write_json(meta_dir, "plan.json", {"ok": True})
            self.assertEqual(stat.S_IMODE(meta_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(written.stat().st_mode), 0o600)

            real_dir = root / "real_meta"
            real_dir.mkdir()
            link_dir = root / "link_meta"
            link_dir.symlink_to(real_dir)
            with self.assertRaises(ip.InstallPlanError):
                ip._atomic_write_json(link_dir / "sub", "plan.json", {"ok": True})
            with self.assertRaises(ip.InstallPlanError):
                ip._atomic_write_json(root / "a" / ".." / "meta", "plan.json", {"ok": True})
            with self.assertRaises(ip.InstallPlanError):
                ip._atomic_write_json(meta_dir, "../escape.json", {"ok": True})

    def test_repart_validate_refuses_fifo_traversal_and_symlink_ancestor(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-rv-bnd-") as tmp:
            root = Path(tmp)
            real_dir = root / "real"
            real_dir.mkdir()
            conf = real_dir / "10-esp.conf"
            conf.write_text("[Partition]\nType=esp\n", encoding="utf-8")

            link_dir = root / "linkdir"
            link_dir.symlink_to(real_dir)
            with self.assertRaises(ValueError):
                rv.parse_repart_file(link_dir / "10-esp.conf")
            with self.assertRaises(ValueError):
                rv.parse_repart_file(real_dir / ".." / "real" / "10-esp.conf")

            fifo = root / "10-fifo.conf"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                rv.parse_repart_file(fifo)

            with self.assertRaises(rv.UnsafeTargetError):
                rv.assert_safe_temp_image_path(link_dir / "sub" / "disk.img")
            with self.assertRaises(rv.UnsafeTargetError):
                rv.assert_safe_temp_image_path(real_dir / ".." / "disk.img")

    def test_build_gpu_sysext_refuses_unsafe_paths_and_writes_0600_sidecar(self) -> None:
        mod = _load_build_gpu_sysext()
        with tempfile.TemporaryDirectory(prefix="wcos-bgs-bnd-") as tmp:
            root = Path(tmp)
            mods = root / "mods"
            mods.mkdir()
            for name in ("nvidia.ko", "nvidia-modeset.ko", "nvidia-drm.ko", "nvidia-uvm.ko"):
                (mods / name).write_bytes(b"fake-ko-" + name.encode("ascii"))

            fifo = root / "abi.fifo"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                mod.sha256_file(fifo)

            link_out = root / "link_out"
            real_out = root / "real_out"
            real_out.mkdir()
            link_out.symlink_to(real_out)

            # CLI refuses symlinked output-dir, '..' traversal, and /dev path
            rc_sym = mod.main([
                "--branch", "nvidia-open",
                "--driver-version", "580.10.01",
                "--kernel-release", "7.3.9-wcos",
                "--modules-dir", str(mods),
                "--output-dir", str(link_out / "sub"),
                "--format", "dir",
            ])
            self.assertEqual(rc_sym, 2)

            rc_trav = mod.main([
                "--branch", "nvidia-open",
                "--driver-version", "580.10.01",
                "--kernel-release", "7.3.9-wcos",
                "--modules-dir", str(mods / ".." / "mods"),
                "--output-dir", str(real_out),
                "--format", "dir",
            ])
            self.assertEqual(rc_trav, 2)

            # Valid dir build produces 0600 atomic manifest sidecar
            rc_ok = mod.main([
                "--branch", "nvidia-open",
                "--driver-version", "580.10.01",
                "--kernel-release", "7.3.9-wcos",
                "--modules-dir", str(mods),
                "--output-dir", str(real_out),
                "--format", "dir",
            ])
            self.assertEqual(rc_ok, 0)
            sidecars = list(real_out.glob("*.manifest.json"))
            self.assertEqual(len(sidecars), 1)
            self.assertEqual(stat.S_IMODE(sidecars[0].stat().st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
