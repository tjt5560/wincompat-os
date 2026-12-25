#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only fail-closed boundary contract tests for:
  - kernel/config/check_verity_sig.py
  - kernel/config/merge_hardware_config.py
  - kernel/preview/check_test_only.py
  - kernel/sysext/verify-gpu-sysext.py

Verifies symlink, symlinked-ancestor, '..' traversal, FIFO, and /dev|/proc|/sys
refusal, bounded O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC reads, duplicate-key and
non-finite JSON rejection, 0600 atomic writes, strict MPL-2.0 SPDX headers,
zero network imports, and zero shell=True subprocess usage.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import pathlib
import stat
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from kernel.config import check_verity_sig as cvs  # noqa: E402
from kernel.config import merge_hardware_config as mhc  # noqa: E402
from kernel.preview import check_test_only as cto  # noqa: E402

_SYSEXT_SPEC = importlib.util.spec_from_file_location(
    "verify_gpu_sysext_mod",
    str(REPO_ROOT / "kernel" / "sysext" / "verify-gpu-sysext.py"),
)
assert _SYSEXT_SPEC is not None and _SYSEXT_SPEC.loader is not None
vgs = importlib.util.module_from_spec(_SYSEXT_SPEC)
_SYSEXT_SPEC.loader.exec_module(vgs)

TARGET_MODULES = (
    REPO_ROOT / "kernel" / "config" / "check_verity_sig.py",
    REPO_ROOT / "kernel" / "config" / "merge_hardware_config.py",
    REPO_ROOT / "kernel" / "preview" / "check_test_only.py",
    REPO_ROOT / "kernel" / "sysext" / "verify-gpu-sysext.py",
)

FORBIDDEN_NET_IMPORTS = {
    "urllib",
    "urllib.request",
    "http",
    "http.client",
    "socket",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "xmlrpc",
    "ssl",
}


class TestVerityHwmergePreviewAndGpuSysextBoundaryContract(unittest.TestCase):
    def test_spdx_zero_network_and_zero_shell_true_ast(self) -> None:
        for mod_path in TARGET_MODULES:
            src = mod_path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(src.splitlines()[:5]), str(mod_path))
            tree = ast.parse(src, filename=str(mod_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(alias.name, FORBIDDEN_NET_IMPORTS, str(mod_path))
                        self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, str(mod_path))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(node.module, FORBIDDEN_NET_IMPORTS, str(mod_path))
                    self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, str(mod_path))
                elif isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            self.fail(f"shell=True forbidden in {mod_path}")

    def test_check_verity_sig_boundaries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-verity-bnd-") as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            frag = real_dir / "a.config"
            frag.write_text("CONFIG_DM_VERITY=y\n", encoding="utf-8")
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)
            sym_file = real_dir / "sym.config"
            sym_file.symlink_to(frag)
            fifo = real_dir / "pipe.config"
            os.mkfifo(fifo)

            for bad in (
                sym_file,
                sym_dir / "a.config",
                root / "real" / ".." / "real" / "a.config",
                fifo,
                pathlib.Path("/dev/null"),
                pathlib.Path("/proc/version"),
                pathlib.Path("/sys/kernel/ostype"),
            ):
                with self.assertRaises((ValueError, OSError)):
                    cvs.parse([bad])

            # Size cap enforced
            with self.assertRaises(ValueError):
                cvs._read_bounded_text(frag, "fragment", max_bytes=4)

    def test_merge_hardware_config_boundaries_and_atomic_0600(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-hwcfg-bnd-") as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            frag = real_dir / "01-test.config"
            frag.write_text("CONFIG_FOO=m\n", encoding="utf-8")
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)
            sym_file = real_dir / "sym.config"
            sym_file.symlink_to(frag)
            fifo = real_dir / "pipe.config"
            os.mkfifo(fifo)

            # Unsafe fragment reads return structured errors without hanging
            for bad in (
                sym_file,
                sym_dir / "01-test.config",
                root / "real" / ".." / "real" / "01-test.config",
                fifo,
                pathlib.Path("/dev/null"),
                pathlib.Path("/proc/version"),
                pathlib.Path("/sys/kernel/ostype"),
            ):
                opts, errs = mhc.parse_config_fragment(bad)
                self.assertEqual(opts, {})
                self.assertTrue(errs, f"expected error for {bad}")

            # Unsafe hardware_dir refused
            for bad_dir in (sym_dir, root / "real" / ".." / "real", pathlib.Path("/dev"), pathlib.Path("/proc")):
                with self.assertRaises(ValueError):
                    mhc.list_fragments(bad_dir)

            # Atomic 0600 write succeeds on safe path and refuses symlink/ancestor/'..'/dir/system paths
            out_ok = root / "out" / "merged.config"
            mhc.write_atomic(out_ok, "CONFIG_FOO=m\n")
            self.assertEqual(stat.S_IMODE(out_ok.stat().st_mode), 0o600)

            for bad_out in (
                sym_dir / "merged.config",
                root / "out" / ".." / "out" / "merged.config",
                root / "out",
                pathlib.Path("/dev/null"),
                pathlib.Path("/proc/self/mem"),
            ):
                with self.assertRaises(ValueError):
                    mhc.write_atomic(bad_out, "CONFIG_FOO=m\n")

    def test_check_test_only_boundaries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-cto-bnd-") as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            img = real_dir / "disk.img"
            img.write_bytes(b"\x00" * 4096)
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)
            sym_img = real_dir / "sym.img"
            sym_img.symlink_to(img)
            fifo = real_dir / "pipe.img"
            os.mkfifo(fifo)

            for bad in (
                str(sym_img),
                str(sym_dir / "disk.img"),
                str(root / "real" / ".." / "real" / "disk.img"),
                str(fifo),
                "/dev/null",
                "/proc/version",
                "/sys/kernel/ostype",
            ):
                with self.assertRaises((cto.Unreadable, OSError)):
                    cto.read_mib(bad, 0, 1)

            # Invalid read windows fail closed
            with self.assertRaises(cto.Unreadable):
                cto.read_mib(str(img), -1, 1)
            with self.assertRaises(cto.Unreadable):
                cto.read_mib(str(img), 0, 0)
            with self.assertRaises(cto.Unreadable):
                cto.read_mib(str(img), 0, cto.MAX_READ_MIB + 1)

    def test_verify_gpu_sysext_boundaries_and_strict_json(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-sysext-bnd-") as td:
            root = pathlib.Path(td)
            real_dir = root / "wcos-gpu-test"
            real_dir.mkdir()
            sym_dir = root / "sym_sysext"
            sym_dir.symlink_to(real_dir)
            fifo = root / "pipe.raw"
            os.mkfifo(fifo)

            # Unsafe artifact paths fail closed cleanly
            for bad in (
                sym_dir,
                root / "wcos-gpu-test" / ".." / "wcos-gpu-test",
                fifo,
                pathlib.Path("/dev/null"),
                pathlib.Path("/proc/self"),
                pathlib.Path("/sys/class"),
            ):
                rep = vgs.verify_artifact(bad)
                self.assertEqual(rep["status"], "fail", str(bad))

            # Staged dir with duplicate-key / NaN manifest fails closed, and '..' in rel_path is blocked
            ext = "wcos-gpu-test"
            (real_dir / "usr" / "lib" / "extension-release.d").mkdir(parents=True)
            (real_dir / "usr" / "lib" / "modprobe.d").mkdir(parents=True)
            (real_dir / "usr" / "lib" / "modules" / "7.3.9-wcos" / "updates" / "wcos-gpu").mkdir(parents=True)
            (real_dir / "usr" / "share" / "wcos-gpu").mkdir(parents=True)

            (real_dir / "usr" / "lib" / "extension-release.d" / f"extension-release.{ext}").write_text(
                "ID=wcos\nARCHITECTURE=x86-64\nWCOS_GPU_BRANCH=nvidia-open\n"
                "WCOS_GPU_PACKAGE=nvidia-open-wcos\nWCOS_KERNEL_RELEASE=7.3.9-wcos\n",
                encoding="utf-8",
            )
            (real_dir / "usr" / "lib" / "modprobe.d" / "60-wcos-nvidia.conf").write_text(
                "blacklist nouveau\noptions nvidia_drm modeset=1\n",
                encoding="utf-8",
            )
            for mod in ("nvidia", "nvidia-modeset", "nvidia-drm", "nvidia-uvm"):
                (real_dir / "usr" / "lib" / "modules" / "7.3.9-wcos" / "updates" / "wcos-gpu" / f"{mod}.ko.zst").write_bytes(b"stub")

            manifest_path = real_dir / "usr" / "share" / "wcos-gpu" / f"{ext}.manifest.json"
            for bad_json in (
                '{"extension_name": "wcos-gpu-test", "extension_name": "dup"}',
                '{"extension_name": "wcos-gpu-test", "score": NaN}',
                '{"extension_name": "wcos-gpu-test", "score": Infinity}',
            ):
                manifest_path.write_text(bad_json, encoding="utf-8")
                rep = vgs.verify_artifact(real_dir)
                self.assertEqual(rep["status"], "fail")

            # Reader refuses '..' escape attempts inside staged directory
            reader = vgs.SysextReader(real_dir)
            self.assertIsNone(reader.read_bytes("../../etc/passwd"))

            # CLI refuses unsafe --abi-file with exit code 2
            self.assertEqual(vgs.main([str(real_dir), "--abi-file", "/dev/null"]), 2)
            self.assertEqual(vgs.main([str(real_dir), "--abi-file", str(fifo)]), 2)


if __name__ == "__main__":
    unittest.main()
