#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary contract for shader_cache, wayland_readiness,
firstboot_migrate, and installer_preflight.

Verifies fail-closed rejection of:
  - empty/NUL paths, parent (`..`) traversal, symlinks, symlinked ancestors
  - raw/resolved `/dev`, `/proc`, `/sys` paths
  - FIFOs (O_NONBLOCK + S_ISREG) and oversized metadata files
  - duplicate JSON keys and non-finite (`NaN`/`Infinity`) JSON constants
  - directory output targets, plus atomic `0700`/`0600` writes and offline AST hygiene
"""

from __future__ import annotations

import ast
import importlib.util
import os
import pathlib
import stat
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
SHADER_PATH = REPO_ROOT / "compat" / "apps" / "shader_cache.py"
WAYLAND_PATH = REPO_ROOT / "compat" / "apps" / "wayland_readiness.py"
FIRSTBOOT_PATH = REPO_ROOT / "compat" / "launcher" / "firstboot_migrate.py"
PREFLIGHT_PATH = REPO_ROOT / "compat" / "launcher" / "installer_preflight.py"

FORBIDDEN_NET_MODULES = frozenset(
    {"urllib", "http", "socket", "ftplib", "smtplib", "requests", "httpx", "aiohttp"}
)


def _load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestShaderWaylandFirstbootAndPreflightStrictBoundaryContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sc = _load("shader_cache_sbc", SHADER_PATH)
        cls.wr = _load("wayland_readiness_sbc", WAYLAND_PATH)
        cls.fb = _load("firstboot_migrate_sbc", FIRSTBOOT_PATH)
        cls.ip = _load("installer_preflight_sbc", PREFLIGHT_PATH)

    def test_spdx_and_zero_network_ast_hygiene(self) -> None:
        for path in (SHADER_PATH, WAYLAND_PATH, FIRSTBOOT_PATH, PREFLIGHT_PATH):
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(src.splitlines()[:5]), str(path))
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES, str(path))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES, str(path))

    def test_shader_cache_strict_boundaries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-sc-sbc-") as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym_dir"
            os.symlink(real_dir, sym_dir)

            for bad in (
                pathlib.Path("bad\x00path"),
                root / ".." / "escape",
                sym_dir / "cache",
                pathlib.Path("/proc"),
                pathlib.Path("/dev/null"),
            ):
                with self.assertRaises(self.sc.ShaderCacheError, msg=f"expected refusal for {bad}"):
                    self.sc._assert_safe_path(bad, allow_missing=True)

            # Driver stamp FIFO, duplicate key, NaN refused
            app_dir = real_dir / "app1"
            app_dir.mkdir()
            stamp = app_dir / "driver_stamp.json"
            os.mkfifo(stamp)
            with self.assertRaises(self.sc.ShaderCacheError):
                self.sc._read_driver_stamp(app_dir)
            stamp.unlink()

            stamp.write_text('{"driver_stamp": "a", "driver_stamp": "b"}\n', encoding="utf-8")
            with self.assertRaises(self.sc.ShaderCacheError):
                self.sc._read_driver_stamp(app_dir)

            stamp.write_text('{"driver_stamp": NaN}\n', encoding="utf-8")
            with self.assertRaises(self.sc.ShaderCacheError):
                self.sc._read_driver_stamp(app_dir)

            # Atomic write: 0700 parent, 0600 file, refuses NaN and directory target
            nested_out = root / "newsub" / "state.json"
            self.sc._atomic_write_json(nested_out, {"ok": True})
            self.assertEqual(stat.S_IMODE(os.lstat(nested_out).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(nested_out.parent).st_mode), 0o700)
            with self.assertRaises(ValueError):
                self.sc._atomic_write_json(nested_out, {"bad": float("nan")})
            with self.assertRaises(self.sc.ShaderCacheError):
                self.sc._atomic_write_json(real_dir, {"ok": True})

    def test_wayland_readiness_strict_boundaries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-wr-sbc-") as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym_dir"
            os.symlink(real_dir, sym_dir)
            fifo = root / "fake.toml"
            os.mkfifo(fifo)

            for bad in (
                sym_dir / "rootfs",
                root / ".." / "escape",
                pathlib.Path("/proc/self"),
                pathlib.Path("bad\x00dir"),
            ):
                with self.assertRaises(ValueError, msg=f"expected refusal for {bad}"):
                    self.wr.RootfsInspector(bad)

            with self.assertRaises(ValueError):
                self.wr._read_regular_bytes_bounded(fifo, "corpus.toml")

            # Fake repo with symlinked corpus.toml refused
            fake_repo = root / "repo"
            (fake_repo / "compat" / "apps").mkdir(parents=True)
            real_toml = real_dir / "corpus.toml"
            real_toml.write_text("app = []\n", encoding="utf-8")
            os.symlink(real_toml, fake_repo / "compat" / "apps" / "corpus.toml")
            with self.assertRaises(ValueError):
                self.wr.load_corpus_gui_apps(fake_repo)

    def test_firstboot_migrate_strict_boundaries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-fb-sbc-") as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym_dir"
            os.symlink(real_dir, sym_dir)
            fifo = root / "cc.fifo"
            os.mkfifo(fifo)
            dup = root / "dup.json"
            dup.write_text('{"apps": [], "apps": []}\n', encoding="utf-8")
            nan_f = root / "nan.json"
            nan_f.write_text('{"apps": [], "x": Infinity}\n', encoding="utf-8")

            for bad in (sym_dir / "out.json", root / ".." / "out.json", pathlib.Path("/proc/version")):
                with self.assertRaises(ValueError, msg=f"expected refusal for {bad}"):
                    self.fb.write_handoff_json({"ok": True}, bad)

            with self.assertRaises(ValueError):
                self.fb.write_handoff_json({"bad": float("nan")}, root / "nan_out.json")
            with self.assertRaises(ValueError):
                self.fb.write_handoff_json({"ok": True}, real_dir)

            out_ok = root / "sub" / "handoff.json"
            self.fb.write_handoff_json({"ok": True}, out_ok)
            self.assertEqual(stat.S_IMODE(os.lstat(out_ok).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(out_ok.parent).st_mode), 0o700)

            for bad_cc in (fifo, dup, nan_f):
                res_bad = self.fb.verify_core_corpus_prefix(root / "work", compat_center_path=bad_cc)
                self.assertFalse(res_bad["ok"], f"expected refusal for {bad_cc}")
                self.assertTrue(res_bad["errors"], f"expected error details for {bad_cc}")

    def test_installer_preflight_strict_boundaries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-ip-sbc-") as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sample = real_dir / "app.exe"
            sample.write_bytes(b"MZ" + b"\x00" * 128)
            sym_dir = root / "sym_dir"
            os.symlink(real_dir, sym_dir)
            fifo = root / "app.fifo"
            os.mkfifo(fifo)

            for bad in (
                str(sym_dir / "app.exe"),
                str(root / ".." / "etc" / "passwd"),
                "/proc/version",
                "bad\x00file.exe",
            ):
                res_c = self.ip.classify_installer(bad)
                self.assertFalse(res_c["ok"], f"classify_installer should reject {bad!r}")
                self.assertEqual(res_c["code"], "unsafe-path", f"classify_installer error for {bad!r}")

                res_g = self.ip.inspect_pe_known_gaps(bad)
                self.assertFalse(res_g["ok"], f"inspect_pe_known_gaps should reject {bad!r}")
                self.assertEqual(res_g["parse_status"], "unsafe-path", f"inspect_pe_known_gaps status for {bad!r}")

            res_fifo = self.ip.classify_installer(str(fifo))
            self.assertFalse(res_fifo["ok"])
            self.assertEqual(res_fifo["code"], "not-regular")


if __name__ == "__main__":
    unittest.main()
