#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only fail-closed boundary contract for compat_cli, compat_profile, gen_compat_center, and gpu_tiers."""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import py_compile
import stat
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
APPS_DIR = REPO_ROOT / "compat" / "apps"

TARGETS = (
    APPS_DIR / "compat_cli.py",
    APPS_DIR / "compat_profile.py",
    APPS_DIR / "gen_compat_center.py",
    APPS_DIR / "gpu_tiers.py",
)

FORBIDDEN_NET_MODULES = frozenset(
    {
        "urllib",
        "urllib.request",
        "urllib.parse",
        "http",
        "http.client",
        "socket",
        "requests",
        "httpx",
        "aiohttp",
        "ftplib",
        "smtplib",
        "xmlrpc",
    }
)


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class CliProfileCenterGenAndGpuTiersBoundaryContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.compat_cli = _load("wcos_compat_cli_boundary", APPS_DIR / "compat_cli.py")
        cls.compat_profile = _load("wcos_compat_profile_boundary", APPS_DIR / "compat_profile.py")
        cls.gen_compat_center = _load("wcos_gen_compat_center_boundary", APPS_DIR / "gen_compat_center.py")
        cls.gpu_tiers = _load("wcos_gpu_tiers_boundary", APPS_DIR / "gpu_tiers.py")

    def test_01_spdx_py_compile_zero_network_and_zero_shell_true(self) -> None:
        for path in TARGETS:
            text = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:320], msg=str(path))
            py_compile.compile(str(path), doraise=True)
            tree = ast.parse(text, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(alias.name, FORBIDDEN_NET_MODULES, msg=f"{path}: {alias.name}")
                        self.assertNotIn(top, FORBIDDEN_NET_MODULES, msg=f"{path}: {top}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(node.module, FORBIDDEN_NET_MODULES, msg=f"{path}: {node.module}")
                    self.assertNotIn(top, FORBIDDEN_NET_MODULES, msg=f"{path}: {top}")
                elif isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            self.fail(f"shell=True forbidden in {path}:{node.lineno}")

    def test_02_compat_cli_boundary_refusals_and_strict_json(self) -> None:
        cli = self.compat_cli
        with tempfile.TemporaryDirectory(prefix="wcos-cli-boundary-") as td:
            root = Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            cc = real_dir / "compat_center.json"
            cc.write_text('{"apps": []}\n', encoding="utf-8")

            link_file = root / "cc_link.json"
            link_file.symlink_to(cc)
            with self.assertRaises(ValueError):
                cli._load_compat_center(link_file)

            link_dir = root / "linkdir"
            link_dir.symlink_to(real_dir)
            with self.assertRaises(ValueError):
                cli._load_compat_center(link_dir / "compat_center.json")

            with self.assertRaises(ValueError):
                cli._load_compat_center(real_dir / ".." / "real" / "compat_center.json")

            for forbidden in (Path("/dev/null"), Path("/proc/version"), Path("/sys/kernel/notes")):
                with self.assertRaises(ValueError):
                    cli._load_compat_center(forbidden)

            # Duplicate JSON key & NaN constant refused
            dup = real_dir / "dup.json"
            dup.write_text('{"apps": [], "apps": []}\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                cli._load_compat_center(dup)

            nan_cc = real_dir / "nan.json"
            nan_cc.write_text('{"apps": [NaN]}\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                cli._load_compat_center(nan_cc)

            # Broken symlink crashes_dir must fail closed instead of returning []
            broken_crashes = root / "broken_crashes"
            broken_crashes.symlink_to(root / "missing_crashes_target")
            with self.assertRaises(ValueError):
                cli._load_recent_crashes(broken_crashes)

    def test_03_compat_profile_boundary_refusals_strict_json_and_atomic_write(self) -> None:
        cp = self.compat_profile
        with tempfile.TemporaryDirectory(prefix="wcos-cp-boundary-") as td:
            root = Path(td)
            pdir = root / "profiles"
            prof = cp.default_profile("7zip-24.09-x64")
            saved = cp.save_profile(pdir, prof)
            self.assertEqual(stat.S_IMODE(pdir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(saved.stat().st_mode), 0o600)

            link_dir = root / "linkprofiles"
            link_dir.symlink_to(pdir)
            with self.assertRaises(cp.ProfileError):
                cp.load_profile(link_dir, "7zip-24.09-x64")
            with self.assertRaises(cp.ProfileError):
                cp.save_profile(link_dir, prof)
            with self.assertRaises(cp.ProfileError):
                cp.load_profile(pdir / ".." / "profiles", "7zip-24.09-x64")

            for forbidden in (Path("/dev/shm"), Path("/proc/self"), Path("/sys/kernel")):
                with self.assertRaises(cp.ProfileError):
                    cp.save_profile(forbidden, prof)

            # Duplicate JSON key & NaN refused
            saved.write_text('{"app_id": "7zip-24.09-x64", "app_id": "7zip-24.09-x64"}\n', encoding="utf-8")
            with self.assertRaises(cp.ProfileError):
                cp.load_profile(pdir, "7zip-24.09-x64")

            saved.write_text('{"app_id": "7zip-24.09-x64", "schema_version": NaN}\n', encoding="utf-8")
            with self.assertRaises(cp.ProfileError):
                cp.load_profile(pdir, "7zip-24.09-x64")

    def test_04_gen_compat_center_boundary_refusals_and_atomic_write(self) -> None:
        gcc = self.gen_compat_center
        # Live --check passes
        self.assertEqual(gcc.main(["--check"]), 0)

        with tempfile.TemporaryDirectory(prefix="wcos-gcc-boundary-") as td:
            root = Path(td)
            real_dir = root / "out"
            real_dir.mkdir()
            link_dir = root / "linkout"
            link_dir.symlink_to(real_dir)

            # Symlinked corpus refused (exit 2)
            sym_corpus = root / "corpus_link.toml"
            sym_corpus.symlink_to(gcc.CORPUS)
            self.assertEqual(gcc.main(["--corpus", str(sym_corpus), "--check"]), 2)

            # Malformed TOML refused (exit 2)
            bad_toml = root / "bad.toml"
            bad_toml.write_text("[[app\nbroken = [", encoding="utf-8")
            self.assertEqual(gcc.main(["--corpus", str(bad_toml), "--check"]), 2)

            # '..' traversal, symlinked ancestor, and /dev|/proc|/sys refused on --write
            self.assertEqual(
                gcc.main(["--out", str(link_dir / "status.md"), "--write"]),
                2,
            )
            self.assertEqual(
                gcc.main(["--out", str(real_dir / ".." / "out" / "status.md"), "--write"]),
                2,
            )
            for forbidden in ("/dev/null", "/proc/version", "/sys/kernel/notes"):
                self.assertEqual(gcc.main(["--out", forbidden, "--write"]), 2)

            # Clean atomic --write succeeds with zero temp residue
            out_md = real_dir / "STATUS.md"
            out_json = real_dir / "compat_center.json"
            self.assertEqual(gcc.main(["--out", str(out_md), "--data", str(out_json), "--write"]), 0)
            self.assertTrue(out_md.is_file() and out_json.is_file())
            self.assertEqual(sorted(p.name for p in real_dir.iterdir()), ["STATUS.md", "compat_center.json"])

    def test_05_gpu_tiers_hwcheck_boundary_and_strict_json(self) -> None:
        gt = self.gpu_tiers
        with tempfile.TemporaryDirectory(prefix="wcos-gt-boundary-") as td:
            root = Path(td)
            real_dir = root / "hw"
            real_dir.mkdir()
            valid = real_dir / "hwcheck.json"
            valid.write_text(
                json.dumps({"gpus": {"best_tier": "Full", "devices": [{"tier": "Full", "name": "TestGPU"}]}}),
                encoding="utf-8",
            )
            parsed = gt.read_hwcheck_report(valid)
            self.assertEqual(parsed["best_tier"], "Full")

            # Symlink target, symlinked ancestor, '..', /dev|/proc|/sys refused
            sym = root / "hw_link.json"
            sym.symlink_to(valid)
            with self.assertRaises((OSError, ValueError)):
                gt.read_hwcheck_report(sym)

            link_dir = root / "linkhw"
            link_dir.symlink_to(real_dir)
            with self.assertRaises(ValueError):
                gt.read_hwcheck_report(link_dir / "hwcheck.json")

            with self.assertRaises(ValueError):
                gt.read_hwcheck_report(real_dir / ".." / "hw" / "hwcheck.json")

            for forbidden in (Path("/dev/null"), Path("/proc/version"), Path("/sys/kernel/notes")):
                with self.assertRaises(ValueError):
                    gt.read_hwcheck_report(forbidden)

            # Duplicate key & NaN constant refused
            dup = real_dir / "dup.json"
            dup.write_text('{"gpus": {"best_tier": "Full", "best_tier": "Unsupported"}}', encoding="utf-8")
            with self.assertRaises(ValueError):
                gt.read_hwcheck_report(dup)

            nan_hw = real_dir / "nan.json"
            nan_hw.write_text('{"gpus": {"best_tier": "Full", "vram_mb": NaN}}', encoding="utf-8")
            with self.assertRaises(ValueError):
                gt.read_hwcheck_report(nan_hw)


if __name__ == "__main__":
    unittest.main()
