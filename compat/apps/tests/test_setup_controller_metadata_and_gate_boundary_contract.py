#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only fail-closed boundary contract for setup_manifest, controller_launch, desktop_metadata, and compat_gate."""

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
    APPS_DIR / "setup_manifest.py",
    APPS_DIR / "controller_launch.py",
    APPS_DIR / "desktop_metadata.py",
    APPS_DIR / "compat_gate.py",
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


class SetupControllerMetadataAndGateBoundaryContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.setup_manifest = _load("wcos_setup_manifest_boundary", APPS_DIR / "setup_manifest.py")
        cls.controller_launch = _load("wcos_controller_launch_boundary", APPS_DIR / "controller_launch.py")
        cls.desktop_metadata = _load("wcos_desktop_metadata_boundary", APPS_DIR / "desktop_metadata.py")
        cls.compat_gate = _load("wcos_compat_gate_boundary", APPS_DIR / "compat_gate.py")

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

    def test_02_setup_manifest_boundary_refusals_and_atomic_write(self) -> None:
        sm = self.setup_manifest
        with tempfile.TemporaryDirectory(prefix="wcos-sm-boundary-") as td:
            root = Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            valid = real_dir / "manifest.json"
            manifest = sm.export_manifest(state_root=root / "state")
            sm.write_manifest(manifest, valid)
            self.assertEqual(stat.S_IMODE(valid.stat().st_mode), 0o600)

            # Symlink target, symlinked ancestor, '..' traversal, /dev|/proc|/sys
            link_file = root / "link.json"
            link_file.symlink_to(valid)
            with self.assertRaises(sm.ManifestError):
                sm.load_manifest(link_file)

            link_dir = root / "linkdir"
            link_dir.symlink_to(real_dir)
            with self.assertRaises(sm.ManifestError):
                sm.load_manifest(link_dir / "manifest.json")
            with self.assertRaises(sm.ManifestError):
                sm.write_manifest(manifest, link_dir / "out.json")

            with self.assertRaises(sm.ManifestError):
                sm.load_manifest(real_dir / ".." / "real" / "manifest.json")
            for forbidden in (Path("/dev/null"), Path("/proc/version"), Path("/sys/kernel/notes")):
                with self.assertRaises(sm.ManifestError):
                    sm.load_manifest(forbidden)
                with self.assertRaises(sm.ManifestError):
                    sm.write_manifest(manifest, forbidden)

            # Malformed JSON and NaN constant rejection
            bad_json = real_dir / "bad.json"
            bad_json.write_text("{not-json", encoding="utf-8")
            with self.assertRaises(sm.ManifestError):
                sm.load_manifest(bad_json)

            nan_json = real_dir / "nan.json"
            nan_json.write_text('{"schema_version": NaN}', encoding="utf-8")
            with self.assertRaises(sm.ManifestError):
                sm.load_manifest(nan_json)

            # Oversized manifest refusal
            big = real_dir / "big.json"
            big.write_bytes(b" " * (sm.MAX_MANIFEST_BYTES + 16))
            with self.assertRaises(sm.ManifestError):
                sm.load_manifest(big)

    def test_03_controller_launch_boundary_refusals_and_atomic_write(self) -> None:
        cl = self.controller_launch
        with tempfile.TemporaryDirectory(prefix="wcos-cl-boundary-") as td:
            root = Path(td)
            ctrl_dir = root / "controllers"
            cfg = cl.default_controller_config("7zip-24.09-x64")
            saved = cl.save_controller_config(ctrl_dir, cfg)
            self.assertEqual(stat.S_IMODE(saved.stat().st_mode), 0o600)

            # Broken symlink config must fail closed instead of returning default
            broken = ctrl_dir / "broken-app.json"
            broken.symlink_to(root / "does-not-exist.json")
            with self.assertRaises(cl.ControllerLaunchError):
                cl.load_controller_config(ctrl_dir, "broken-app")

            # Symlinked ancestor and '..' traversal
            link_dir = root / "linkctrl"
            link_dir.symlink_to(ctrl_dir)
            with self.assertRaises(cl.ControllerLaunchError):
                cl.load_controller_config(link_dir, "7zip-24.09-x64")
            with self.assertRaises(cl.ControllerLaunchError):
                cl.save_controller_config(link_dir, cfg)
            with self.assertRaises(cl.ControllerLaunchError):
                cl.load_controller_config(ctrl_dir / ".." / "controllers", "7zip-24.09-x64")

            for forbidden in (Path("/dev/shm"), Path("/proc/self"), Path("/sys/kernel")):
                with self.assertRaises(cl.ControllerLaunchError):
                    cl.save_controller_config(forbidden, cfg)

            # Malformed JSON & NaN rejection
            saved.write_text("{bad", encoding="utf-8")
            with self.assertRaises(cl.ControllerLaunchError):
                cl.load_controller_config(ctrl_dir, "7zip-24.09-x64")
            saved.write_text('{"schema_version": Infinity}', encoding="utf-8")
            with self.assertRaises(cl.ControllerLaunchError):
                cl.load_controller_config(ctrl_dir, "7zip-24.09-x64")

    def test_04_desktop_metadata_boundary_and_malformed_desktop_entry(self) -> None:
        dm = self.desktop_metadata
        with tempfile.TemporaryDirectory(prefix="wcos-dm-boundary-") as td:
            root = Path(td)
            real_dir = root / "apps"
            real_dir.mkdir()
            link_dir = root / "linkapps"
            link_dir.symlink_to(real_dir)

            # _atomic_write_text refuses symlinks, symlinked ancestors, '..', and /dev|/proc|/sys
            with self.assertRaises(ValueError):
                dm._atomic_write_text(link_dir / "a.desktop", "[Desktop Entry]\n")
            with self.assertRaises(ValueError):
                dm._atomic_write_text(real_dir / ".." / "apps" / "a.desktop", "[Desktop Entry]\n")
            for forbidden in (Path("/dev/null"), Path("/proc/self/cmdline"), Path("/sys/kernel/notes")):
                with self.assertRaises(ValueError):
                    dm._atomic_write_text(forbidden, "[Desktop Entry]\n")
                with self.assertRaises(ValueError):
                    dm.audit_corpus_metadata(forbidden)

            # Symlinked compat_center.json refused by audit_corpus_metadata
            cc_link = root / "cc_link.json"
            cc_link.symlink_to(APPS_DIR / "compat_center.json")
            with self.assertRaises(ValueError):
                dm.audit_corpus_metadata(cc_link)

            # Malformed desktop entries rejected fail-closed by validate_desktop_entry
            bad_desktop = "[Desktop Entry]\nType=Application\nName=Bad\nExec=/bin/sh -c id\n"
            errs = dm.validate_desktop_entry(bad_desktop, {})
            self.assertTrue(errs, "malformed/non-wcos-run desktop entry must fail validation")

            # Clean atomic write succeeds with expected mode and zero temp residue
            out = real_dir / "wcos-test.desktop"
            dm._atomic_write_text(out, "[Desktop Entry]\nType=Application\n", mode=0o600)
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
            self.assertEqual([p.name for p in real_dir.iterdir()], ["wcos-test.desktop"])

    def test_05_compat_gate_fail_closed_on_symlinks_traversal_sys_and_malformed_inputs(self) -> None:
        cg = self.compat_gate
        real_corpus = cg.DEFAULT_CORPUS
        real_cc = cg.DEFAULT_COMPAT_CENTER
        real_status = cg.DEFAULT_STATUS_DOC

        # Live repo gate passes
        live = cg.run_gate()
        self.assertTrue(live["ok"], msg=str(live.get("errors")))

        with tempfile.TemporaryDirectory(prefix="wcos-cg-boundary-") as td:
            root = Path(td)
            sym_corpus = root / "corpus_link.toml"
            sym_corpus.symlink_to(real_corpus)
            res = cg.run_gate(corpus_path=sym_corpus, compat_center_path=real_cc, status_doc_path=real_status)
            self.assertFalse(res["ok"])
            self.assertTrue(any("symlink" in e for e in res["errors"]), msg=str(res["errors"]))

            # '..' traversal & /dev|/proc|/sys refused
            res_dotdot = cg.run_gate(
                corpus_path=root / ".." / root.name / "corpus.toml",
                compat_center_path=real_cc,
                status_doc_path=real_status,
            )
            self.assertFalse(res_dotdot["ok"])

            for forbidden in (Path("/dev/null"), Path("/proc/version"), Path("/sys/kernel/notes")):
                res_sys = cg.run_gate(corpus_path=forbidden, compat_center_path=real_cc, status_doc_path=real_status)
                self.assertFalse(res_sys["ok"])

            # Malformed TOML and malformed/NaN JSON rejected
            bad_toml = root / "bad.toml"
            bad_toml.write_text("[[app\nbroken = [", encoding="utf-8")
            res_toml = cg.run_gate(corpus_path=bad_toml, compat_center_path=real_cc, status_doc_path=real_status)
            self.assertFalse(res_toml["ok"])
            self.assertTrue(any("invalid corpus.toml" in e for e in res_toml["errors"]), msg=str(res_toml["errors"]))

            bad_json = root / "bad_cc.json"
            bad_json.write_text('{"apps": [NaN]}', encoding="utf-8")
            res_json = cg.run_gate(corpus_path=real_corpus, compat_center_path=bad_json, status_doc_path=real_status)
            self.assertFalse(res_json["ok"])
            self.assertTrue(any("invalid compat_center.json" in e for e in res_json["errors"]), msg=str(res_json["errors"]))


if __name__ == "__main__":
    unittest.main()
