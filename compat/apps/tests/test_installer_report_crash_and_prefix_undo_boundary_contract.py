#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only fail-closed boundary contract for app_installer, compat_report, crash_explainer, and prefix_undo."""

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
    APPS_DIR / "app_installer.py",
    APPS_DIR / "compat_report.py",
    APPS_DIR / "crash_explainer.py",
    APPS_DIR / "prefix_undo.py",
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


class InstallerReportCrashAndPrefixUndoBoundaryContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app_installer = _load("wcos_app_installer_boundary", APPS_DIR / "app_installer.py")
        cls.compat_report = _load("wcos_compat_report_boundary", APPS_DIR / "compat_report.py")
        cls.crash_explainer = _load("wcos_crash_explainer_boundary", APPS_DIR / "crash_explainer.py")
        cls.prefix_undo = _load("wcos_prefix_undo_boundary", APPS_DIR / "prefix_undo.py")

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

    def test_02_app_installer_boundary_refusals_fifo_and_strict_json(self) -> None:
        ai = self.app_installer
        with tempfile.TemporaryDirectory(prefix="wcos-ai-boundary-") as td:
            root = Path(td)
            state = root / "state"
            meta_dir = state / "metadata"
            meta_dir.mkdir(parents=True)
            link_state = root / "linkstate"
            link_state.symlink_to(state)

            # Symlinked ancestor, '..', and /dev|/proc|/sys refused
            with self.assertRaises(ai.InstallError):
                ai._assert_safe_path(link_state / "metadata", allow_missing=True)
            with self.assertRaises(ai.InstallError):
                ai._assert_safe_path(state / ".." / "state", allow_missing=True)
            for forbidden in (Path("/dev/null"), Path("/proc/version"), Path("/sys/kernel/notes")):
                with self.assertRaises(ai.InstallError):
                    ai._assert_safe_path(forbidden, allow_missing=True)

            # FIFO binary refused without blocking
            fifo = root / "fake.exe"
            os.mkfifo(fifo)
            with self.assertRaises(ai.InstallError):
                ai._validate_pe_binary(fifo)

            # Duplicate JSON key & NaN refused in inspect_app
            meta_file = meta_dir / "sample-app.json"
            meta_file.write_text('{"schema": "x", "schema": "y"}\n', encoding="utf-8")
            with self.assertRaises(ai.InstallError):
                ai.inspect_app("sample-app", state_root=state)

            meta_file.write_text('{"schema": "wcos-app-install-v1", "size": NaN}\n', encoding="utf-8")
            with self.assertRaises(ai.InstallError):
                ai.inspect_app("sample-app", state_root=state)

    def test_03_compat_report_strict_json_and_atomic_export(self) -> None:
        cr = self.compat_report
        with tempfile.TemporaryDirectory(prefix="wcos-cr-boundary-") as td:
            root = Path(td)
            real_dir = root / "reports"
            real_dir.mkdir()
            link_dir = root / "linkreports"
            link_dir.symlink_to(real_dir)

            preview = cr.build_report_preview(
                app_id="7zip-24.09-x64",
                app_version="24.09",
                wcos_version="0.1.0",
                wine_version="10.0",
                observed_status="works",
                comment="clean run",
            )
            out = real_dir / "report.json"
            cr.export_opt_in_report(preview, out, opt_in=True)
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)

            # Symlinked ancestor and '..' refused
            with self.assertRaises(ValueError):
                cr.export_opt_in_report(preview, link_dir / "out.json", opt_in=True)
            with self.assertRaises(ValueError):
                cr.export_opt_in_report(preview, real_dir / ".." / "reports" / "out.json", opt_in=True)

            # Duplicate key and NaN rejected fail-closed by load_and_verify_report_file
            dup = real_dir / "dup.json"
            dup.write_text('{"app_id": "a", "app_id": "b"}\n', encoding="utf-8")
            data, findings = cr.load_and_verify_report_file(dup)
            self.assertIsNone(data)
            self.assertTrue(any("duplicate JSON key" in f for f in findings), msg=str(findings))

            nan_f = real_dir / "nan.json"
            nan_f.write_text('{"app_id": "a", "score": Infinity}\n', encoding="utf-8")
            data2, findings2 = cr.load_and_verify_report_file(nan_f)
            self.assertIsNone(data2)
            self.assertTrue(any("disallowed JSON constant" in f for f in findings2), msg=str(findings2))

    def test_04_crash_explainer_boundary_refusals_and_fifo(self) -> None:
        ce = self.crash_explainer
        with tempfile.TemporaryDirectory(prefix="wcos-ce-boundary-") as td:
            root = Path(td)
            real_dir = root / "logs"
            real_dir.mkdir()
            log = real_dir / "err.log"
            log.write_text("0024:err:module:import_dll Library missing.dll not found\n", encoding="utf-8")

            # Valid file succeeds
            self.assertEqual(ce.main(["--app-id", "test-app", "--exit-code", "1", "--stderr-file", str(log)]), 0)

            # Symlink, symlinked ancestor, '..', /dev|/proc|/sys, and FIFO all exit 2
            sym = root / "err_link.log"
            sym.symlink_to(log)
            self.assertEqual(ce.main(["--app-id", "test-app", "--exit-code", "1", "--stderr-file", str(sym)]), 2)

            link_dir = root / "linklogs"
            link_dir.symlink_to(real_dir)
            self.assertEqual(
                ce.main(["--app-id", "test-app", "--exit-code", "1", "--stderr-file", str(link_dir / "err.log")]),
                2,
            )
            self.assertEqual(
                ce.main(["--app-id", "test-app", "--exit-code", "1", "--stderr-file", str(real_dir / ".." / "logs" / "err.log")]),
                2,
            )
            for forbidden in ("/dev/null", "/proc/version", "/sys/kernel/notes"):
                self.assertEqual(
                    ce.main(["--app-id", "test-app", "--exit-code", "1", "--stderr-file", forbidden]),
                    2,
                )

            fifo = root / "err.fifo"
            os.mkfifo(fifo)
            self.assertEqual(ce.main(["--app-id", "test-app", "--exit-code", "1", "--stderr-file", str(fifo)]), 2)

    def test_05_prefix_undo_boundary_refusals_fifo_and_strict_manifest_json(self) -> None:
        pu = self.prefix_undo
        with tempfile.TemporaryDirectory(prefix="wcos-pu-boundary-") as td:
            root = Path(td)
            state = root / "state"
            prefix = state / "prefixes" / "sample-app"
            prefix.mkdir(parents=True)
            (prefix / "settings.ini").write_text("k=v\n", encoding="utf-8")

            snap = pu.create_snapshot("sample-app", state_root=state, label="clean")
            sid = snap["manifest"]["snapshot_id"]
            self.assertTrue(pu.verify_snapshot("sample-app", sid, state_root=state)["ok"])

            # Symlinked ancestor, '..', and /dev|/proc|/sys refused
            link_state = root / "linkstate"
            link_state.symlink_to(state)
            with self.assertRaises(pu.UndoError):
                pu.list_snapshots("sample-app", state_root=link_state)
            with self.assertRaises(pu.UndoError):
                pu.list_snapshots("sample-app", state_root=state / ".." / "state")
            for forbidden in (Path("/dev/shm"), Path("/proc/self"), Path("/sys/kernel")):
                with self.assertRaises(pu.UndoError):
                    pu._assert_safe_path(forbidden, allow_missing=True)

            # FIFO inside prefix refused without blocking
            fifo = root / "stream.fifo"
            os.mkfifo(fifo)
            with self.assertRaises(pu.UndoError):
                pu._sha256_file(fifo)

            # Duplicate key & NaN rejected in manifest.json
            mpath = state / "snapshots" / "sample-app" / sid / "manifest.json"
            mpath.write_text('{"schema": "a", "schema": "b"}\n', encoding="utf-8")
            with self.assertRaises(pu.UndoError):
                pu.verify_snapshot("sample-app", sid, state_root=state)

            mpath.write_text('{"schema": "wcos-prefix-snapshot-v1", "total_bytes": NaN}\n', encoding="utf-8")
            with self.assertRaises(pu.UndoError):
                pu.list_snapshots("sample-app", state_root=state)


if __name__ == "__main__":
    unittest.main()
