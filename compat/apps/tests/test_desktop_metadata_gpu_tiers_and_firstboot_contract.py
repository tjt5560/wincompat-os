#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for desktop_metadata, gpu_tiers, wcos_firstboot, and child-start unit.

Covers:
  - compat/apps/desktop_metadata.py
  - compat/apps/gpu_tiers.py
  - compat/launcher/wcos_firstboot.py
  - compat/launcher/guest/child-start/guest-root/etc/systemd/system/wcos-child-start.service

Zero network, no QEMU, <1 s.
"""

from __future__ import annotations

import ast
import configparser
import importlib.util
import json
import os
import py_compile
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[3]
DESKTOP_METADATA = REPO / "compat" / "apps" / "desktop_metadata.py"
GPU_TIERS = REPO / "compat" / "apps" / "gpu_tiers.py"
WCOS_FIRSTBOOT = REPO / "compat" / "launcher" / "wcos_firstboot.py"
COMPAT_CENTER_JSON = REPO / "compat" / "apps" / "compat_center.json"
CHILD_START_SERVICE = (
    REPO
    / "compat"
    / "launcher"
    / "guest"
    / "child-start"
    / "guest-root"
    / "etc"
    / "systemd"
    / "system"
    / "wcos-child-start.service"
)
CHILD_START_EXEC = (
    REPO
    / "compat"
    / "launcher"
    / "guest"
    / "child-start"
    / "guest-root"
    / "usr"
    / "local"
    / "sbin"
    / "wcos-child-start"
)

PY_TARGETS = (DESKTOP_METADATA, GPU_TIERS, WCOS_FIRSTBOOT)

FORBIDDEN_NET_MODULES = frozenset(
    {
        "socket",
        "urllib",
        "urllib3",
        "http",
        "requests",
        "ftplib",
        "smtplib",
        "ssl",
        "aiohttp",
        "httpx",
        "xmlrpc",
        "asyncio",
    }
)
FORBIDDEN_URL_SCHEMES = ("http://", "https://", "ftp://", "file://")


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {name} from {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestDesktopMetadataGpuTiersAndFirstbootContract(unittest.TestCase):
    def test_desktop_metadata_cli_wayland_only_and_fail_closed_invariants(self) -> None:
        self.assertTrue(DESKTOP_METADATA.is_file())
        self.assertTrue(bool(DESKTOP_METADATA.stat().st_mode & stat.S_IXUSR))
        py_compile.compile(str(DESKTOP_METADATA), doraise=True)

        r_help = subprocess.run(
            [sys.executable, str(DESKTOP_METADATA), "--help"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(r_help.returncode, 0, r_help.stderr)

        dm = _load_module("wcos_desktop_metadata_contract", DESKTOP_METADATA)
        self.assertEqual(dm.FORBIDDEN_DISPLAY_VARS, ("DISPLAY", "XAUTHORITY", "WAYLAND_SOCKET"))
        self.assertEqual(dm.sanitize_single_line("Hello\x00\n  World\x7f"), "Hello World")
        self.assertEqual(
            dm.normalize_window_title(r"Z:\home\tester\notes.txt - Notepad++"),
            "notes.txt - Notepad++",
        )
        self.assertEqual(
            dm.wine_app_id_for_exe(r"C:\Program Files\SumatraPDF\SumatraPDF.exe"),
            "sumatrapdf.exe",
        )
        self.assertEqual(
            dm.mime_types_for_app({"kind": "gui", "exe": "SumatraPDF.exe"}),
            ("application/pdf",),
        )
        self.assertEqual(
            dm.mime_types_for_app({"kind": "console", "exe": "7zr.exe"}),
            (),
        )

        hints = dm.window_hints_for_app({"id": "sumatrapdf-3.6.1-x64", "kind": "gui", "exe": "SumatraPDF.exe"})
        self.assertEqual(hints["display_backend"], "wayland")
        self.assertEqual(hints["forbidden_env"], ["DISPLAY", "XAUTHORITY", "WAYLAND_SOCKET"])

        # Fail-closed GPU metadata validation
        for bad_app in (
            {"id": "bad1", "kind": "gui", "min_gpu_tier": "Ultra"},
            {"id": "bad2", "kind": "gui", "d3d_backend": "vulkan-raw"},
            {"id": "bad3", "kind": "console", "min_gpu_tier": "none", "d3d_backend": "wined3d"},
            {"id": "bad4", "kind": "gui", "min_gpu_tier": "Desktop-only", "d3d_backend": "dxvk"},
            {"id": "bad5", "kind": "gui", "gpu_fallback_note": "bad\x00note"},
        ):
            with self.assertRaises(ValueError, msg=f"expected ValueError for {bad_app}"):
                dm.gpu_metadata_for_desktop_app(bad_app)

    def test_gpu_tiers_rank_order_and_fail_closed_checks(self) -> None:
        self.assertTrue(GPU_TIERS.is_file())
        py_compile.compile(str(GPU_TIERS), doraise=True)
        gt = _load_module("wcos_gpu_tiers_contract", GPU_TIERS)

        self.assertEqual(gt.MAX_HWCHECK_BYTES, 1024 * 1024)
        tiers = gt.gpu_tiers_catalog()
        self.assertEqual(
            [(t["tier"], t["rank"]) for t in tiers],
            [
                ("Full", 4),
                ("virtual-kms", 3),
                ("Desktop-only", 2),
                ("virtual-basic", 1),
                ("Unsupported", 0),
            ],
        )
        for t in tiers:
            if t["tier"] == "Full":
                self.assertIs(t["vulkan_dxvk"], True)
                self.assertEqual(t["d3d_backend"], "dxvk")
            else:
                self.assertIs(t["vulkan_dxvk"], False)
                self.assertNotEqual(t["d3d_backend"], "dxvk")

        # Unknown / non-string tier names fail closed to Unsupported (rank 0).
        self.assertEqual(gt.tier_info("not-a-tier")["tier"], "Unsupported")
        self.assertEqual(gt.tier_info(None)["rank"], 0)

        # Defaults and fail-closed validation on corpus entries
        self.assertEqual(gt.gpu_metadata_for_app({"id": "g", "kind": "gui"})["min_gpu_tier"], "Desktop-only")
        self.assertEqual(gt.gpu_metadata_for_app({"id": "g", "kind": "gui"})["d3d_backend"], "wined3d")
        self.assertEqual(gt.gpu_metadata_for_app({"id": "c", "kind": "console"})["min_gpu_tier"], "none")
        self.assertEqual(gt.gpu_metadata_for_app({"id": "c", "kind": "console"})["d3d_backend"], "none")

        for bad_entry in (
            {"id": "b1", "kind": "gui", "gpu_tier": "Bogus"},
            {"id": "b2", "kind": "gui", "d3d_backend": "bogus"},
            {"id": "b3", "kind": "console", "gpu_tier": "none", "d3d_backend": "wined3d"},
            {"id": "b4", "kind": "gui", "gpu_tier": "Desktop-only", "d3d_backend": "dxvk"},
            {"id": "b5", "kind": "gui", "gpu_fallback_note": "line1\nline2"},
        ):
            with self.assertRaises(ValueError):
                gt.gpu_metadata_for_app(bad_entry)

        # Every committed app in compat_center.json must validate cleanly.
        cc = json.loads(COMPAT_CENTER_JSON.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(cc["apps"]), 24)
        for app in cc["apps"]:
            meta = gt.gpu_metadata_for_app(app)
            self.assertIn(meta["min_gpu_tier"], gt.VALID_APP_MIN_TIERS)
            self.assertIn(meta["d3d_backend"], gt.VALID_D3D_BACKENDS)

    def test_wcos_firstboot_offline_prefix_and_fail_closed_guards(self) -> None:
        self.assertTrue(WCOS_FIRSTBOOT.is_file())
        py_compile.compile(str(WCOS_FIRSTBOOT), doraise=True)
        fb = _load_module("wcos_firstboot_contract", WCOS_FIRSTBOOT)

        self.assertEqual(fb.OFFLINE_WINEDLLOVERRIDES, "mscoree,mshtml=;winemenubuilder.exe=d")
        self.assertEqual(fb.OFFLINE_MARKER, ".wcos-offline")
        self.assertEqual(fb.DESKTOP_ENTRY_NAME, "wcos-open-windows.desktop")
        self.assertEqual(fb.MIME_PACKAGE_NAME, "wcos-windows-exec.xml")
        self.assertEqual(fb.MSI_MIME_TYPES, ("application/x-msi",))

        env = fb.offline_wine_env("/var/lib/wcos-app", "/var/lib/wcos-app/.wine")
        self.assertEqual(env["WINEDLLOVERRIDES"], fb.OFFLINE_WINEDLLOVERRIDES)
        self.assertEqual(env["no_proxy"], "*")
        for proxy_key in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
            self.assertEqual(env[proxy_key], "")

        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)

            # Missing home fails closed with app-data-missing
            with self.assertRaises(fb.PrefixError) as cm_miss:
                fb.validate_prefix_dir(str(tpath / "missing-home"), str(tpath / "missing-home" / ".wine"))
            self.assertEqual(cm_miss.exception.code, "app-data-missing")

            # Symlinked home fails closed with prefix-corrupt
            real_home = tpath / "real-home"
            real_home.mkdir()
            sym_home = tpath / "sym-home"
            os.symlink(str(real_home), str(sym_home))
            with self.assertRaises(fb.PrefixError) as cm_sym:
                fb.validate_prefix_dir(str(sym_home), str(sym_home / ".wine"))
            self.assertEqual(cm_sym.exception.code, "prefix-corrupt")

            # Template init produces offline marker & DLL overrides and validates cleanly
            tpl = tpath / "template"
            tpl.mkdir()
            (tpl / "system.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")
            (tpl / "user.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")
            (tpl / "drive_c").mkdir()

            prefix = real_home / ".wine"
            fb.init_offline_prefix(
                home=str(real_home),
                prefix=str(prefix),
                template_dir=str(tpl),
                wine_bin=None,
            )
            fb.validate_prefix_dir(str(real_home), str(prefix))
            self.assertTrue((prefix / fb.OFFLINE_MARKER).is_file())
            ureg = (prefix / "user.reg").read_text(encoding="utf-8")
            for dll in ("mscoree", "mshtml", "winemenubuilder.exe"):
                self.assertIn(f'"{dll}"=""', ureg)

            # Corrupt user.reg header fails closed with prefix-corrupt
            (prefix / "user.reg").write_text("NOT A VALID REGISTRY HEADER\n", encoding="utf-8")
            with self.assertRaises(fb.PrefixError) as cm_bad:
                fb.validate_prefix_dir(str(real_home), str(prefix))
            self.assertEqual(cm_bad.exception.code, "prefix-corrupt")

    def test_wcos_child_start_service_unit_and_spdx_hygiene(self) -> None:
        self.assertTrue(CHILD_START_SERVICE.is_file())
        self.assertTrue(CHILD_START_EXEC.is_file())

        cp = configparser.ConfigParser(interpolation=None, strict=False)
        cp.optionxform = str
        cp.read_string(CHILD_START_SERVICE.read_text(encoding="utf-8"))
        self.assertIn("Unit", cp)
        self.assertIn("Service", cp)
        self.assertNotIn("Install", cp, "test-only --extra-units service must not have [Install]")
        self.assertIn("test-only", cp["Unit"].get("Description", ""))
        after = cp["Unit"].get("After", "")
        for dep in (
            "dbus.service",
            "multi-user.target",
            "wcos-firewall.service",
            "wcos-boot-check.service",
            "boot-complete.target",
            "systemd-bless-boot.service",
        ):
            self.assertIn(dep, after, f"wcos-child-start.service missing After={dep}")
        self.assertEqual(cp["Unit"].get("Before"), "wcos-selftest.service")
        self.assertEqual(cp["Service"].get("Type"), "oneshot")
        self.assertEqual(
            cp["Service"].get("ExecStart"),
            "/usr/bin/python3 /usr/local/sbin/wcos-child-start",
        )
        self.assertEqual(cp["Service"].get("StandardOutput"), "journal+console")
        self.assertEqual(cp["Service"].get("StandardError"), "journal+console")
        self.assertEqual(int(cp["Service"].get("TimeoutStartSec", "0")), 2400)

        for p in (*PY_TARGETS, Path(__file__)):
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                p.read_text(encoding="utf-8")[:300],
                f"{p.relative_to(REPO)} missing MPL-2.0 SPDX header",
            )

        for p in (*PY_TARGETS, CHILD_START_SERVICE):
            text = p.read_text(encoding="utf-8")
            lower = text.replace(
                "http://www.freedesktop.org/standards/shared-mime-info", ""
            ).lower()
            for scheme in FORBIDDEN_URL_SCHEMES:
                self.assertNotIn(scheme, lower, f"{p.relative_to(REPO)} contains {scheme!r}")
            self.assertNotIn("BEGIN PRIVATE KEY", text, p.name)
            self.assertNotIn("BEGIN RSA PRIVATE KEY", text, p.name)

    def test_zero_network_ast_invariants(self) -> None:
        for py_path in (*PY_TARGETS, Path(__file__)):
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        self.assertNotIn(
                            root, FORBIDDEN_NET_MODULES, f"{py_path.name} imports {root!r}"
                        )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    root = node.module.split(".")[0]
                    self.assertNotIn(
                        root, FORBIDDEN_NET_MODULES, f"{py_path.name} imports from {root!r}"
                    )


if __name__ == "__main__":
    unittest.main()
