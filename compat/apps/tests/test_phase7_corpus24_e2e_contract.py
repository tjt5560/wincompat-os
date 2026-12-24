#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only 24-app corpus E2E offline contract test.

Verifies zero schema or documentation drift across all 24 pinned entries in
`compat/apps/corpus.toml`, `compat/apps/compat_center.json`, and
`docs/compat/COMPATIBILITY_LIST.md`, and runs every corpus entry through the
Phase 7 offline lifecycle (install wizard, shader cache, controller catalog,
setup manifest export/validate, dashboard summary, and zero-residue uninstall).
"""

from __future__ import annotations

import ast
import json
import re
import struct
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from compat.apps import (  # noqa: E402
    app_installer,
    compat_cli,
    controller_launch,
    shader_cache,
)

CORPUS_TOML = REPO_ROOT / "compat" / "apps" / "corpus.toml"
COMPAT_CENTER = REPO_ROOT / "compat" / "apps" / "compat_center.json"
COMPAT_LIST_DOC = REPO_ROOT / "docs" / "compat" / "COMPATIBILITY_LIST.md"
COMPAT_CLI = REPO_ROOT / "compat" / "apps" / "compat_cli.py"

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
FORBIDDEN_NET_MODULES = frozenset(
    {
        "urllib",
        "http",
        "socket",
        "requests",
        "httpx",
        "aiohttp",
        "ftplib",
        "smtplib",
        "xmlrpc",
    }
)


def _write_fake_pe(path: Path, *, machine: int) -> Path:
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    path.write_bytes(bytes(dos) + b"PE\x00\x00" + struct.pack("<H", machine) + b"\x00" * 18)
    return path


def _load_corpus_24() -> list[dict]:
    data = tomllib.loads(CORPUS_TOML.read_text(encoding="utf-8"))
    entries = list(data.get("app", [])) + list(data.get("bundle", []))
    return entries


class TestPhase7Corpus24E2EContract(unittest.TestCase):
    def test_three_way_corpus_compat_center_and_compatibility_list_parity(self) -> None:
        corpus_entries = _load_corpus_24()
        self.assertEqual(len(corpus_entries), 24, "corpus.toml must hold exactly 24 app+bundle entries")

        corpus_by_id = {e["id"]: e for e in corpus_entries}
        self.assertEqual(len(corpus_by_id), 24, "duplicate id in corpus.toml")

        cc_raw = json.loads(COMPAT_CENTER.read_text(encoding="utf-8"))
        cc_apps = cc_raw.get("apps", [])
        self.assertEqual(len(cc_apps), 24, "compat_center.json must hold exactly 24 entries")
        cc_by_id = {a["id"]: a for a in cc_apps}
        self.assertEqual(set(corpus_by_id), set(cc_by_id))

        doc_text = COMPAT_LIST_DOC.read_text(encoding="utf-8")
        works = 0
        unstable = 0
        for aid in sorted(corpus_by_id):
            c_ent = corpus_by_id[aid]
            cc_ent = cc_by_id[aid]
            self.assertRegex(str(c_ent.get("sha256", "")), SHA256_RE, f"bad sha256 for {aid}")
            self.assertEqual(str(c_ent.get("version", "")), str(cc_ent.get("version", "")), f"version drift for {aid}")
            self.assertIn(f"`{aid}`", doc_text, f"{aid} missing from docs/compat/COMPATIBILITY_LIST.md")
            self.assertIn(str(cc_ent["version"]), doc_text, f"version for {aid} missing from COMPATIBILITY_LIST.md")
            status = cc_ent.get("status")
            if status == "works":
                works += 1
            elif status == "unstable":
                unstable += 1
            else:
                self.fail(f"unexpected status {status!r} for {aid}")

        self.assertEqual(works, 23)
        self.assertEqual(unstable, 1)
        self.assertEqual(cc_by_id["sqlitebrowser-3.13.1-x86"]["status"], "unstable")
        self.assertIn("**23 Works**", doc_text)
        self.assertIn("**1 Unstable**", doc_text)

    def test_all_24_corpus_apps_offline_lifecycle_and_zero_residue_uninstall(self) -> None:
        cc_apps = json.loads(COMPAT_CENTER.read_text(encoding="utf-8"))["apps"]
        self.assertEqual(len(cc_apps), 24)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_root = root / "state"
            desktop_dir = root / "desktop"
            cache_root = root / "shader-cache"
            ctrl_dir = state_root / "controller"
            src_dir = root / "exes"
            src_dir.mkdir()

            # 1. Install all 24 apps via app_installer + warm shader cache + save controller config.
            for app in cc_apps:
                aid = app["id"]
                machine = 0x014C if app.get("arch") == "x86" else 0x8664
                exe = _write_fake_pe(src_dir / f"{aid}.exe", machine=machine)
                rec = app_installer.install_app(
                    app_id=aid,
                    display_name=app["name"],
                    source_exe=exe,
                    state_root=state_root,
                    desktop_dir=desktop_dir,
                    terminal=(app.get("kind") == "console"),
                    scan_hook=lambda p: (True, "clean"),
                )
                self.assertEqual(rec["app_id"], aid)
                v = app_installer.verify_app(aid, state_root=state_root, desktop_dir=desktop_dir)
                self.assertTrue(v["ok"], f"verify_app failed for {aid}: {v}")

                shader_cache.export_cache_env(aid, cache_root=cache_root, ensure_dirs=True)
                cfg = controller_launch.default_controller_config(aid)
                cfg["sort_category"] = "utility" if app.get("kind") == "console" else "app"
                controller_launch.save_controller_config(ctrl_dir, cfg)

            self.assertEqual(len(app_installer.list_apps(state_root=state_root)), 24)
            self.assertEqual(len(list(desktop_dir.glob("*.desktop"))), 24)
            for dfile in desktop_dir.glob("*.desktop"):
                self.assertIn("/usr/bin/wcos-open", dfile.read_text(encoding="utf-8"))

            # 2. Shader cache CLI summary covers all 24 apps.
            sc_proc = subprocess.run(
                [sys.executable, str(COMPAT_CLI), "shader-cache", "--cache-root", str(cache_root), "list"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(sc_proc.returncode, 0, sc_proc.stderr)
            sc_data = json.loads(sc_proc.stdout)
            self.assertEqual(len(sc_data["apps"]), 24)

            # 3. Controller catalog CLI across Full (dxvk) and virtual-basic (wined3d) tiers.
            for tier, expected_d3d in (("Full", "dxvk"), ("virtual-basic", "wined3d")):
                c_proc = subprocess.run(
                    [
                        sys.executable,
                        str(COMPAT_CLI),
                        "controller",
                        "--state-root",
                        str(state_root),
                        "--controller-dir",
                        str(ctrl_dir),
                        "catalog",
                        "--gpu-tier",
                        tier,
                        "--cache-root",
                        str(cache_root),
                        "--input-dir",
                        str(root / "no-input"),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(c_proc.returncode, 0, c_proc.stderr)
                cat = json.loads(c_proc.stdout)
                self.assertEqual(cat["schema"], "wcos-controller-launch-v1")
                self.assertIs(cat["offline_only"], True)
                self.assertIs(cat["telemetry_enabled"], False)
                self.assertEqual(len(cat["items"]), 24)
                for item in cat["items"]:
                    self.assertEqual(item["launch_via"], "/usr/bin/wcos-open")
                    self.assertIs(item["scanner_enforced"], True)
                    self.assertEqual(item["launch_argv"][0], "/usr/bin/wcos-open")
                    self.assertEqual(item["env"]["WCOS_D3D_BACKEND"], expected_d3d)

            # 4. Setup manifest export & validate + unified dashboard summary across all 24 apps.
            man_path = root / "corpus24-manifest.json"
            ex_proc = subprocess.run(
                [sys.executable, str(COMPAT_CLI), "manifest", "--state-root", str(state_root), "export", "--output", str(man_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ex_proc.returncode, 0, ex_proc.stderr)
            val_proc = subprocess.run(
                [sys.executable, str(COMPAT_CLI), "manifest", "validate", str(man_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(val_proc.returncode, 0, val_proc.stderr)
            man_data = json.loads(man_path.read_text(encoding="utf-8"))
            self.assertEqual(man_data["counts"], {"apps": 24, "standalone_profiles": 0})
            self.assertIs(man_data["contains_binaries"], False)

            dash = compat_cli.build_compat_dashboard(
                state_root=state_root,
                profiles_dir=state_root / "profiles",
                cache_root=cache_root,
                crashes_dir=root / "crashes",
            )
            self.assertEqual(dash["schema"], "wcos-compat-dashboard-v1")
            self.assertFalse(dash["telemetry_enabled"])
            self.assertEqual(dash["counts"]["installed_apps"], 24)
            self.assertEqual(dash["counts"]["shader_cache_apps"], 24)

            # 5. Zero-residue uninstall for all 24 apps.
            for app in cc_apps:
                aid = app["id"]
                u = app_installer.uninstall_app(app_id=aid, state_root=state_root, desktop_dir=desktop_dir)
                self.assertTrue(u["removed"], f"uninstall failed for {aid}: {u}")
                shader_cache.clear_app_cache(aid, cache_root=cache_root)
                controller_launch.delete_controller_config(ctrl_dir, aid)

            self.assertEqual(app_installer.list_apps(state_root=state_root), [])
            self.assertEqual(list(desktop_dir.glob("*.desktop")), [])
            self.assertEqual(list((state_root / "prefixes").glob("*")) if (state_root / "prefixes").exists() else [], [])
            self.assertEqual(list(ctrl_dir.glob("*.json")), [])
            after_sc = shader_cache.inspect_all(cache_root=cache_root)
            self.assertEqual(after_sc["total_bytes"], 0)
            self.assertTrue(all(a["total_bytes"] == 0 for a in after_sc["apps"]))

    def test_zero_external_deps_zero_network_and_spdx_hygiene(self) -> None:
        self_path = Path(__file__).resolve()
        src = self_path.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:256])
        stdlib = getattr(sys, "stdlib_module_names", frozenset())
        tree = ast.parse(src, filename=str(self_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    self.assertNotIn(top, FORBIDDEN_NET_MODULES)
                    if stdlib:
                        self.assertTrue(top in stdlib or top == "compat")
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                self.assertNotIn(top, FORBIDDEN_NET_MODULES)
                if stdlib:
                    self.assertTrue(top in stdlib or top == "compat")


if __name__ == "__main__":
    unittest.main()
