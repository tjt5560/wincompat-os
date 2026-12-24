#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Phase 6 tests for Windows app dialog paths, shortcuts, and clean uninstall.

Covers FUTURE_STRUCTURE.md Areas 1, 3, and 6:
  - Wine prefix / launcher mappings route open/save/print user folders cleanly to
    WCOS user paths without host-path leaks or symlink escapes.
  - Common in-app shortcut bindings (Ctrl+C/V/Z/F) remain unhijacked by the
    compositor while window-management shortcuts (Alt+F4, Alt+Tab) stay aligned
    with native shell conventions.
  - App uninstall cleanly removes .desktop and mimeapps.list registrations with
    zero orphaned entries and refuses symlink deletion.
  - Zero network imports (static AST check).
"""

from __future__ import annotations

import ast
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import re
import tempfile
import types
import unittest
import xml.etree.ElementTree as ET

REPO_ROOT = Path(__file__).resolve().parents[3]
COMPAT_LAUNCHER_DIR = REPO_ROOT / "compat" / "launcher"
COMPAT_APPS_DIR = REPO_ROOT / "compat" / "apps"
COMPAT_CENTER_JSON = COMPAT_APPS_DIR / "compat_center.json"
LABWC_RC_XML = REPO_ROOT / "shell" / "session" / "labwc" / "rc.xml"
SHELL_SHORTCUTS_RS = REPO_ROOT / "shell" / "native" / "src" / "shortcuts.rs"

NETWORK_IMPORTS = frozenset({
    "urllib",
    "urllib3",
    "requests",
    "http",
    "httplib",
    "socket",
    "ftplib",
    "smtplib",
    "ssl",
    "aiohttp",
    "httpx",
})


def _load_py(name: str, path: Path) -> types.ModuleType:
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AppDialogPathsAndCleanUninstallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.wcos_firstboot = _load_py("wcos_firstboot", COMPAT_LAUNCHER_DIR / "wcos_firstboot.py")
        cls.firstboot_migrate = _load_py("firstboot_migrate", COMPAT_LAUNCHER_DIR / "firstboot_migrate.py")
        cls.wcos_run_helper = _load_py("wcos_run_helper", COMPAT_LAUNCHER_DIR / "wcos-run-helper")
        cls.desktop_metadata = _load_py("desktop_metadata", COMPAT_APPS_DIR / "desktop_metadata.py")
        cls.compat_center = json.loads(COMPAT_CENTER_JSON.read_text(encoding="utf-8"))
        cls.apps_by_id = {str(a["id"]): a for a in cls.compat_center["apps"]}

    def test_wine_prefix_and_user_folder_routing_no_host_path_leaks(self) -> None:
        """Open/save/print user folders stay bound to WCOS user paths with zero host leaks."""
        expected_folders = ("Desktop", "Documents", "Downloads", "Pictures", "Music", "Videos")
        self.assertEqual(tuple(self.firstboot_migrate.STANDARD_USER_FOLDERS), expected_folders)

        with tempfile.TemporaryDirectory(prefix="wcos-dialog-paths-") as td:
            root = Path(td)
            wcos_home = root / "var" / "wcos-data" / "wcos-app"
            wcos_prefix = wcos_home / ".wine"
            wcos_home.mkdir(parents=True, exist_ok=True)
            for folder in expected_folders:
                (wcos_home / folder).mkdir(parents=True, exist_ok=True)
            (wcos_home / "Documents" / "draft.txt").write_text("hello", encoding="utf-8")

            # 1. Offline Wine environment stays anchored to WCOS user paths only.
            env = self.wcos_firstboot.offline_wine_env(str(wcos_home), str(wcos_prefix))
            self.assertEqual(env["HOME"], str(wcos_home))
            self.assertEqual(env["WINEPREFIX"], str(wcos_prefix))
            self.assertEqual(env["http_proxy"], "")
            self.assertEqual(env["https_proxy"], "")
            self.assertEqual(env["ALL_PROXY"], "")
            self.assertIn("winemenubuilder.exe=d", env["WINEDLLOVERRIDES"])
            for val in env.values():
                self.assertNotIn("/Users/", val)
                self.assertNotIn("C:\\Users\\", val)

            # 2. wcos-run-helper.filter_env drops host path, display, and printer overrides,
            #    and rejects any WINEPREFIX outside the user's WCOS prefix.
            conf = {"allow_winedebug": False}
            pw = types.SimpleNamespace(pw_dir=str(wcos_home), pw_name="wcos-app")
            injected = [
                f"WINEPREFIX={wcos_prefix}",
                "LANG=en_US.UTF-8",
                "HOME=/home/leaked-host-user",
                "XDG_DOCUMENTS_DIR=/home/leaked-host-user/Documents",
                "XDG_DOWNLOAD_DIR=/home/leaked-host-user/Downloads",
                "XDG_RUNTIME_DIR=/run/user/1000",
                "DISPLAY=:0",
                "XAUTHORITY=/home/leaked-host-user/.Xauthority",
                "LPDEST=host-printer",
                "PRINTER=host-printer",
                "CUPS_SERVER=192.168.1.10:631",
            ]
            kept, dropped = self.wcos_run_helper.filter_env(injected, conf, pw, str(wcos_prefix))
            self.assertEqual(kept, {"WINEPREFIX": str(wcos_prefix), "LANG": "en_US.UTF-8"})
            for must_drop in (
                "HOME",
                "XDG_DOCUMENTS_DIR",
                "XDG_DOWNLOAD_DIR",
                "XDG_RUNTIME_DIR",
                "DISPLAY",
                "XAUTHORITY",
                "LPDEST",
                "PRINTER",
                "CUPS_SERVER",
            ):
                self.assertIn(must_drop, dropped)

            with self.assertRaises(self.wcos_run_helper.Reject) as ctx:
                self.wcos_run_helper.filter_env(
                    ["WINEPREFIX=/home/leaked-host-user/.wine"], conf, pw, str(wcos_prefix)
                )
            self.assertEqual(ctx.exception.code, "prefix-not-allowed")

            # 3. Prefix skeleton + guardrail validation keep dosdevices/drive_c inside prefix
            #    and fail closed if symlinked to an outside host path.
            made = self.wcos_run_helper.prefix_skeleton(str(wcos_prefix))
            self.assertIn("dosdevices/c:", made)
            self.assertEqual(os.readlink(wcos_prefix / "dosdevices" / "c:"), "../drive_c")
            self.wcos_firstboot.write_offline_guardrails(str(wcos_prefix))
            self.wcos_firstboot.validate_prefix_dir(str(wcos_home), str(wcos_prefix))

            escaped_prefix = root / "escaped-prefix"
            escaped_prefix.symlink_to(wcos_prefix)
            with self.assertRaises(self.wcos_firstboot.PrefixError) as pctx:
                self.wcos_firstboot.validate_prefix_dir(str(wcos_home), str(escaped_prefix))
            self.assertEqual(pctx.exception.code, "prefix-corrupt")

            # 4. Read-only user folder inspection reports aggregate counts only (no filename leaks).
            insp = self.firstboot_migrate.inspect_windows_user_data(wcos_home)
            self.assertTrue(insp["ok"])
            self.assertTrue(insp["read_only"])
            self.assertFalse(insp["ntfs_modified"])
            self.assertEqual(insp["folders"]["Documents"]["files"], 1)
            self.assertNotIn("draft.txt", json.dumps(insp))

    def test_shortcut_bindings_aligned_with_native_shell_conventions(self) -> None:
        """Compositor aligns Alt+F4/Alt+Tab with native shell without hijacking Ctrl+C/V/Z/F."""
        rc_tree = ET.parse(LABWC_RC_XML)
        rc_root = rc_tree.getroot()
        keyboard = rc_root.find("keyboard")
        self.assertIsNotNone(keyboard, "labwc rc.xml must define <keyboard>")
        assert keyboard is not None

        # No <default/> so unexpected compositor bindings never steal Windows app shortcuts.
        self.assertIsNone(keyboard.find("default"))

        keybinds: dict[str, list[str]] = {}
        for kb in keyboard.findall("keybind"):
            key = kb.attrib.get("key", "")
            actions = [a.attrib.get("name", "") for a in kb.findall("action")]
            keybinds[key] = actions

        # Window-level conventions shared by Windows apps and native WCOS apps.
        self.assertEqual(keybinds.get("A-F4"), ["Close"])
        self.assertEqual(keybinds.get("A-Tab"), ["NextWindow"])
        self.assertEqual(keybinds.get("A-S-Tab"), ["PreviousWindow"])
        self.assertEqual(keybinds.get("W-Up"), ["Maximize"])
        self.assertEqual(keybinds.get("W-Left"), ["SnapToEdge"])
        self.assertEqual(keybinds.get("W-Right"), ["SnapToEdge"])

        # Common in-app editing/navigation/print shortcuts must pass straight through to apps.
        for in_app_key in ("C-c", "C-v", "C-z", "C-f", "C-s", "C-p", "C-a"):
            self.assertNotIn(
                in_app_key,
                keybinds,
                f"compositor must not hijack standard in-app shortcut {in_app_key}",
            )

        # Native shell shortcuts overlay documents Alt + F4 / Alt + Tab without conflicting Ctrl+C/V/Z/F.
        shortcuts_src = SHELL_SHORTCUTS_RS.read_text(encoding="utf-8")
        self.assertIn('keys: "Alt + F4"', shortcuts_src)
        self.assertIn('keys: "Alt + Tab"', shortcuts_src)
        for forbidden in ('keys: "Ctrl + C"', 'keys: "Ctrl + V"', 'keys: "Ctrl + Z"', 'keys: "Ctrl + F"'):
            self.assertNotIn(forbidden, shortcuts_src)

        # Launcher scripts must not remap keyboard layouts or intercept app shortcuts.
        for name in ("wcos-run", "wcos-run-helper", "wcos-open"):
            src = (COMPAT_LAUNCHER_DIR / name).read_text(encoding="utf-8")
            for token in ("xmodmap", "setxkbmap", "xbindkeys", "WINE_KB_REMAP"):
                self.assertNotIn(token, src.lower())

    def test_desktop_and_menu_clean_uninstall_leaves_zero_orphans(self) -> None:
        """Uninstalling registered Windows apps removes .desktop files and prunes mimeapps.list."""
        # Pick 3 real corpus apps, prioritizing entries with MIME types so mimeapps pruning is exercised.
        with_mimes = [a for a in self.compat_center["apps"] if self.desktop_metadata.mime_types_for_app(a)]
        self.assertGreaterEqual(len(with_mimes), 3, "corpus should have >=3 apps with MIME types")
        chosen = with_mimes[:3]

        with tempfile.TemporaryDirectory(prefix="wcos-clean-uninstall-") as td:
            root = Path(td)
            apps_dir = root / "applications"
            mimeapps = root / "mimeapps.list"
            apps_dir.mkdir(parents=True, exist_ok=True)

            installed_names: dict[str, str] = {}
            for app in chosen:
                aid = str(app["id"])
                exe_path = f"/var/wcos-data/wcos-app/apps/{aid}/app.exe"
                dest = self.desktop_metadata.register_desktop_entry(
                    app, exe_path, apps_dir, mimeapps, self.apps_by_id
                )
                self.assertTrue(dest.is_file())
                text = dest.read_text(encoding="utf-8")
                self.assertIn("Exec=/usr/bin/wcos-open start ", text)
                self.assertNotIn("/Users/", text)
                installed_names[aid] = dest.name

            parsed_all = self.desktop_metadata.parse_installed_desktop_entries(apps_dir)
            self.assertEqual({e["X-WCOS-App"] for e in parsed_all}, set(installed_names))

            # Uninstall the first 2 apps and verify zero orphaned .desktop or mimeapps references.
            removed_ids = [str(chosen[0]["id"]), str(chosen[1]["id"])]
            kept_id = str(chosen[2]["id"])
            for aid in removed_ids:
                self.assertTrue(
                    self.desktop_metadata.unregister_desktop_entry(aid, apps_dir, mimeapps)
                )
                # Idempotent second call returns False without raising.
                self.assertFalse(
                    self.desktop_metadata.unregister_desktop_entry(aid, apps_dir, mimeapps)
                )
                self.assertFalse((apps_dir / installed_names[aid]).exists())

            parsed_after = self.desktop_metadata.parse_installed_desktop_entries(apps_dir)
            self.assertEqual([e["X-WCOS-App"] for e in parsed_after], [kept_id])

            mime_text = mimeapps.read_text(encoding="utf-8")
            for aid in removed_ids:
                self.assertNotIn(installed_names[aid], mime_text)
            self.assertIn(installed_names[kept_id], mime_text)

            # Uninstall final app: zero wcos-*.desktop files or mimeapps references remain.
            self.assertTrue(
                self.desktop_metadata.unregister_desktop_entry(kept_id, apps_dir, mimeapps)
            )
            self.assertEqual(list(apps_dir.glob("wcos-*.desktop")), [])
            self.assertEqual(self.desktop_metadata.parse_installed_desktop_entries(apps_dir), [])
            final_mime_text = mimeapps.read_text(encoding="utf-8")
            self.assertNotIn(installed_names[kept_id], final_mime_text)
            self.assertIsNone(re.search(r"wcos-[a-z0-9._-]+\.desktop", final_mime_text))

    def test_uninstall_refuses_symlinks_and_winemenubuilder_stays_suppressed(self) -> None:
        """Uninstall refuses symlink targets and Wine winemenubuilder stays disabled."""
        sample_id = str(self.compat_center["apps"][0]["id"])
        desktop_name = self.desktop_metadata.desktop_entry_filename(sample_id)

        with tempfile.TemporaryDirectory(prefix="wcos-symlink-guard-") as td:
            root = Path(td)
            apps_dir = root / "applications"
            apps_dir.mkdir(parents=True, exist_ok=True)
            victim = root / "outside-important.txt"
            victim.write_text("keep-me", encoding="utf-8")
            (apps_dir / desktop_name).symlink_to(victim)

            with self.assertRaises(ValueError):
                self.desktop_metadata.unregister_desktop_entry(sample_id, apps_dir, None)
            self.assertTrue(victim.exists())
            self.assertEqual(victim.read_text(encoding="utf-8"), "keep-me")

            # Verify Wine's own winemenubuilder cannot silently drop unmanaged shortcuts.
            prefix = root / "prefix"
            prefix.mkdir(parents=True, exist_ok=True)
            res = self.wcos_firstboot.write_offline_guardrails(str(prefix))
            self.assertIn("winemenubuilder.exe=d", res["winedlloverrides"])
            marker = json.loads(Path(res["marker"]).read_text(encoding="utf-8"))
            self.assertIn("winemenubuilder.exe", marker["suppressed"])
            user_reg = (prefix / "user.reg").read_text(encoding="utf-8")
            self.assertIn('"winemenubuilder.exe"=""', user_reg)

    def test_zero_network_imports_ast(self) -> None:
        """Static AST check confirms zero network imports across launcher & metadata modules."""
        targets = (
            Path(__file__).resolve(),
            COMPAT_LAUNCHER_DIR / "wcos_firstboot.py",
            COMPAT_LAUNCHER_DIR / "firstboot_migrate.py",
            COMPAT_APPS_DIR / "desktop_metadata.py",
        )
        for path in targets:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        self.assertNotIn(top, NETWORK_IMPORTS, f"{path.name} imports {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".", 1)[0]
                    self.assertNotIn(top, NETWORK_IMPORTS, f"{path.name} imports from {node.module}")


if __name__ == "__main__":
    unittest.main()
