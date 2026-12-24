#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for shell/session (wcos-desktop-session, labwc XML, desktop entries, docs).

Complements ``test_explorer_desktop_and_mockup_assets_contract.py`` by verifying:
  - XML well-formedness, keybinding/autostart/DISPLAY-stripping, and empty root-menu
    invariants in ``shell/session/labwc/{rc.xml,menu.xml}``
  - POSIX ``sh -n`` syntax, executable mode, crash-window/signal/compositor-liveness
    contract, and live fail-closed exit when ``WAYLAND_DISPLAY`` is unset in
    ``shell/session/wcos-desktop-session``
  - ``shell/session/applications/wcos-explorer.desktop`` schema and cross-file parity
    with ``org.wcos.Explorer.desktop`` and ``labwc/rc.xml``
  - ``shell/session/README.md`` install-table/link integrity and
    ``shell/session/app-data-problem.txt`` recovery copy + ``WCOS-DATA: ERROR`` marker
  - ``MPL-2.0`` SPDX headers and AST/text zero-network/telemetry invariants

Host-only, zero network, no QEMU.
"""

from __future__ import annotations

import ast
import configparser
import os
import re
import subprocess
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SESSION_DIR = REPO_ROOT / "shell" / "session"

SESSION_SCRIPT = SESSION_DIR / "wcos-desktop-session"
SESSION_README = SESSION_DIR / "README.md"
APP_DATA_PROBLEM = SESSION_DIR / "app-data-problem.txt"
RC_XML = SESSION_DIR / "labwc" / "rc.xml"
MENU_XML = SESSION_DIR / "labwc" / "menu.xml"
WCOS_EXPLORER_DESKTOP = SESSION_DIR / "applications" / "wcos-explorer.desktop"
ORG_EXPLORER_DESKTOP = SESSION_DIR / "applications" / "org.wcos.Explorer.desktop"

FORBIDDEN_PY_NET_IMPORTS = frozenset(
    {
        "urllib",
        "urllib3",
        "requests",
        "http",
        "httpx",
        "aiohttp",
        "socket",
        "ssl",
        "ftplib",
        "smtplib",
        "xmlrpc",
        "websocket",
    }
)


def _parse_desktop(path: Path) -> configparser.SectionProxy:
    cfg = configparser.ConfigParser(interpolation=None)
    cfg.optionxform = str
    cfg.read_string(path.read_text(encoding="utf-8"))
    if cfg.sections() != ["Desktop Entry"]:
        raise AssertionError(f"{path} sections = {cfg.sections()!r}, expected ['Desktop Entry']")
    return cfg["Desktop Entry"]


def _imported_roots(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".", 1)[0])
    return roots


class TestShellSessionLabwcAndDesktopEntriesContract(unittest.TestCase):
    def test_labwc_rc_and_menu_xml_well_formed_and_locked_down(self) -> None:
        """rc.xml and menu.xml parse cleanly, disable default labwc bindings/menus, and strip DISPLAY."""
        rc_root = ET.fromstring(RC_XML.read_text(encoding="utf-8"))
        self.assertEqual(rc_root.tag, "labwc_config")

        core = rc_root.find("core")
        self.assertIsNotNone(core)
        self.assertEqual(core.findtext("decoration"), "server")
        self.assertEqual(core.findtext("gap"), "0")

        kb = rc_root.find("keyboard")
        self.assertIsNotNone(kb)
        self.assertIsNone(kb.find("default"), "labwc default keyboard bindings must remain disabled")

        mouse = rc_root.find("mouse")
        self.assertIsNotNone(mouse)
        self.assertIsNotNone(mouse.find("default"))

        binds: dict[str, tuple[dict[str, str], dict[str, str]]] = {}
        for kb_el in kb.findall("keybind"):
            key = kb_el.attrib["key"]
            act = kb_el.find("action")
            self.assertIsNotNone(act, f"keybind {key!r} missing <action>")
            binds[key] = (dict(kb_el.attrib), dict(act.attrib))

        expected_keys = {
            "Super_L",
            "W-e",
            "A-Tab",
            "A-S-Tab",
            "A-F4",
            "W-Up",
            "W-Down",
            "W-Left",
            "W-Right",
            "W-C-t",
            "W-z",
            "A-space",
            "W-v",
            "W-S-s",
            "W-Tab",
            "W-S-z",
            "W-y",
            "W-C-Left",
            "W-C-Right",
            "W-C-d",
            "W-S-c",
            "W-slash",
            "W-S-g",
        }
        self.assertEqual(set(binds.keys()), expected_keys)

        self.assertEqual(binds["Super_L"][0].get("onRelease"), "yes")
        self.assertEqual(
            binds["Super_L"][1],
            {"name": "Execute", "command": "env -u DISPLAY /usr/libexec/wcos/wcos-shell --toggle-start"},
        )
        self.assertEqual(
            binds["W-e"][1],
            {"name": "Execute", "command": "env -u DISPLAY /usr/bin/wcos-explorer"},
        )
        self.assertEqual(binds["A-Tab"][1], {"name": "NextWindow"})
        self.assertEqual(binds["A-S-Tab"][1], {"name": "PreviousWindow"})
        self.assertEqual(binds["A-F4"][1], {"name": "Close"})
        self.assertEqual(binds["W-Up"][1], {"name": "Maximize"})
        self.assertEqual(binds["W-Down"][1], {"name": "UnMaximize"})
        self.assertEqual(binds["W-Left"][1], {"name": "SnapToEdge", "direction": "left"})
        self.assertEqual(binds["W-Right"][1], {"name": "SnapToEdge", "direction": "right"})

        for key, (_kattr, aattr) in binds.items():
            if aattr.get("name") == "Execute":
                self.assertTrue(
                    aattr.get("command", "").startswith("env -u DISPLAY "),
                    f"Execute keybind {key!r} must strip DISPLAY",
                )

        # menu.xml must define only an empty root-menu (no Reconfigure/Exit items)
        menu_root = ET.fromstring(MENU_XML.read_text(encoding="utf-8"))
        self.assertEqual(menu_root.tag, "openbox_menu")
        menus = menu_root.findall("menu")
        self.assertEqual(len(menus), 1)
        self.assertEqual(menus[0].attrib.get("id"), "root-menu")
        self.assertEqual(menus[0].attrib.get("label"), "")
        self.assertEqual(list(menus[0]), [], "root-menu must stay empty")

    def test_wcos_desktop_session_posix_syntax_and_fail_closed_behavior(self) -> None:
        """wcos-desktop-session is executable POSIX sh, matches supervision contract, and fails closed without WAYLAND_DISPLAY."""
        self.assertTrue(os.access(SESSION_SCRIPT, os.X_OK), "wcos-desktop-session must be executable")
        text = SESSION_SCRIPT.read_text(encoding="utf-8")
        self.assertEqual(text.splitlines()[0], "#!/bin/sh")

        chk = subprocess.run(["sh", "-n", str(SESSION_SCRIPT)], capture_output=True, text=True, check=False)
        self.assertEqual(chk.returncode, 0, f"sh -n failed: {chk.stderr}")

        for needle in (
            "SHELL_CMD=${WCOS_SHELL_CMD:-/usr/libexec/wcos/wcos-shell}",
            "APP_DISPLAY_CMD=${WCOS_APP_DISPLAY_CMD:-/usr/libexec/wcos/wcos-app-display}",
            "MAX_CRASHES=3",
            "WINDOW=60",
            "unset DISPLAY XAUTHORITY",
            "compositor_alive()",
            'trap \'stop $?\' EXIT',
            'trap \'stop 0\' TERM INT HUP',
            '[ "$rc" -eq 129 ] || [ "$rc" -eq 130 ] || [ "$rc" -eq 143 ]',
        ):
            self.assertIn(needle, text, f"wcos-desktop-session missing {needle!r}")

        # Live fail-closed check when WAYLAND_DISPLAY is absent (zero network, no labwc)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
        res = subprocess.run([str(SESSION_SCRIPT)], env=env, capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 1)
        self.assertIn("WAYLAND_DISPLAY isn't set", res.stderr)

    def test_wcos_explorer_desktop_and_cross_entry_parity(self) -> None:
        """wcos-explorer.desktop is valid and aligns with org.wcos.Explorer.desktop and rc.xml."""
        wcos = _parse_desktop(WCOS_EXPLORER_DESKTOP)
        org = _parse_desktop(ORG_EXPLORER_DESKTOP)

        self.assertEqual(wcos.get("GenericName"), "File Manager")
        self.assertEqual(wcos.get("Exec"), "/usr/bin/wcos-explorer %f")
        self.assertTrue(wcos.get("Comment", "").strip())

        keywords = wcos.get("Keywords", "")
        self.assertTrue(keywords.endswith(";"))
        self.assertTrue({"files", "folders", "explorer"}.issubset(set(keywords.split(";"))))

        # Shared identity/behavior fields stay in sync across both desktop entries
        for key in ("Type", "Name", "Icon", "Terminal", "StartupNotify", "Categories", "MimeType"):
            self.assertEqual(
                wcos.get(key),
                org.get(key),
                f"Desktop entry mismatch on {key!r}: {wcos.get(key)!r} vs {org.get(key)!r}",
            )

        # Exec binary matches labwc W-e binding
        self.assertIn("/usr/bin/wcos-explorer", RC_XML.read_text(encoding="utf-8"))

    def test_session_readme_and_app_data_problem_contract(self) -> None:
        """README.md install paths & links resolve; app-data-problem.txt preserves DN-0006 recovery copy."""
        readme = SESSION_README.read_text(encoding="utf-8")
        for needle in (
            "/usr/libexec/wcos/wcos-desktop-session",
            "/usr/share/wcos/labwc/",
            "/usr/share/applications/wcos-explorer.desktop",
            "labwc -C /usr/share/wcos/labwc -S /usr/libexec/wcos/wcos-desktop-session",
            "wcos-shell --toggle-start",
            "/usr/bin/wcos-explorer",
            "shell/session/tests/test_session.py",
        ):
            self.assertIn(needle, readme, f"shell/session/README.md missing {needle!r}")

        self.assertTrue((REPO_ROOT / "shell/session/tests/test_session.py").is_file())
        for target in re.findall(r"\[[^\]]+\]\(([^)#]+)\)", readme):
            self.assertFalse(target.startswith(("http://", "https://")))
            self.assertTrue((SESSION_README.parent / target).resolve().exists(), f"Broken link {target!r}")

        msg = APP_DATA_PROBLEM.read_text(encoding="utf-8")
        for needle in (
            "WCOS can't open your files and apps",
            "WCOS hasn't erased or repaired anything.",
            "1. ",
            "2. ",
            "3. ",
            "WCOS-DATA: ERROR",
        ):
            self.assertIn(needle, msg, f"app-data-problem.txt missing {needle!r}")

    def test_spdx_headers_and_zero_network_telemetry_invariants(self) -> None:
        """Commentable session files carry MPL-2.0 SPDX headers; all 7 targets + this test are zero-network."""
        for path in (SESSION_SCRIPT, RC_XML, MENU_XML, WCOS_EXPLORER_DESKTOP, Path(__file__)):
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                head,
                f"Missing MPL-2.0 SPDX header in {path.relative_to(REPO_ROOT)}",
            )

        bad_imports = _imported_roots(Path(__file__)) & FORBIDDEN_PY_NET_IMPORTS
        self.assertEqual(bad_imports, set(), f"Forbidden network imports: {bad_imports}")

        all_targets = (
            SESSION_SCRIPT,
            SESSION_README,
            APP_DATA_PROBLEM,
            RC_XML,
            MENU_XML,
            WCOS_EXPLORER_DESKTOP,
            ORG_EXPLORER_DESKTOP,
        )
        for path in all_targets:
            lower = path.read_text(encoding="utf-8").lower()
            for forbidden in ("http://", "https://", "ws://", "wss://", "curl ", "wget ", "telemetry"):
                self.assertNotIn(
                    forbidden,
                    lower,
                    f"Forbidden network/telemetry token {forbidden!r} in {path.relative_to(REPO_ROOT)}",
                )


if __name__ == "__main__":
    unittest.main()
