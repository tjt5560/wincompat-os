#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline parity contract for desktop assets, launchers, labwc, graphics, and design.

Locks:
1. graphics/M1_SPEC.md and docs/design/DESKTOP_THEMES.md SPDX headers,
   zero broken relative links, zero host/personal paths, and Wayland/theme
   alignment with shell/session/labwc/rc.xml and shell/native/src/{theme,wallpaper}.rs.
2. docs/design/wallpapers/{aurora,dusk-ridges,glass-silk}.jpg 1:1 parity
   with the three themes, valid JPEG SOI/EOI + 1280x720 dimensions, and
   zero EXIF/XMP/GPS metadata.
3. shell/session/applications/*.desktop and shell/session/labwc/{rc,menu}.xml
   SPDX, quiet-shell/privacy defaults, allowlist-only keybinds, and Exec/flag
   parity with shell/native/src/main.rs.
"""

from __future__ import annotations

import re
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[3]
GRAPHICS_SPEC = REPO_ROOT / "graphics" / "M1_SPEC.md"
DESIGN_DIR = REPO_ROOT / "docs" / "design"
THEMES_DOC = DESIGN_DIR / "DESKTOP_THEMES.md"
WALLPAPERS_DIR = DESIGN_DIR / "wallpapers"
SESSION_DIR = REPO_ROOT / "shell" / "session"
SHELL_NATIVE = REPO_ROOT / "shell" / "native"

HOST_PATH_RE = re.compile(r"(/workspace/|/home/box\b|[A-Za-z]:\\Users\\)", re.IGNORECASE)


def _jpeg_dims(data: bytes) -> tuple[int, int] | None:
    i = 2
    while i + 9 < len(data):
        if data[i] != 0xFF:
            break
        marker = data[i + 1]
        if marker in (0xC0, 0xC2):
            h = int.from_bytes(data[i + 5 : i + 7], "big")
            w = int.from_bytes(data[i + 7 : i + 9], "big")
            return (w, h)
        length = int.from_bytes(data[i + 2 : i + 4], "big")
        if length < 2:
            break
        i += 2 + length
    return None


class DesktopAssetsLaunchersLabwcGraphicsAndDesignParityContractTest(unittest.TestCase):
    def test_graphics_and_design_docs_spdx_links_and_theme_parity(self) -> None:
        for doc in (GRAPHICS_SPEC, THEMES_DOC):
            txt = doc.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", txt[:200], f"Missing SPDX in {doc}")
            self.assertIsNone(HOST_PATH_RE.search(txt), f"Unexpected host path in {doc}")
            self.assertNotIn("http://", txt)
            self.assertNotIn("https://", txt)
            for lnk in re.findall(r"\[[^\]]+\]\(([^)]+)\)", txt):
                if lnk.startswith(("#", "mailto:")):
                    continue
                target = (doc.parent / lnk.split("#")[0]).resolve()
                self.assertTrue(target.exists(), f"Broken relative link {lnk!r} in {doc}")

        g_txt = GRAPHICS_SPEC.read_text(encoding="utf-8")
        for proto in ("wlroots", "xdg-shell", "xdg-decoration", "wlr-layer-shell", "wlr-foreign-toplevel-management"):
            self.assertIn(proto, g_txt)

        t_txt = THEMES_DOC.read_text(encoding="utf-8")
        aurora_pos = t_txt.find("**Aurora**")
        glass_pos = t_txt.find("**Glass Silk**")
        dusk_pos = t_txt.find("**Dusk Ridges**")
        self.assertTrue(0 <= aurora_pos < glass_pos < dusk_pos, "Aurora must be listed first")
        self.assertIn("Aurora preselected", t_txt)
        self.assertIn("no Microsoft wallpapers, icons or UI copying", t_txt)

        theme_rs = (SHELL_NATIVE / "src" / "theme.rs").read_text(encoding="utf-8")
        wallpaper_rs = (SHELL_NATIVE / "src" / "wallpaper.rs").read_text(encoding="utf-8")
        for slug in ("aurora", "glass-silk", "dusk-ridges"):
            self.assertIn(slug, theme_rs)
        for label in ("Aurora", "Glass Silk", "Dusk Ridges"):
            self.assertIn(label, wallpaper_rs)

        # Keep shared json.rs byte-identical.
        self.assertEqual(
            (SHELL_NATIVE / "src" / "json.rs").read_bytes(),
            (REPO_ROOT / "security" / "rust-verifier" / "src" / "json.rs").read_bytes(),
        )

    def test_wallpapers_jpeg_integrity_and_zero_exif_gps_metadata(self) -> None:
        jpgs = sorted(WALLPAPERS_DIR.glob("*"))
        self.assertEqual(
            [p.name for p in jpgs],
            ["aurora.jpg", "dusk-ridges.jpg", "glass-silk.jpg"],
        )
        for p in jpgs:
            data = p.read_bytes()
            self.assertGreater(len(data), 10_000, f"Wallpaper too small: {p}")
            self.assertLess(len(data), 2_000_000, f"Wallpaper unexpectedly large: {p}")
            self.assertEqual(data[:2], b"\xff\xd8", f"Missing JPEG SOI in {p}")
            self.assertEqual(data[-2:], b"\xff\xd9", f"Missing JPEG EOI in {p}")
            dims = _jpeg_dims(data)
            self.assertEqual(dims, (1280, 720), f"Unexpected dimensions in {p}: {dims}")
            self.assertNotIn(b"Exif\x00\x00", data, f"Unexpected EXIF metadata in {p}")
            self.assertNotIn(b"http://ns.adobe.com/xap", data, f"Unexpected XMP metadata in {p}")
            self.assertNotIn(b"GPS", data, f"Unexpected GPS marker in {p}")

    def test_desktop_launchers_and_labwc_quiet_shell_privacy_parity(self) -> None:
        desktop_files = sorted((SESSION_DIR / "applications").glob("*.desktop"))
        self.assertEqual(
            [p.name for p in desktop_files],
            [
                "org.wcos.Explorer.desktop",
                "org.wcos.SystemCheck.desktop",
                "wcos-explorer.desktop",
            ],
        )

        for df in desktop_files:
            txt = df.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", txt[:200])
            self.assertIsNone(HOST_PATH_RE.search(txt))
            self.assertNotIn("http://", txt)
            self.assertNotIn("https://", txt)
            kv = {}
            main_entry = txt.split("[Desktop Action ", 1)[0]
            for ln in main_entry.splitlines():
                if "=" in ln and not ln.lstrip().startswith("#"):
                    k, v = ln.split("=", 1)
                    kv[k.strip()] = v.strip()
            self.assertEqual(kv.get("Type"), "Application")
            self.assertEqual(kv.get("Terminal"), "false")
            self.assertTrue(kv.get("Name"))
            self.assertTrue(kv.get("Icon"))
            exec_cmd = kv.get("Exec", "")
            self.assertTrue(
                exec_cmd.startswith(("/usr/bin/wcos-", "wcos-explorer"))
                or (
                    df.name == "org.wcos.SystemCheck.desktop"
                    and exec_cmd == "/usr/libexec/wcos/wcos-shell --show-system-check"
                ),
                f"Unexpected Exec target in {df.name}: {exec_cmd!r}",
            )
            if df.name == "org.wcos.SystemCheck.desktop":
                self.assertEqual(kv.get("Exec"), "/usr/libexec/wcos/wcos-shell --show-system-check")
                self.assertEqual(kv.get("X-WCOS-Live-Desktop"), "true")
                self.assertIn("offline", kv.get("Comment", "").lower())

        menu_xml = SESSION_DIR / "labwc" / "menu.xml"
        rc_xml = SESSION_DIR / "labwc" / "rc.xml"
        for xf in (menu_xml, rc_xml):
            txt = xf.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", txt[:200])
            self.assertIsNone(HOST_PATH_RE.search(txt))
            self.assertNotIn("http://", txt)
            self.assertNotIn("https://", txt)

        menu_root = ET.fromstring(menu_xml.read_text(encoding="utf-8"))
        root_menu = menu_root.find("./menu[@id='root-menu']")
        self.assertIsNotNone(root_menu)
        self.assertEqual(len(list(root_menu)), 0)

        rc_root = ET.fromstring(rc_xml.read_text(encoding="utf-8"))
        self.assertEqual(rc_root.findtext("./core/decoration"), "server")
        kb = rc_root.find("./keyboard")
        self.assertIsNotNone(kb)
        self.assertIsNone(kb.find("./default"))

        keys = {el.attrib.get("key") for el in kb.findall("./keybind")}
        for required_key in ("Super_L", "W-e", "A-Tab", "A-S-Tab", "A-F4", "W-Up", "W-Down", "W-Left", "W-Right"):
            self.assertIn(required_key, keys)

        main_rs = (SHELL_NATIVE / "src" / "main.rs").read_text(encoding="utf-8")
        for act in kb.findall(".//action[@name='Execute']"):
            cmd = act.attrib.get("command", "")
            self.assertTrue(cmd.startswith("env -u DISPLAY /usr/"), f"Unsafe labwc Execute: {cmd!r}")
            for flag in re.findall(r"wcos-shell\s+(--[a-z0-9-]+)", cmd):
                self.assertIn(flag, main_rs, f"Unknown wcos-shell flag in rc.xml: {flag}")


if __name__ == "__main__":
    unittest.main()
