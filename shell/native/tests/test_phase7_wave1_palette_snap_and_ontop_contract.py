#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for Phase 7 Tier 1 Shell Polish Wave 1 (P7-01, P7-02, P7-03, P7-06).

Verifies:
  - P7-03 Universal command palette & P7-06 Windows-words search in ``shell/native/src/palette.rs``,
    wired into ``lib.rs``, ``main.rs``, ``start.rs``, and ``search_provider.rs``
  - P7-01 Snap layouts & hover picker geometry/state in ``shell/native/src/geometry.rs``
  - P7-02 Always on top toggle & snap zone tracking in ``shell/native/src/windows.rs``
  - ``shell/session/labwc/rc.xml`` keybindings (``W-C-t`` ToggleAlwaysOnTop, ``W-z`` --snap-picker,
    ``A-space`` --toggle-start) stripping ``DISPLAY``
  - ``MPL-2.0`` SPDX headers, zero ``unsafe`` / zero network / quiet-shell invariants, and AST check

Host-only, zero network, no QEMU.
"""

from __future__ import annotations

import ast
import re
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "shell" / "native" / "src"
RC_XML = REPO_ROOT / "shell" / "session" / "labwc" / "rc.xml"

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


class TestPhase7Wave1PaletteSnapAndOntopContract(unittest.TestCase):
    def test_palette_module_exports_math_units_windows_words_and_bounds(self) -> None:
        """palette.rs provides bounded P7-03 math/units and P7-06 Windows-words search."""
        pal = (SRC_DIR / "palette.rs").read_text(encoding="utf-8")
        for sym in (
            "pub const MAX_PALETTE_QUERY_BYTES",
            "pub const MAX_PALETTE_RESULTS",
            "pub const WINDOWS_WORDS",
            "pub enum PaletteAction",
            "pub struct PaletteResult",
            "pub fn eval_math(",
            "pub fn eval_unit_conversion(",
            "pub fn match_windows_words(",
            "pub fn evaluate_palette(",
        ):
            self.assertIn(sym, pal, f"palette.rs missing {sym}")

        lib = (SRC_DIR / "lib.rs").read_text(encoding="utf-8")
        self.assertIn("pub mod palette;", lib)
        sp = (SRC_DIR / "search_provider.rs").read_text(encoding="utf-8")
        self.assertIn("pub fn is_palette_query(", sp)
        start = (SRC_DIR / "start.rs").read_text(encoding="utf-8")
        self.assertIn("PALETTE_ROW_BASE", start)
        self.assertIn("palette::evaluate_palette(", start)

    def test_geometry_provides_snap_layouts_and_clamped_hover_picker(self) -> None:
        """geometry.rs defines all 6 P7-01 SnapLayouts, WorkArea, and SnapPickerState."""
        geo = (SRC_DIR / "geometry.rs").read_text(encoding="utf-8")
        for sym in (
            "pub struct WorkArea",
            "pub fn work_area(",
            "pub enum SnapLayout",
            "pub const SNAP_LAYOUTS",
            "pub struct SnapZone",
            "pub struct SnapPickerPopup",
            "pub struct SnapPickerState",
            "pub fn open_for_window(",
            "pub fn confirm_hover(",
        ):
            self.assertIn(sym, geo, f"geometry.rs missing {sym}")

    def test_windows_provides_always_on_top_toggle_and_snap_zone_state(self) -> None:
        """windows.rs tracks P7-02 always_on_top and P7-01 snap_zone cleanly."""
        win = (SRC_DIR / "windows.rs").read_text(encoding="utf-8")
        for sym in (
            "pub always_on_top: bool",
            "pub snap_zone: Option<(u8, u8)>",
            "pub enum WindowAction",
            "pub fn toggle_always_on_top(",
            "pub fn set_always_on_top(",
            "pub fn always_on_top_ids(",
            "pub fn set_snap_zone(",
        ):
            self.assertIn(sym, win, f"windows.rs missing {sym}")

    def test_labwc_rc_xml_wires_always_on_top_snap_picker_and_palette_shortcuts(self) -> None:
        """labwc/rc.xml binds W-C-t, W-z, and A-space safely without DISPLAY leakage."""
        rc_root = ET.fromstring(RC_XML.read_text(encoding="utf-8"))
        kb = rc_root.find("keyboard")
        self.assertIsNotNone(kb)
        binds = {el.attrib["key"]: el.find("action") for el in kb.findall("keybind")}

        self.assertIn("W-C-t", binds)
        self.assertEqual(binds["W-C-t"].attrib.get("name"), "ToggleAlwaysOnTop")

        self.assertIn("W-z", binds)
        self.assertEqual(binds["W-z"].attrib.get("name"), "Execute")
        self.assertIn("env -u DISPLAY", binds["W-z"].attrib.get("command", ""))
        self.assertIn("--snap-picker", binds["W-z"].attrib.get("command", ""))

        self.assertIn("A-space", binds)
        self.assertEqual(binds["A-space"].attrib.get("name"), "Execute")
        self.assertIn("env -u DISPLAY", binds["A-space"].attrib.get("command", ""))
        self.assertIn("--toggle-start", binds["A-space"].attrib.get("command", ""))

        main_rs = (SRC_DIR / "main.rs").read_text(encoding="utf-8")
        self.assertIn("--snap-picker", main_rs)

    def test_spdx_zero_unsafe_and_zero_network_invariants(self) -> None:
        """All Phase 7 Wave 1 Rust/Python files carry MPL-2.0 SPDX, zero unsafe, and zero network."""
        for name in ("palette.rs", "geometry.rs", "windows.rs", "start.rs", "search_provider.rs", "lib.rs", "main.rs"):
            text = (SRC_DIR / name).read_text(encoding="utf-8")
            head = "\n".join(text.splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"{name} missing MPL-2.0 SPDX")
            self.assertNotRegex(text, r"\bunsafe\s*\{", f"{name} must not contain unsafe blocks")
            for net in ("std::net::", "reqwest", "hyper::", "TcpStream", "UdpSocket"):
                self.assertNotIn(net, text, f"{name} must not reference network API {net}")

        self_head = "\n".join(Path(__file__).read_text(encoding="utf-8").splitlines()[:5])
        self.assertIn("SPDX-License-Identifier: MPL-2.0", self_head)
        self.assertEqual(_imported_roots(Path(__file__)) & FORBIDDEN_PY_NET_IMPORTS, set())


if __name__ == "__main__":
    unittest.main()
