#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only fail-closed boundary contract test for:
- shell/native/src/audio_mixer.rs
- shell/native/src/auto_tiling.rs
- shell/native/src/custom_zones.rs
- shell/native/src/night_light.rs

Verifies:
1. Audio mixer bounds (`MAX_AUDIO_STREAMS`, `MAX_AUDIO_JSON_BYTES`, `MAX_VOLUME_PCT`,
   `MAX_CLIENT_FIELD_BYTES`), NUL refusal, and duplicate stream ID deduplication.
2. Auto-tiling bounds (`MAX_TILED_WINDOWS_PER_DESKTOP`, `MAX_STACK_TABS`, `MAX_TILE_GAP_PX`),
   saturating stack IDs/geometry math, and zero-area fail-closed handling.
3. Custom zones bounds (`MAX_CUSTOM_TEMPLATES`, `MAX_ZONES_PER_TEMPLATE`, `MAX_ZONE_GAP_PX`,
   `MAX_MODIFIER_LEN`), NUL/control-char refusal, and non-panicking zero-area `to_work_area()`.
4. Night light bounds (`MIN_KELVIN`, `MAX_KELVIN`, `MAX_SCHEDULE_SETTING_BYTES`),
   NUL/control-char refusal, and ASCII-digit-only `parse_hhmm()`.
5. Zero `unsafe` Rust, zero `sh -c`, embedded `#[cfg(test)]` Rust unit tests, strict
   MPL-2.0 SPDX headers, and zero-network invariants.
"""

from __future__ import annotations

import ast
from pathlib import Path
import re
import unittest

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell" / "native" / "src"
AUDIO_RS = SRC / "audio_mixer.rs"
TILING_RS = SRC / "auto_tiling.rs"
ZONES_RS = SRC / "custom_zones.rs"
NIGHT_RS = SRC / "night_light.rs"

FORBIDDEN_NET_PATTERNS = (
    r"\bstd::net\b",
    r"\breqwest\b",
    r"\bhyper\b",
    r"\bureq\b",
    r"\bcurl\b",
    r"\bwget\b",
    r"https?://",
)
FORBIDDEN_PY_IMPORTS = {"socket", "urllib", "http", "requests", "httpx", "aiohttp"}


class AudioTilingZonesNightLightBoundaryContractTest(unittest.TestCase):
    def test_01_audio_mixer_bounds_nul_and_dedup(self) -> None:
        am = AUDIO_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_AUDIO_STREAMS",
            "MAX_AUDIO_JSON_BYTES",
            "MAX_VOLUME_PCT",
            "MAX_CLIENT_FIELD_BYTES",
            "contains('\\0')",
            "streams.iter().any(|s| s.id == id)",
        ):
            self.assertIn(tok, am, f"missing {tok} in audio_mixer.rs")

    def test_02_auto_tiling_bounds_and_saturating_math(self) -> None:
        at = TILING_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_TILED_WINDOWS_PER_DESKTOP",
            "MAX_STACK_TABS",
            "MAX_TILE_GAP_PX",
            "saturating_add",
            "outer.width <= 0 || outer.height <= 0",
        ):
            self.assertIn(tok, at, f"missing {tok} in auto_tiling.rs")

    def test_03_custom_zones_bounds_nul_and_zero_area_guard(self) -> None:
        cz = ZONES_RS.read_text(encoding="utf-8")
        for tok in (
            "MAX_CUSTOM_TEMPLATES",
            "MAX_ZONES_PER_TEMPLATE",
            "MAX_ZONE_GAP_PX",
            "MAX_MODIFIER_LEN",
            "contains('\\0')",
            "is_control()",
            "area.width <= 0 || area.height <= 0",
        ):
            self.assertIn(tok, cz, f"missing {tok} in custom_zones.rs")

    def test_04_night_light_bounds_nul_and_strict_hhmm(self) -> None:
        nl = NIGHT_RS.read_text(encoding="utf-8")
        for tok in (
            "MIN_KELVIN",
            "MAX_KELVIN",
            "MAX_SCHEDULE_SETTING_BYTES",
            "contains('\\0')",
            "is_control()",
            "is_ascii_digit",
        ):
            self.assertIn(tok, nl, f"missing {tok} in night_light.rs")

    def test_05_zero_unsafe_embedded_tests_spdx_and_zero_network(self) -> None:
        for path in (AUDIO_RS, TILING_RS, ZONES_RS, NIGHT_RS, Path(__file__)):
            txt = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(txt.splitlines()[:5]))
            if path.suffix == ".rs":
                self.assertNotIn("unsafe {", txt, f"unsafe block in {path.name}")
                self.assertNotIn("unsafe fn", txt, f"unsafe fn in {path.name}")
                self.assertNotIn("sh -c", txt, f"shell interpolation in {path.name}")
                self.assertIn("#[cfg(test)]", txt, f"missing #[cfg(test)] in {path.name}")
                self.assertGreaterEqual(txt.count("#[test]"), 4, f"expected >=4 tests in {path.name}")
                prod = txt.split("#[cfg(test)]", 1)[0]
                for pat in FORBIDDEN_NET_PATTERNS:
                    self.assertIsNone(re.search(pat, prod), f"forbidden net pattern {pat} in {path.name}")

        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_PY_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_PY_IMPORTS)


if __name__ == "__main__":
    unittest.main()
