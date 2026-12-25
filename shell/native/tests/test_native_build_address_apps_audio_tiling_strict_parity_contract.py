#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract for shell/native/build.rs and
shell/native/src/{address,apps,audio_mixer,auto_tiling}.rs.

Zero network, zero QEMU.
"""
from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
BUILD_RS = REPO / "shell" / "native" / "build.rs"
ADDRESS_RS = REPO / "shell" / "native" / "src" / "address.rs"
APPS_RS = REPO / "shell" / "native" / "src" / "apps.rs"
AUDIO_MIXER_RS = REPO / "shell" / "native" / "src" / "audio_mixer.rs"
AUTO_TILING_RS = REPO / "shell" / "native" / "src" / "auto_tiling.rs"

FORBIDDEN_NET_MODULES = frozenset({
    "urllib",
    "urllib3",
    "requests",
    "httpx",
    "aiohttp",
    "http",
    "socket",
    "ssl",
    "ftplib",
    "smtplib",
    "xmlrpc",
    "websocket",
    "websockets",
    "paramiko",
})


class TestNativeBuildAddressAppsAudioTilingStrictParity(unittest.TestCase):
    def test_build_rs_strict_parity(self) -> None:
        src = BUILD_RS.read_text(encoding="utf-8")
        for token in (
            "cargo:rerun-if-changed=build.rs",
            "is_safe_link_token",
            "cargo:rustc-link-lib=dylib=gtk4-layer-shell",
        ):
            self.assertIn(token, src)
        self.assertNotIn("unsafe ", src)

    def test_address_rs_strict_env_and_scan_bounds(self) -> None:
        src = ADDRESS_RS.read_text(encoding="utf-8")
        for token in (
            "MAX_ADDRESS_INPUT_BYTES",
            "MAX_ADDRESS_DEPTH",
            "MAX_DIR_SCAN_ENTRIES",
            "is_safe_env_dir",
            '"/proc/"',
            '"/dev/"',
            '"/sys/"',
            "is_symlink()",
            "strict_parity_rejects_unsafe_env_dirs_and_scrubs_display_path",
        ):
            self.assertIn(token, src)
        self.assertNotIn("unsafe ", src)

    def test_apps_rs_strict_query_enrichment_and_argv_bounds(self) -> None:
        src = APPS_RS.read_text(encoding="utf-8")
        for token in (
            "MAX_SEARCH_QUERY_BYTES",
            "MAX_CENTER_QUERY_BYTES",
            "MAX_ENRICH_WORDS_PER_APP",
            "MAX_WINDOWS_ARGV",
            "strict_parity_rejects_control_chars_in_search_center_and_windows_command",
        ):
            self.assertIn(token, src)
        self.assertNotIn("unsafe ", src)

    def test_audio_mixer_and_auto_tiling_strict_bounds(self) -> None:
        audio_src = AUDIO_MIXER_RS.read_text(encoding="utf-8")
        for token in (
            "MAX_AUDIO_STREAMS",
            "MAX_AUDIO_JSON_BYTES",
            "MAX_CLIENT_FIELD_BYTES",
            "id == 0",
            "strict_parity_rejects_control_chars_and_zero_stream_id",
        ):
            self.assertIn(token, audio_src)
        self.assertNotIn("unsafe ", audio_src)

        tiling_src = AUTO_TILING_RS.read_text(encoding="utf-8")
        for token in (
            "MAX_TILED_WINDOWS_PER_DESKTOP",
            "MAX_STACK_TABS",
            "MAX_TILING_DESKTOPS",
            "try_desktop_mut",
            "set_gap_px",
            "saturating_add",
            "saturating_sub",
            "strict_parity_caps_desktops_and_avoids_coordinate_overflow",
        ):
            self.assertIn(token, tiling_src)
        self.assertNotIn("unsafe ", tiling_src)

    def test_spdx_and_zero_network_hygiene(self) -> None:
        for path in (BUILD_RS, ADDRESS_RS, APPS_RS, AUDIO_MIXER_RS, AUTO_TILING_RS, Path(__file__)):
            text = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:300], f"missing SPDX in {path}")
            if path != Path(__file__):
                self.assertIsNone(re.search(r"https?://", text), f"unexpected URL in {path}")
                self.assertNotIn("std::net", text, f"unexpected std::net in {path}")

        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=str(Path(__file__)))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES)


if __name__ == "__main__":
    unittest.main()
