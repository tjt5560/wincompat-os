#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract for shell/native/src/:
controller_launcher.rs, custom_zones.rs, events.rs, files_polish.rs,
and files_tabs_archive.rs.
"""

from __future__ import annotations

import ast
from pathlib import Path
import unittest

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell" / "native" / "src"

TARGETS = {
    "controller_launcher.rs": SRC / "controller_launcher.rs",
    "custom_zones.rs": SRC / "custom_zones.rs",
    "events.rs": SRC / "events.rs",
    "files_polish.rs": SRC / "files_polish.rs",
    "files_tabs_archive.rs": SRC / "files_tabs_archive.rs",
}

FORBIDDEN_NET_IMPORTS = {
    "urllib",
    "urllib.request",
    "http",
    "http.client",
    "socket",
    "requests",
    "httpx",
}


class TestNativeControllerZonesEventsFilesStrictParity(unittest.TestCase):
    def test_spdx_safe_rust_and_zero_network_for_all_five_modules(self) -> None:
        for name, path in TARGETS.items():
            text = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text, name)
            self.assertNotIn("unsafe ", text, name)
            self.assertNotIn("unsafe{", text, name)
            self.assertNotIn("std::net", text, name)
            self.assertNotIn("TcpStream", text, name)
            self.assertNotIn("UdpSocket", text, name)

        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name, FORBIDDEN_NET_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module, FORBIDDEN_NET_IMPORTS)

    def test_controller_launcher_strict_path_and_argv_bounds(self) -> None:
        text = TARGETS["controller_launcher.rs"].read_text(encoding="utf-8")
        for token in (
            "pub const MAX_CLI_PATH_BYTES: usize = 4096;",
            "pub const MAX_LAUNCHER_COLUMNS: usize = 16;",
            "columns.clamp(1, MAX_LAUNCHER_COLUMNS)",
            "cli_path.trim().is_empty()",
            "cli_path.len() > MAX_CLI_PATH_BYTES",
            "!meta.file_type().is_file()",
            "a.trim().is_empty()",
            'matches!(a.as_str(), "sh" | "bash" | "dash" | "zsh" | "env" | "-c")',
        ):
            self.assertIn(token, text)

    def test_custom_zones_strict_id_bounds_and_saturating_geometry(self) -> None:
        text = TARGETS["custom_zones.rs"].read_text(encoding="utf-8")
        for token in (
            "pub const MAX_TEMPLATE_ID_BYTES: usize = 64;",
            "pub const MAX_TEMPLATE_NAME_BYTES: usize = 128;",
            "id.len() > MAX_TEMPLATE_ID_BYTES",
            "id.chars().any(|c| c.is_control())",
            "if clean_id.is_empty()",
            "area.x.checked_add(area.width).is_none()",
            "!template.zones.iter().all(ZoneCell::is_valid)",
            "app_id.chars().any(|c| c.is_control())",
        ):
            self.assertIn(token, text)

    def test_events_strict_control_char_and_match_window_bounds(self) -> None:
        text = " ".join(TARGETS["events.rs"].read_text(encoding="utf-8").split()).replace("( ", "(").replace(" )", ")")
        for token in (
            "pub const MAX_EVENT_EXES: usize = 4096;",
            "!matches!(b, b'\\t' | b'\\r' | b'\\n')",
            "b == 0x7f",
            "sanitize_card_text(&compat::string(&v, \"file\", 100)",
            "app_id.trim().is_empty()",
            "app_id.contains(\"..\")",
            ".take(MAX_EVENT_EXES)",
        ):
            self.assertIn(token, text)

    def test_files_polish_and_files_tabs_archive_strict_path_and_verdict_parity(self) -> None:
        fp = TARGETS["files_polish.rs"].read_text(encoding="utf-8")
        for token in (
            "pub const MAX_THUMB_PATH_BYTES: usize = 4096;",
            "src_s.len() > MAX_THUMB_PATH_BYTES",
            "!meta.file_type().is_file()",
            "if paths.is_empty() || paths.len() > MAX_CLIPBOARD_URIS",
            "if uri.len() > MAX_THUMB_PATH_BYTES",
            "s.starts_with(\"/proc/\")",
        ):
            self.assertIn(token, fp)

        fa = TARGETS["files_tabs_archive.rs"].read_text(encoding="utf-8")
        for token in (
            "pub const MAX_ARCHIVE_PATH_BYTES: usize = 4096;",
            "fn validate_safe_absolute_file_path(p: &Path) -> Result<String, String>",
            "let _ = validate_safe_absolute_file_path(&archive)?;",
            "let hook_s = validate_safe_absolute_file_path(hook_script)?;",
            "let arc_s = validate_safe_absolute_file_path(archive_path)?;",
            "if let Err(reason) = validate_safe_absolute_file_path(extracted_path)",
            "let safe_verdict = clean_title(verdict);",
        ):
            self.assertIn(token, fa)


if __name__ == "__main__":
    unittest.main()
