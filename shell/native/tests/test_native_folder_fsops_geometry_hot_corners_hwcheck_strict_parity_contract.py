#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract test for five shell/native/src Rust modules:
folder_search_tags.rs, fsops.rs, geometry.rs, hot_corners.rs, and hwcheck.rs.
"""

from __future__ import annotations

import ast
import pathlib
import re
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "shell" / "native" / "src"

TARGET_FILES = (
    "folder_search_tags.rs",
    "fsops.rs",
    "geometry.rs",
    "hot_corners.rs",
    "hwcheck.rs",
)

FORBIDDEN_NET_TOKENS = (
    "std::net",
    "TcpStream",
    "UdpSocket",
    "reqwest",
    "hyper::",
    "curl::",
    "http://",
    "https://",
)


class NativeFolderFsopsGeometryHotCornersHwcheckStrictParityContractTest(unittest.TestCase):
    def _read(self, name: str) -> str:
        path = SRC_DIR / name
        self.assertTrue(path.is_file(), f"missing target module: {path}")
        return path.read_text(encoding="utf-8")

    def test_spdx_safe_rust_and_offline_hygiene(self) -> None:
        for name in TARGET_FILES:
            text = self._read(name)
            first_line = text.splitlines()[0] if text.splitlines() else ""
            self.assertEqual(
                first_line,
                "// SPDX-License-Identifier: MPL-2.0",
                f"{name} missing strict MPL-2.0 SPDX header",
            )
            code_lines = "\n".join(
                line for line in text.splitlines() if not line.lstrip().startswith("//")
            )
            self.assertIsNone(
                re.search(r"\bunsafe\b", code_lines),
                f"{name} must stay 100% safe Rust without unsafe blocks",
            )
            for token in FORBIDDEN_NET_TOKENS:
                self.assertNotIn(token, text, f"{name} must remain strictly offline (found {token})")

    def test_folder_search_tags_strict_boundary_parity(self) -> None:
        text = self._read("folder_search_tags.rs")
        for marker in (
            "pub const MAX_FOLDER_PATH_BYTES: usize = 4096;",
            "pub const MAX_TAG_NAME_BYTES: usize = 32;",
            "s.trim().is_empty()",
            "s.len() > MAX_FOLDER_PATH_BYTES",
            "!meta.file_type().is_file() && !meta.file_type().is_dir()",
            "tag name must not contain control characters",
            "invalid search extension filter",
            "invalid search tag filter",
            "meta.file_type().is_symlink() || (!meta.is_dir() && !meta.is_file())",
        ):
            self.assertIn(marker, text, f"folder_search_tags.rs missing parity marker: {marker}")

    def test_fsops_strict_boundary_parity(self) -> None:
        text = self._read("fsops.rs")
        for marker in (
            "const O_NOFOLLOW: i32 = 0o400000;",
            "const O_NONBLOCK: i32 = 0o4000;",
            "const O_CLOEXEC: i32 = 0o2000000;",
            "const O_NOCTTY: i32 = 0o400;",
            "pub const MAX_FSOPS_PATH_BYTES: usize = 4096;",
            "b.iter().any(|&c| c < 0x20 || c == 0x7f)",
            "O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY",
            "O_NOFOLLOW | O_CLOEXEC | O_NOCTTY",
            "s.len() > MAX_FSOPS_PATH_BYTES",
            "reject_system_path(s)?;",
        ):
            self.assertIn(marker, text, f"fsops.rs missing parity marker: {marker}")

    def test_geometry_hot_corners_and_hwcheck_strict_boundary_parity(self) -> None:
        gm = self._read("geometry.rs")
        for marker in (
            "pub const MAX_SCALE_FACTOR: f64 = 8.0;",
            "scale.clamp(0.25, MAX_SCALE_FACTOR)",
            "mon_y.saturating_add(mon_h).saturating_sub(alloc_h)",
            "mon_x.saturating_add(mon_w).saturating_sub(alloc_w)",
        ):
            self.assertIn(marker, gm, f"geometry.rs missing parity marker: {marker}")

        hc = self._read("hot_corners.rs")
        for marker in (
            "pub const MIN_SWIPE_THRESHOLD_PX: i32 = 16;",
            "pub const MAX_SWIPE_THRESHOLD_PX: i32 = 256;",
            "area.x.checked_add(area.width).is_none()",
            "area.y.checked_add(area.height).is_none()",
            "else if now_ms < self.entered_at_ms",
            "cfg.threshold_px.clamp(MIN_SWIPE_THRESHOLD_PX, MAX_SWIPE_THRESHOLD_PX)",
        ):
            self.assertIn(marker, " ".join(hc.split()).replace("( ", "(").replace(" )", ")").replace(" .", "."), f"hot_corners.rs missing parity marker: {marker}")

        hw = self._read("hwcheck.rs")
        for marker in (
            "pub const MAX_HWCHECK_PATH_BYTES: usize = 4096;",
            "const O_NOCTTY: i32 = 0o400;",
            "O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY",
            "s.len() > MAX_HWCHECK_PATH_BYTES",
            "crate::text::clean(s, 240)",
        ):
            self.assertIn(marker, hw, f"hwcheck.rs missing parity marker: {marker}")

    def test_this_contract_suite_is_strictly_offline_and_host_only(self) -> None:
        tree = ast.parse(pathlib.Path(__file__).read_text(encoding="utf-8"))
        forbidden_imports = {"urllib", "http", "socket", "requests", "ftplib", "smtplib"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], forbidden_imports)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], forbidden_imports)


if __name__ == "__main__":
    unittest.main()
