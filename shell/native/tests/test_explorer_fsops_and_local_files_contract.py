#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for shell/native explorer, fsops, local_files, address, search_provider, and wcos-explorer binary.

Verifies:
  - ``explorer.rs`` & ``bin/wcos-explorer.rs`` application ID (``org.wcos.Explorer``),
    ``/usr/bin/wcos-open`` launch path, ``#![forbid(unsafe_code)]``, and ``HANDLES_OPEN | NON_UNIQUE``
  - ``fsops.rs`` safe/atomic file operations (``O_NOFOLLOW``, ``TEMP_PREFIX``, ``Trash``,
    ``UndoStack``, ``Cancel``, ``check_name``, ``list_dir``, ``remove_tree``) and embedded tests
  - ``local_files.rs``, ``address.rs``, and ``search_provider.rs`` bounded directory/search caps
    (``MAX_FILES_TOTAL=256``, ``MAX_DEPTH=2``, ``MAX_CUSTOM_TEMPLATE_LEN=512``,
    ``MAX_QUERY_DISPLAY_CHARS=64``) and embedded unit-test counts
  - Zero ``unsafe``, zero ``std::net``/network crates, zero external URLs in production code,
    and zero ad wording across all 6 Rust modules
  - ``MPL-2.0`` SPDX headers and AST zero-network guarantees

Host-only, zero network, no QEMU.
"""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "shell" / "native" / "src"

MODULES = (
    "explorer.rs",
    "fsops.rs",
    "local_files.rs",
    "address.rs",
    "search_provider.rs",
    "bin/wcos-explorer.rs",
)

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


def _prod_code(path: Path) -> str:
    return path.read_text(encoding="utf-8").split("#[cfg(test)]", 1)[0]


def _test_count(path: Path) -> int:
    return len(re.findall(r"#\[test\]", path.read_text(encoding="utf-8")))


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


class TestExplorerFsopsAndLocalFilesContract(unittest.TestCase):
    def test_explorer_and_bin_entrypoint_contract(self) -> None:
        """explorer.rs and bin/wcos-explorer.rs expose org.wcos.Explorer and forbid unsafe code."""
        exp_path = SRC_DIR / "explorer.rs"
        exp = _prod_code(exp_path)
        for needle in (
            'const WCOS_OPEN: &str = "/usr/bin/wcos-open";',
            'const APP_ID: &str = "org.wcos.Explorer";',
            "pub const ID: &str = APP_ID;",
            "pub struct Explorer",
        ):
            self.assertIn(needle, exp, f"explorer.rs missing {needle!r}")
        self.assertGreaterEqual(_test_count(exp_path), 14)

        bin_path = SRC_DIR / "bin" / "wcos-explorer.rs"
        bin_src = bin_path.read_text(encoding="utf-8")
        for needle in (
            "#![forbid(unsafe_code)]",
            ".application_id(explorer::ID)",
            "ApplicationFlags::HANDLES_OPEN",
            "ApplicationFlags::NON_UNIQUE",
            "explorer::Explorer::build",
        ):
            self.assertIn(needle, bin_src, f"bin/wcos-explorer.rs missing {needle!r}")

    def test_fsops_safe_atomic_and_trash_undo_contract(self) -> None:
        """fsops.rs enforces O_NOFOLLOW, atomic temp prefix, Trash/UndoStack, and embedded tests."""
        fsops_path = SRC_DIR / "fsops.rs"
        fsops = _prod_code(fsops_path)
        for needle in (
            "const O_NOFOLLOW: i32 = 0o400000;",
            'pub const TEMP_PREFIX: &str = ".wcos-files-tmp-";',
            "pub enum Error",
            "pub enum Conflict",
            "pub enum Answer",
            "pub enum SortBy",
            "pub struct Cancel",
            "pub struct Control",
            "pub struct Progress",
            "pub struct Trash",
            "pub struct UndoStack",
            "pub fn check_name",
            "pub fn list_dir",
            "pub fn remove_tree",
        ):
            self.assertIn(needle, fsops, f"fsops.rs missing {needle!r}")
        self.assertGreaterEqual(_test_count(fsops_path), 21)

    def test_local_files_address_and_search_provider_bounds_contract(self) -> None:
        """local_files.rs, address.rs, and search_provider.rs enforce bounded indexing and search caps."""
        lf_path = SRC_DIR / "local_files.rs"
        lf = _prod_code(lf_path)
        for needle in (
            'pub const FILE_ID_PREFIX: &str = "/file:";',
            "pub const MAX_FILES_TOTAL: usize = 256;",
            "pub const MAX_DEPTH: usize = 2;",
            'const USER_DIRS: [&str; 3] = ["Documents", "Desktop", "Downloads"];',
            "pub fn index_user_files",
            "pub fn file_path_from_id",
            "pub fn open_local_file",
        ):
            self.assertIn(needle, lf, f"local_files.rs missing {needle!r}")
        self.assertGreaterEqual(_test_count(lf_path), 3)

        addr_path = SRC_DIR / "address.rs"
        addr = _prod_code(addr_path)
        for needle in (
            "pub enum AddressError",
            "pub struct Locations",
            "pub fn resolve",
            "pub fn display_path",
        ):
            self.assertIn(needle, addr, f"address.rs missing {needle!r}")
        self.assertGreaterEqual(_test_count(addr_path), 5)

        sp_path = SRC_DIR / "search_provider.rs"
        sp = _prod_code(sp_path)
        for needle in (
            "pub const MAX_CUSTOM_TEMPLATE_LEN: usize = 512;",
            "const MAX_QUERY_DISPLAY_CHARS: usize = 64;",
            "pub const BUILTIN_PROVIDERS:",
            "pub enum SearchProvider",
            "pub struct BuiltinProvider",
            "pub fn parse_custom_template",
            "pub fn percent_encode_query",
            "pub fn open_web_url",
        ):
            self.assertIn(needle, sp, f"search_provider.rs missing {needle!r}")
        self.assertGreaterEqual(_test_count(sp_path), 5)

    def test_six_modules_zero_unsafe_zero_network_and_quiet_shell(self) -> None:
        """All 6 Rust modules have zero unsafe code, zero network APIs/URLs in prod code, and zero ad wording."""
        for rel in MODULES:
            path = SRC_DIR / rel
            full_lower = path.read_text(encoding="utf-8").lower()
            prod_lower = _prod_code(path).lower()
            for forbidden in (
                "unsafe {",
                "unsafe fn",
                "std::net",
                "tcpstream",
                "udpsocket",
                "reqwest",
                "sponsored",
                "suggested",
            ):
                self.assertNotIn(forbidden, full_lower, f"{rel} contains forbidden token {forbidden!r}")
            for scheme in ("http://", "https://", "ws://", "wss://"):
                self.assertNotIn(scheme, prod_lower, f"{rel} prod code contains URL scheme {scheme!r}")

    def test_spdx_headers_and_ast_zero_network_invariants(self) -> None:
        """All 6 Rust modules and this test carry MPL-2.0 SPDX headers and zero network imports."""
        for path in [*(SRC_DIR / rel for rel in MODULES), Path(__file__)]:
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                head,
                f"Missing MPL-2.0 SPDX header in {path.relative_to(REPO_ROOT)}",
            )

        bad_imports = _imported_roots(Path(__file__)) & FORBIDDEN_PY_NET_IMPORTS
        self.assertEqual(bad_imports, set(), f"Forbidden network imports: {bad_imports}")


if __name__ == "__main__":
    unittest.main()
