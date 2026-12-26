#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline host-only static audit & ratchet contract for Shell Rust production
code across all 60 shell/native/src/**/*.rs modules:

  1. Strictly zero `.split_at(...)` / `.split_at_mut(...)` calls in production
     code outside #[cfg(test)].
  2. Strict per-file and total ratchet on direct `[idx]` element indexing
     (<= 102 audited bounds-checked sites across 21 files; zero new files or
     unchecked indexing sites may enter).
  3. Strict audit & ratchet on lossy integer narrowing `as` casts
     (`as u8|u16|u32|i8|i16|i32|usize|isize` <= 108 total), plus a dedicated
     ratchet on the 27 `meta.len() as usize` / `fmeta.len() as usize` file-size
     narrowing casts across 14 modules (queued to widen to `as u64` in the next
     `cargo test` window).
  4. Byte-identical json.rs parity with security/rust-verifier/src/json.rs,
     MPL-2.0 SPDX headers, and zero PYTHONPATH= entries in suite.toml.

Runs strictly offline under HOME=/nonexistent with zero PYTHONPATH, zero
cargo build, zero QEMU, and temp dirs only.
"""

from __future__ import annotations

import filecmp
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = ROOT / "shell" / "native" / "src"

MOD_TESTS_RE = re.compile(r"^\s*#\[cfg\(test\)\]", re.M)
SPLIT_AT_RE = re.compile(r"\.split_at(?:_mut)?\s*\(")
REAL_IDX_RE = re.compile(r"(?<![#!\[a-zA-Z0-9_])([a-zA-Z_][a-zA-Z0-9_]*)\[([^\[\]\n;]+?)\]")
NARROW_AS_RE = re.compile(r"\bas\s+(?:u8|u16|u32|i8|i16|i32|usize|isize)\b")
META_LEN_AS_USIZE_RE = re.compile(r"\b(?:meta|fmeta)\.len\(\)\s*as\s+usize\b")

NON_INDEX_KEYWORDS = frozenset(
    {
        "in",
        "let",
        "if",
        "else",
        "match",
        "return",
        "Some",
        "None",
        "Ok",
        "Err",
        "vec",
        "format",
        "matches",
        "cfg",
        "allow",
        "derive",
        "repr",
        "test",
        "doc",
        "must_use",
        "inline",
        "serde",
        "assert",
        "assert_eq",
        "pub",
        "fn",
        "const",
        "static",
        "type",
    }
)

AUDITED_DIRECT_IDX_CAPS: dict[str, int] = {
    "shell/native/src/address.rs": 3,
    "shell/native/src/auto_tiling.rs": 11,
    "shell/native/src/compat_report.rs": 10,
    "shell/native/src/custom_zones.rs": 4,
    "shell/native/src/explorer.rs": 6,
    "shell/native/src/files_polish.rs": 5,
    "shell/native/src/files_tabs_archive.rs": 2,
    "shell/native/src/fsops.rs": 2,
    "shell/native/src/install_handoff.rs": 9,
    "shell/native/src/launch.rs": 1,
    "shell/native/src/notice.rs": 5,
    "shell/native/src/oobe.rs": 1,
    "shell/native/src/palette.rs": 7,
    "shell/native/src/phone_link_ui.rs": 9,
    "shell/native/src/setup_migration.rs": 4,
    "shell/native/src/theme.rs": 5,
    "shell/native/src/timing.rs": 2,
    "shell/native/src/tray.rs": 2,
    "shell/native/src/virtual_desktops.rs": 6,
    "shell/native/src/window_overview.rs": 4,
    "shell/native/src/windows.rs": 4,
}

AUDITED_META_LEN_AS_USIZE_FILES = frozenset(
    {
        "shell/native/src/clipboard.rs",
        "shell/native/src/compat_report.rs",
        "shell/native/src/controller_launcher.rs",
        "shell/native/src/custom_zones.rs",
        "shell/native/src/hot_corners.rs",
        "shell/native/src/main.rs",
        "shell/native/src/night_light.rs",
        "shell/native/src/oobe.rs",
        "shell/native/src/personalize.rs",
        "shell/native/src/phone_link_ui.rs",
        "shell/native/src/pinned.rs",
        "shell/native/src/search_provider.rs",
        "shell/native/src/settings.rs",
        "shell/native/src/system_check.rs",
    }
)


def _iter_rs_files() -> list[Path]:
    return sorted(p for p in SRC_DIR.rglob("*.rs") if p.is_file())


def _prod_code_lines(text: str) -> list[tuple[int, str]]:
    m = MOD_TESTS_RE.search(text)
    prod = text[: m.start()] if m else text
    out: list[tuple[int, str]] = []
    in_block = False
    for idx, raw in enumerate(prod.splitlines(), 1):
        line = raw
        if in_block:
            end = line.find("*/")
            if end == -1:
                continue
            line = line[end + 2 :]
            in_block = False
        while "/*" in line:
            start = line.find("/*")
            end = line.find("*/", start + 2)
            if end == -1:
                line = line[:start]
                in_block = True
                break
            line = line[:start] + line[end + 2 :]
        code = line.split("//", 1)[0]
        code = re.sub(r'"(?:\\.|[^"\\])*"', '""', code)
        code = re.sub(r"'(?:\\.|[^'\\])'", "''", code)
        out.append((idx, code))
    return out


class ShellNativeSplitAtIndexingAndNarrowingCastAuditTests(unittest.TestCase):
    def test_zero_production_split_at_calls(self) -> None:
        files = _iter_rs_files()
        self.assertGreaterEqual(len(files), 60)
        hits: list[str] = []
        for path in files:
            rel = path.relative_to(ROOT).as_posix()
            text = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(text.splitlines()[:3]))
            for ln, code in _prod_code_lines(text):
                if SPLIT_AT_RE.search(code):
                    hits.append(f"{rel}:{ln}: {code.strip()}")
        self.assertEqual(hits, [], f"Production .split_at() calls forbidden:\n" + "\n".join(hits))

    def test_direct_element_indexing_per_file_ratchet(self) -> None:
        counts: dict[str, int] = {}
        for path in _iter_rs_files():
            rel = path.relative_to(ROOT).as_posix()
            for _ln, code in _prod_code_lines(path.read_text(encoding="utf-8")):
                if code.lstrip().startswith("#["):
                    continue
                for m in REAL_IDX_RE.finditer(code):
                    ident, expr = m.group(1), m.group(2)
                    if ".." in expr or ident in NON_INDEX_KEYWORDS:
                        continue
                    start = m.start()
                    if start > 0 and code[start - 1] in ("'", "&"):
                        continue
                    counts[rel] = counts.get(rel, 0) + 1

        unexpected = sorted(set(counts) - set(AUDITED_DIRECT_IDX_CAPS))
        self.assertEqual(
            unexpected,
            [],
            f"New direct [idx] indexing introduced in previously clean modules: {unexpected}",
        )
        for rel, cap in AUDITED_DIRECT_IDX_CAPS.items():
            got = counts.get(rel, 0)
            self.assertLessEqual(
                got,
                cap,
                f"{rel} direct [idx] count grew from {cap} to {got}; prefer .get()/.first()/.last()",
            )
        self.assertLessEqual(sum(counts.values()), 102)

    def test_narrowing_as_casts_and_meta_len_as_usize_ratchet(self) -> None:
        total_narrow = 0
        meta_len_files: set[str] = set()
        meta_len_count = 0
        for path in _iter_rs_files():
            rel = path.relative_to(ROOT).as_posix()
            for _ln, code in _prod_code_lines(path.read_text(encoding="utf-8")):
                total_narrow += len(NARROW_AS_RE.findall(code))
                ml = len(META_LEN_AS_USIZE_RE.findall(code))
                if ml:
                    meta_len_files.add(rel)
                    meta_len_count += ml

        self.assertLessEqual(
            total_narrow,
            108,
            f"Narrowing `as` integer cast count regressed above audited ceiling (108): {total_narrow}",
        )
        unexpected_meta = sorted(meta_len_files - AUDITED_META_LEN_AS_USIZE_FILES)
        self.assertEqual(
            unexpected_meta,
            [],
            f"New `meta.len() as usize` narrowing casts introduced (compare as u64 instead): {unexpected_meta}",
        )
        self.assertLessEqual(
            meta_len_count,
            27,
            f"`meta.len() as usize` count grew above audited ceiling (27): {meta_len_count}",
        )

    def test_json_rs_parity_and_zero_pythonpath(self) -> None:
        shell_json = ROOT / "shell" / "native" / "src" / "json.rs"
        sec_json = ROOT / "security" / "rust-verifier" / "src" / "json.rs"
        self.assertTrue(filecmp.cmp(shell_json, sec_json, shallow=False))
        suite_toml = (ROOT / "testing" / "smoke" / "suite.toml").read_text(encoding="utf-8")
        self.assertNotIn("PYTHONPATH=", suite_toml)


if __name__ == "__main__":
    unittest.main()
