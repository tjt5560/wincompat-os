#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 6 Exit 3 enforcement test: every tracked first-party source/script file under shell/
(excluding shell/native/vendor/) must carry an SPDX-License-Identifier header in its first 10 lines,
with any shebang preserved on line 1."""

from __future__ import annotations

import pathlib
import subprocess
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
CODE_EXTS = {".rs", ".py", ".c", ".h", ".sh", ".cpp", ".js", ".css", ".qml"}
EXACT_SCRIPT_NAMES = {"wcos-desktop-session"}
EXCLUDED_PREFIXES = ("shell/native/vendor/",)


def _tracked_first_party_shell_files() -> list[pathlib.Path]:
    out = subprocess.check_output(
        ["git", "-C", str(REPO_ROOT), "ls-files", "shell/"],
        text=True,
    ).splitlines()
    files: list[pathlib.Path] = []
    for rel in sorted(out):
        if any(rel.startswith(prefix) for prefix in EXCLUDED_PREFIXES):
            continue
        p = REPO_ROOT / rel
        if p.suffix.lower() in CODE_EXTS or p.name in EXACT_SCRIPT_NAMES:
            files.append(p)
    return files


class TestShellSpdxHeaders(unittest.TestCase):
    def test_all_first_party_shell_sources_have_spdx_headers(self) -> None:
        files = _tracked_first_party_shell_files()
        self.assertGreaterEqual(len(files), 70, "Expected tracked first-party shell/ files")

        missing: list[str] = []
        bad_shebang: list[str] = []
        for path in files:
            rel = str(path.relative_to(REPO_ROOT))
            self.assertFalse(path.is_symlink(), f"Unexpected symlink: {rel}")
            self.assertTrue(path.is_file(), f"Missing regular file: {rel}")
            with path.open("r", encoding="utf-8", errors="replace") as fh:
                head = [fh.readline() for _ in range(10)]
            if not any("SPDX-License-Identifier:" in ln for ln in head):
                missing.append(rel)
            for idx, ln in enumerate(head[1:], start=2):
                if path.suffix.lower() != ".rs" and ln.startswith("#!/"):
                    bad_shebang.append(f"{rel}:line {idx}")

        self.assertEqual(missing, [], f"Files missing SPDX-License-Identifier header: {missing}")
        self.assertEqual(bad_shebang, [], f"Shebang displaced from line 1: {bad_shebang}")


if __name__ == "__main__":
    unittest.main()
