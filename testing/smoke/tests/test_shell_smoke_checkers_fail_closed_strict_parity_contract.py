# SPDX-License-Identifier: MPL-2.0
"""Host-only fail-closed strict-parity contract for:
  - testing/smoke/shell_quiet.py
  - testing/smoke/shell_scroll.py
  - testing/smoke/shell_session.py
  - testing/smoke/shell_themes.py

Covers missing/unreadable/corrupt inputs, 0o555 read-only verdict/output dirs
with zero partial files, zero Python tracebacks, and AST-verified zero
network imports.
"""

from __future__ import annotations

import ast
import importlib.util
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
SHELL_QUIET = REPO_ROOT / "testing" / "smoke" / "shell_quiet.py"
SHELL_SCROLL = REPO_ROOT / "testing" / "smoke" / "shell_scroll.py"
SHELL_SESSION = REPO_ROOT / "testing" / "smoke" / "shell_session.py"
SHELL_THEMES = REPO_ROOT / "testing" / "smoke" / "shell_themes.py"

FORBIDDEN_NET_IMPORTS = frozenset({
    "http",
    "http.client",
    "urllib",
    "urllib.request",
    "requests",
    "httpx",
    "aiohttp",
})


def _run(script: pathlib.Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


class ShellSmokeCheckersFailClosedStrictParityContractTest(unittest.TestCase):
    def test_zero_network_imports_across_all_four_scripts(self) -> None:
        for p in (SHELL_QUIET, SHELL_SCROLL, SHELL_SESSION, SHELL_THEMES):
            tree = ast.parse(p.read_text(encoding="utf-8"), filename=str(p))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        self.assertNotIn(alias.name, FORBIDDEN_NET_IMPORTS, str(p))
                        self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, str(p))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".", 1)[0]
                    self.assertNotIn(node.module, FORBIDDEN_NET_IMPORTS, str(p))
                    self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, str(p))

    def test_shell_quiet_scan_only_and_invalid_cli_args_fail_closed(self) -> None:
        # Clean --scan-only passes on the live repo.
        r_ok = _run(SHELL_QUIET, "--scan-only")
        self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
        self.assertIn("SHELL-QUIET-TEXT: PASS", r_ok.stdout)

        # Invalid --idle and traversal --out fail closed with exit 2 and zero traceback.
        r_idle = _run(SHELL_QUIET, "--idle", "-5", "--scan-only")
        self.assertEqual(r_idle.returncode, 2)
        self.assertNotIn("Traceback", r_idle.stdout + r_idle.stderr)

        r_out = _run(SHELL_QUIET, "--out", "../escape", "--scan-only")
        self.assertEqual(r_out.returncode, 2)
        self.assertNotIn("Traceback", r_out.stdout + r_out.stderr)

    def test_shell_scroll_missing_corrupt_and_readonly_verdict_dir_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)

            r_miss = _run(SHELL_SCROLL, "--verdict-only", str(root / "missing_scroll"))
            self.assertIn(r_miss.returncode, (1, 2))
            self.assertNotIn("Traceback", r_miss.stdout + r_miss.stderr)

            ro_dir = root / "ro_scroll"
            ro_dir.mkdir()
            (ro_dir / "frames.log").write_text("corrupt-non-numeric-frame-line\n", encoding="utf-8")
            os.chmod(ro_dir, 0o555)
            try:
                r_bad = _run(SHELL_SCROLL, "--verdict-only", str(ro_dir))
                self.assertEqual(r_bad.returncode, 1)
                self.assertNotIn("Traceback", r_bad.stdout + r_bad.stderr)
                self.assertEqual(sorted(p.name for p in ro_dir.iterdir()), ["frames.log"])
            finally:
                os.chmod(ro_dir, 0o755)

    def test_shell_themes_missing_corrupt_and_readonly_verdict_dir_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)

            r_miss = _run(SHELL_THEMES, "--verdict-only", str(root / "missing_themes"))
            self.assertIn(r_miss.returncode, (1, 2))
            self.assertNotIn("Traceback", r_miss.stdout + r_miss.stderr)

            ro_dir = root / "ro_themes"
            ro_dir.mkdir()
            (ro_dir / "aurora.ppm").write_bytes(b"P6\nCORRUPT")
            os.chmod(ro_dir, 0o555)
            try:
                r_bad = _run(SHELL_THEMES, "--verdict-only", str(ro_dir))
                self.assertEqual(r_bad.returncode, 1)
                self.assertNotIn("Traceback", r_bad.stdout + r_bad.stderr)
                self.assertEqual(sorted(p.name for p in ro_dir.iterdir()), ["aurora.ppm"])
            finally:
                os.chmod(ro_dir, 0o755)

    def test_shell_session_path_and_read_guards_fail_closed(self) -> None:
        sys.path.insert(0, str(REPO_ROOT / "testing" / "smoke"))
        try:
            spec = importlib.util.spec_from_file_location("wcos_shell_session", SHELL_SESSION)
            assert spec is not None and spec.loader is not None
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
        finally:
            if sys.path and sys.path[0] == str(REPO_ROOT / "testing" / "smoke"):
                sys.path.pop(0)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            # Symlink target must be refused.
            real_f = root / "real.log"
            real_f.write_text("ok\n", encoding="utf-8")
            sym = root / "sym.log"
            sym.symlink_to(real_f)
            with self.assertRaises(ValueError):
                mod._assert_safe_path(sym, label="log")
            with self.assertRaises(ValueError):
                mod._read_regular_bytes_strict(sym, 1024, label="log")

            # Missing file returns None cleanly without traceback.
            self.assertIsNone(mod._read_regular_bytes_strict(root / "absent.log", 1024, label="log"))

            # Path traversal must be refused.
            with self.assertRaises(ValueError):
                mod._assert_safe_path("../bad", label="log")


if __name__ == "__main__":
    unittest.main()
