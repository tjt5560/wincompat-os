# SPDX-License-Identifier: MPL-2.0
"""Host-only fail-closed strict-parity contract for:
  - testing/smoke/corpus_signoff.py
  - testing/smoke/phase3_signoff_check.py
  - testing/smoke/phase4_signoff_check.py
  - testing/preview/check_image_contents.py

Covers missing/truncated/corrupt JSON/log/manifest inputs, 0o555 read-only
output/report paths with zero partial files, zero Python tracebacks, and
AST-verified zero network imports.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
CORPUS_SIGNOFF = REPO_ROOT / "testing" / "smoke" / "corpus_signoff.py"
PHASE3_CHECK = REPO_ROOT / "testing" / "smoke" / "phase3_signoff_check.py"
PHASE4_CHECK = REPO_ROOT / "testing" / "smoke" / "phase4_signoff_check.py"
PREVIEW_CHECK = REPO_ROOT / "testing" / "preview" / "check_image_contents.py"

FORBIDDEN_NET_IMPORTS = frozenset({
    "http",
    "http.client",
    "urllib",
    "urllib.request",
    "socket",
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


class SignoffAndPreviewImageFailClosedStrictParityContractTest(unittest.TestCase):
    def test_zero_network_imports_across_all_four_scripts(self) -> None:
        for p in (CORPUS_SIGNOFF, PHASE3_CHECK, PHASE4_CHECK, PREVIEW_CHECK):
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

    def test_corpus_signoff_missing_corrupt_and_readonly_atomic_write(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)

            # Missing --verdict-only log fails closed with exit 2 and zero traceback.
            r_miss = _run(CORPUS_SIGNOFF, "--verdict-only", str(root / "missing.log"))
            self.assertEqual(r_miss.returncode, 2)
            self.assertNotIn("Traceback", r_miss.stdout + r_miss.stderr)

            # Corrupt/truncated --verdict-only log fails closed (exit 1, zero traceback).
            bad_log = root / "truncated.log"
            bad_log.write_text("CORPUS-START\npartial-line-without-verdict", encoding="utf-8")
            r_bad = _run(CORPUS_SIGNOFF, "--verdict-only", str(bad_log))
            self.assertEqual(r_bad.returncode, 1)
            self.assertNotIn("Traceback", r_bad.stdout + r_bad.stderr)

            # Read-only (0o555) directory for _write_json_atomic_0600 fails closed with zero partial files.
            spec = importlib.util.spec_from_file_location("wcos_corpus_signoff", CORPUS_SIGNOFF)
            assert spec is not None and spec.loader is not None
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)

            ro_dir = root / "ro_out"
            ro_dir.mkdir()
            os.chmod(ro_dir, 0o555)
            try:
                with self.assertRaises(OSError):
                    mod._write_json_atomic_0600(ro_dir / "run.json", {"ok": True})
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o755)

    def test_phase3_signoff_missing_corrupt_and_readonly_dir_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)

            r_miss = _run(PHASE3_CHECK, "--ref-dir", str(root / "missing_ref"), "--json")
            self.assertIn(r_miss.returncode, (1, 2))
            self.assertNotIn("Traceback", r_miss.stdout + r_miss.stderr)

            ro_dir = root / "ro_box"
            ro_dir.mkdir()
            (ro_dir / "summary.json").write_text("{corrupt", encoding="utf-8")
            os.chmod(ro_dir, 0o555)
            try:
                r_ro = _run(PHASE3_CHECK, "--box-dir", str(ro_dir), "--json")
                self.assertEqual(r_ro.returncode, 1)
                self.assertNotIn("Traceback", r_ro.stdout + r_ro.stderr)
                self.assertFalse(json.loads(r_ro.stdout)["all_passed"])
                self.assertEqual(sorted(p.name for p in ro_dir.iterdir()), ["summary.json"])
            finally:
                os.chmod(ro_dir, 0o755)

    def test_phase4_signoff_missing_corrupt_and_readonly_dir_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)

            r_miss = _run(PHASE4_CHECK, "--run-dir", str(root / "missing_p4"), "--json")
            self.assertIn(r_miss.returncode, (1, 2))
            self.assertNotIn("Traceback", r_miss.stdout + r_miss.stderr)

            ro_dir = root / "ro_p4"
            ro_dir.mkdir()
            (ro_dir / "exit1.json").write_text('{"passed": [', encoding="utf-8")
            os.chmod(ro_dir, 0o555)
            try:
                r_ro = _run(PHASE4_CHECK, "--run-dir", str(ro_dir), "--json")
                self.assertEqual(r_ro.returncode, 1)
                self.assertNotIn("Traceback", r_ro.stdout + r_ro.stderr)
                self.assertFalse(json.loads(r_ro.stdout)["passed"])
                self.assertEqual(sorted(p.name for p in ro_dir.iterdir()), ["exit1.json"])
            finally:
                os.chmod(ro_dir, 0o755)

    def test_preview_check_image_contents_missing_corrupt_and_readonly_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)

            # Missing target fails closed (exit 2, zero traceback).
            r_miss = _run(PREVIEW_CHECK, str(root / "no_such.tar.gz"))
            self.assertIn(r_miss.returncode, (1, 2))
            self.assertNotIn("Traceback", r_miss.stdout + r_miss.stderr)

            # Corrupt/truncated archive in a 0o555 read-only dir fails closed with zero partial files.
            ro_dir = root / "ro_preview"
            ro_dir.mkdir()
            bad_tar = ro_dir / "corrupt.tar.gz"
            bad_tar.write_bytes(b"not-a-valid-gzip-or-tar-archive")
            os.chmod(ro_dir, 0o555)
            try:
                r_bad = _run(PREVIEW_CHECK, str(bad_tar))
                self.assertIn(r_bad.returncode, (1, 2))
                self.assertNotIn("Traceback", r_bad.stdout + r_bad.stderr)
                self.assertEqual(sorted(p.name for p in ro_dir.iterdir()), ["corrupt.tar.gz"])
            finally:
                os.chmod(ro_dir, 0o755)


if __name__ == "__main__":
    unittest.main()
