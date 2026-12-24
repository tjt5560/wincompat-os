#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host unit tests for compat/apps/demo_smoke_plan.py + compat/ SPDX audit."""

from __future__ import annotations

import ast
import io
import json
import os
import pathlib
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "compat" / "apps"))

import demo_smoke_plan as dsp  # noqa: E402

FORBIDDEN_NETWORK_IMPORTS = frozenset({
    "urllib",
    "http",
    "socket",
    "ssl",
    "ftplib",
    "smtplib",
    "requests",
    "httpx",
    "aiohttp",
    "subprocess",
})


class DemoSmokePlanTests(unittest.TestCase):
    def test_quickstart_plan_deterministic_clean_and_writes_0600(self) -> None:
        p1 = dsp.build_demo_smoke_plan()
        p2 = dsp.build_demo_smoke_plan()
        self.assertEqual(p1, p2)
        self.assertEqual(p1["schema"], "wcos-demo-smoke-plan-v1")
        self.assertEqual(p1["duration_minutes"], 10)
        self.assertEqual(len(p1["steps"]), 5)
        self.assertEqual(p1["corpus_summary"]["total"], 24)
        self.assertEqual(p1["corpus_summary"]["works"], 23)
        self.assertEqual(p1["corpus_summary"]["unstable"], 1)
        self.assertGreaterEqual(len(p1["graceful_alternatives"]), 10)

        # Lookup helper returns verified Works alternatives
        hits = dsp.lookup_graceful_alternatives("WinRAR")
        self.assertEqual(len(hits), 1)
        ids = {a["id"] for a in hits[0]["verified_alternatives"]}
        self.assertIn("peazip-portable-11.5.0", ids)
        self.assertIn("7zip-7za-x64-26.06", ids)

        with tempfile.TemporaryDirectory(prefix="wcos-dsp-") as td:
            base = pathlib.Path(td)
            out_json = base / "quickstart.json"
            out_md = base / "QUICKSTART.md"
            rc = dsp.main(["--out-json", str(out_json), "--out-md", str(out_md)])
            self.assertEqual(rc, 0)
            self.assertEqual(stat.S_IMODE(os.lstat(out_json).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(out_md).st_mode), 0o600)

            md = out_md.read_text(encoding="utf-8")
            self.assertIn("10 Minutes, Offline", md)
            self.assertIn("compat_cli.py search sqlite", md)
            self.assertIn("sqlitebrowser-3.13.1-x86", md)
            self.assertIn("sqlite-tools-3.55.0", md)
            self.assertIn("--opt-in", md)
            for forbidden in ("Compat", "Kernel", "a Shell team", "Testing", "Security", "/home/", "C:\\Users\\"):
                self.assertNotIn(forbidden, md)
                self.assertNotIn(forbidden, out_json.read_text(encoding="utf-8"))

    def test_fails_closed_on_unsafe_paths_and_untested_alternative(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = dsp.main(["--out-md", "/dev/null"])
        self.assertEqual(rc, 2)

        with tempfile.TemporaryDirectory(prefix="wcos-dsp-fail-") as td:
            base = pathlib.Path(td)
            sym = base / "link.md"
            sym.symlink_to(base / "real.md")
            with self.assertRaises(ValueError):
                dsp._atomic_write_text(sym, "hello")

            # Empty compat_center fails closed because alternatives cannot be verified Works
            bad_cc = base / "cc.json"
            bad_cc.write_text(json.dumps({"apps": []}), encoding="utf-8")
            with self.assertRaises(ValueError):
                dsp.build_demo_smoke_plan(compat_center_path=bad_cc)

    def test_zero_network_imports_ast(self) -> None:
        src = (REPO_ROOT / "compat" / "apps" / "demo_smoke_plan.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported & FORBIDDEN_NETWORK_IMPORTS, set())

    def test_compat_tree_spdx_headers_complete(self) -> None:
        """Phase 6 Exit 3: every code/script file under compat/ carries an SPDX-License-Identifier."""
        compat_root = REPO_ROOT / "compat"
        code_exts = {".py", ".sh", ".c", ".h", ".rs", ".S"}
        missing: list[str] = []
        for p in sorted(compat_root.rglob("*")):
            if not p.is_file() or any(seg in p.parts for seg in ("__pycache__", "work", "downloads", "build")):
                continue
            raw = p.read_bytes()
            if not (p.suffix in code_exts or raw[:2] == b"#!"):
                continue
            head = raw.decode("utf-8", errors="ignore").splitlines()[:5]
            if not any("SPDX-License-Identifier:" in ln for ln in head):
                missing.append(str(p.relative_to(REPO_ROOT)))
        self.assertEqual(missing, [], f"Files missing SPDX-License-Identifier: {missing}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
