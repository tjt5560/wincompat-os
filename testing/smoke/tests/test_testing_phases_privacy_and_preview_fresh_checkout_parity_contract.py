#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only fresh-checkout parity contract for testing/{phase5,phase6,phase7,privacy,preview}.

Ensures zero build-artifact or network assumptions, strict SPDX coverage,
pruned os.walk fallback for non-.git archive exports in phase6/phase7 checkers,
and fail-closed git-archive handling in privacy and preview tests.
"""

from __future__ import annotations

import ast
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
TARGET_DIRS = (
    "testing/phase5",
    "testing/phase6",
    "testing/phase7",
    "testing/privacy",
    "testing/preview",
)
FORBIDDEN_NET_MODULES = {
    "aiohttp",
    "http",
    "httpx",
    "requests",
    "urllib",
    "urllib3",
}


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestingPhasesPrivacyPreviewFreshCheckoutParityContractTest(unittest.TestCase):
    def test_audited_dirs_have_spdx_and_zero_network_imports(self) -> None:
        missing_spdx: list[str] = []
        net_imports: list[str] = []
        for rel_dir in TARGET_DIRS:
            root = REPO_ROOT / rel_dir
            self.assertTrue(root.is_dir(), f"Missing directory: {rel_dir}")
            for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
                dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
                for fname in sorted(filenames):
                    p = Path(dirpath) / fname
                    if p.suffix not in {".py", ".sh"} or p.is_symlink():
                        continue
                    rel = p.relative_to(REPO_ROOT).as_posix()
                    txt = p.read_text(encoding="utf-8")
                    if "SPDX-License-Identifier:" not in "\n".join(txt.splitlines()[:10]):
                        missing_spdx.append(rel)
                    if p.suffix == ".py":
                        tree = ast.parse(txt, filename=rel)
                        for node in ast.walk(tree):
                            if isinstance(node, ast.Import):
                                for alias in node.names:
                                    top = alias.name.split(".")[0]
                                    if top in FORBIDDEN_NET_MODULES:
                                        net_imports.append(f"{rel}:{alias.name}")
                            elif isinstance(node, ast.ImportFrom) and node.module:
                                top = node.module.split(".")[0]
                                if top in FORBIDDEN_NET_MODULES:
                                    net_imports.append(f"{rel}:{node.module}")
        self.assertEqual(missing_spdx, [], f"Missing SPDX headers: {missing_spdx}")
        self.assertEqual(net_imports, [], f"Forbidden network imports: {net_imports}")

    def test_phase6_and_phase7_spdx_audits_work_without_git_and_fail_closed_on_broken_git(self) -> None:
        p6_path = REPO_ROOT / "testing/phase6/check_phase6_exits.py"
        p7_path = REPO_ROOT / "testing/phase7/check_phase7_exits.py"
        self.assertNotIn('repo_root.rglob("*")', p6_path.read_text(encoding="utf-8"))
        self.assertNotIn('repo_root.rglob("*")', p7_path.read_text(encoding="utf-8"))

        mod6 = _load_module("wcos_p6_chk", p6_path)
        mod7 = _load_module("wcos_p7_chk", p7_path)

        with tempfile.TemporaryDirectory(prefix="wcos-nogit-spdx-") as td:
            root = Path(td)
            (root / "good.py").write_text("# SPDX-License-Identifier: MPL-2.0\nprint(1)\n", encoding="utf-8")
            (root / "bad.py").write_text("print(2)\n", encoding="utf-8")
            (root / "vendor").mkdir()
            (root / "vendor" / "ignored.py").write_text("print(3)\n", encoding="utf-8")

            res6 = mod6.audit_spdx_headers(root)
            self.assertEqual(res6["covered"], 1)
            self.assertEqual(res6["total_source_files"], 2)
            self.assertEqual(res6["missing_count"], 1)
            self.assertEqual(res6["missing_sample"], ["bad.py"])

            cov7, tot7, miss7 = mod7.check_repo_spdx(root)
            self.assertEqual((cov7, tot7, miss7), (1, 2, ["bad.py"]))

            # When .git exists but git ls-files fails, both must fail closed.
            (root / ".git").write_text("gitdir: /nonexistent/broken/gitdir\n", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                mod6.audit_spdx_headers(root)
            with self.assertRaises(RuntimeError):
                mod7.check_repo_spdx(root)

    def test_privacy_and_preview_tests_handle_non_git_archive_fail_closed(self) -> None:
        priv_src = (REPO_ROOT / "testing/privacy/tests/test_privacy_lint.py").read_text(encoding="utf-8")
        prev_src = (REPO_ROOT / "testing/preview/test_broker_install.py").read_text(encoding="utf-8")
        self.assertIn('(REPO_ROOT / ".git").exists()', priv_src)
        self.assertIn('(ROOT / ".git").exists()', prev_src)

    def test_phase7_dry_run_and_privacy_preview_pass_on_clean_non_git_export(self) -> None:
        if not (REPO_ROOT / ".git").exists():
            res = subprocess.run(
                [sys.executable, str(REPO_ROOT / "testing/phase7/check_phase7_exits.py"), "--dry-run", "--strict-spdx"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            return

        with tempfile.TemporaryDirectory(prefix="wcos-archive-parity-") as td:
            dest = Path(td)
            arc = subprocess.run(
                ["git", "-C", str(REPO_ROOT), "archive", "HEAD"],
                capture_output=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(arc.returncode, 0, arc.stderr.decode(errors="replace"))
            ext = subprocess.run(
                ["tar", "-x", "-C", str(dest)],
                input=arc.stdout,
                capture_output=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(ext.returncode, 0, ext.stderr.decode(errors="replace"))
            self.assertFalse((dest / ".git").exists())

            for cmd in (
                [sys.executable, "testing/phase7/check_phase7_exits.py", "--dry-run", "--strict-spdx"],
                [sys.executable, "-W", "error::ResourceWarning", "-m", "unittest", "testing/privacy/tests/test_privacy_lint.py"],
                [sys.executable, "-W", "error::ResourceWarning", "-m", "unittest", "testing/preview/test_broker_install.py"],
            ):
                res = subprocess.run(
                    cmd,
                    cwd=str(dest),
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, f"{cmd} failed:\n{res.stdout}\n{res.stderr}")


if __name__ == "__main__":
    unittest.main()
