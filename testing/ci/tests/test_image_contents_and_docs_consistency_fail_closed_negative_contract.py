#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline fail-closed negative/edge-case contract test for check_image_contents.py and check_docs_consistency.py."""
from __future__ import annotations

import ast
import json
import os
import pathlib
import py_compile
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
IMG_CHECK = ROOT / "testing" / "preview" / "check_image_contents.py"
DOCS_CHECK = ROOT / "testing" / "docs" / "check_docs_consistency.py"
RUST_JSON = ROOT / "security" / "rust-verifier" / "src" / "json.rs"
SHELL_JSON = ROOT / "shell" / "native" / "src" / "json.rs"

NETWORK_IMPORTS = {"urllib", "http", "socket", "ssl", "ftplib", "smtplib", "requests", "httpx", "aiohttp"}


def _clean_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["HOME"] = "/nonexistent"
    return env


def _run_py(script: pathlib.Path, args: list[str], *, cwd: pathlib.Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-W", "error::ResourceWarning", str(script), *args],
        cwd=str(cwd),
        env=_clean_env(),
        capture_output=True,
        text=True,
        timeout=30,
    )


class ImageContentsAndDocsConsistencyFailClosedNegativeContractTest(unittest.TestCase):
    def test_check_image_contents_fail_closed_negative_cases(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)

            # 1. Missing target, unsupported extension, traversal, /dev, symlink target, unsafe --commit -> exit 2
            bad_ext = base / "bundle.txt"
            bad_ext.write_text("not an archive\n", encoding="utf-8")
            sym_target = base / "sym_bundle"
            sym_target.symlink_to(bad_ext)

            for args in (
                [str(base / "does-not-exist")],
                [str(bad_ext)],
                [str(sym_target)],
                [str(base / ".." / "escape")],
                ["/dev/null"],
                ["--repo", str(base / ".." / "repo"), str(bad_ext)],
                ["--commit", "-evil", str(bad_ext)],
                ["--commit", "bad ref", str(bad_ext)],
            ):
                r = _run_py(IMG_CHECK, args, cwd=base)
                self.assertEqual(r.returncode, 2, f"{args}: {r.stdout}{r.stderr}")

            # 2. Bundle directories with missing/malformed/tampered/traversal/symlinked MANIFEST.json -> exit 2
            empty_bundle = base / "empty_bundle"
            empty_bundle.mkdir()
            self.assertEqual(_run_py(IMG_CHECK, [str(empty_bundle)], cwd=base).returncode, 2)

            bad_manifests = {
                "truncated": '{"variant": "wine"',
                "dup_keys": '{"variant": "wine", "variant": "base", "git_commit": "abcdef1", "packaged_image": {"name": "a.qcow2"}}',
                "nan_const": '{"variant": "wine", "git_commit": "abcdef1", "packaged_image": {"name": "a.qcow2"}, "x": NaN}',
                "bad_sha": json.dumps({"variant": "wine", "git_commit": "not-a-hex-sha!", "packaged_image": {"name": "a.qcow2"}}),
                "traversal_img": json.dumps({"variant": "wine", "git_commit": "abcdef1", "packaged_image": {"name": "../escape.qcow2"}}),
                "missing_img": json.dumps({"variant": "wine", "git_commit": "abcdef1234567", "packaged_image": {"name": "missing.qcow2"}}),
            }
            for name, raw in bad_manifests.items():
                bdir = base / f"b_{name}"
                bdir.mkdir()
                (bdir / "MANIFEST.json").write_text(raw, encoding="utf-8")
                r = _run_py(IMG_CHECK, ["--repo", str(ROOT), str(bdir)], cwd=base)
                self.assertEqual(r.returncode, 2, f"{name}: {r.stdout}{r.stderr}")

            # Symlinked MANIFEST.json -> exit 2
            sym_man_dir = base / "b_sym_manifest"
            sym_man_dir.mkdir()
            real_man = base / "real_manifest.json"
            real_man.write_text(bad_manifests["missing_img"], encoding="utf-8")
            (sym_man_dir / "MANIFEST.json").symlink_to(real_man)
            self.assertEqual(_run_py(IMG_CHECK, ["--repo", str(ROOT), str(sym_man_dir)], cwd=base).returncode, 2)

            # 3. Corrupted .tar.gz and .tar.gz missing MANIFEST.json -> exit 2
            corrupt_tgz = base / "corrupt.tar.gz"
            corrupt_tgz.write_bytes(b"not-valid-gzip-bytes")
            self.assertEqual(_run_py(IMG_CHECK, [str(corrupt_tgz)], cwd=base).returncode, 2)

            no_man_tgz = base / "no_manifest.tar.gz"
            dummy = base / "dummy.txt"
            dummy.write_text("hi\n", encoding="utf-8")
            with tarfile.open(no_man_tgz, "w:gz") as tf:
                tf.add(dummy, arcname="bundle/dummy.txt")
            self.assertEqual(_run_py(IMG_CHECK, [str(no_man_tgz)], cwd=base).returncode, 2)

    def test_check_docs_consistency_fail_closed_negative_cases(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)

            # 1. Clean synthetic repo passes with --strict (exit 0)
            clean_repo = base / "clean_repo"
            (clean_repo / "docs" / "decisions").mkdir(parents=True)
            (clean_repo / "docs" / "decisions" / "D-0001-ok.md").write_text(
                "# D-0001: Clean Decision\n\n- id: D-0001\n- date: 2026-12-26\n- owner: Testing\n- status: accepted\n",
                encoding="utf-8",
            )
            (clean_repo / "docs" / "decisions" / "README.md").write_text(
                "| ID | Title | Status |\n|---|---|---|\n| [D-0001](D-0001-ok.md) | Clean Decision | accepted |\n",
                encoding="utf-8",
            )
            r_clean = _run_py(DOCS_CHECK, ["--repo", str(clean_repo), "--strict"], cwd=base)
            self.assertEqual(r_clean.returncode, 0, r_clean.stdout + r_clean.stderr)
            self.assertIn("0 finding(s)", r_clean.stdout)

            # 2. Contradicting docs fail closed under --strict (exit 1) with expected check tags
            bad_repo = base / "bad_repo"
            (bad_repo / ".github" / "workflows").mkdir(parents=True)
            (bad_repo / ".github" / "workflows" / "ci.yml").write_text("name: CI\n", encoding="utf-8")
            (bad_repo / "docs" / "decisions").mkdir(parents=True)
            (bad_repo / "docs" / "STATUS.md").write_text("Currently there is no git remote for CI.\n", encoding="utf-8")
            (bad_repo / "docs" / "decisions" / "D-0001-bad.md").write_text(
                "# D-0001: Shared Title\n\n- id: D-0002\n- date: 2026-12-26\n- status: draft\n"
                "See [missing](does-not-exist.md).\n",
                encoding="utf-8",
            )
            (bad_repo / "docs" / "decisions" / "D-0003-dup1.md").write_text(
                "# D-0003: Same Title\n\n- id: D-0003\n- date: 2026-12-26\n- owner: Testing\n- status: accepted\n",
                encoding="utf-8",
            )
            (bad_repo / "docs" / "decisions" / "D-0004-dup2.md").write_text(
                "# D-0004: Same Title\n\n- id: D-0004\n- date: 2026-12-26\n- owner: Testing\n- status: accepted\n",
                encoding="utf-8",
            )
            (bad_repo / "docs" / "decisions" / "D-0005-old.md").write_text(
                "# D-0005: Old\n\n- id: D-0005\n- date: 2026-12-26\n- owner: Testing\n- status: superseded by D-9999\n",
                encoding="utf-8",
            )
            (bad_repo / "docs" / "decisions" / "README.md").write_text(
                "| ID | Title | Status |\n|---|---|---|\n| [D-0099](D-0099-ghost.md) | Ghost | accepted |\n",
                encoding="utf-8",
            )
            r_strict = _run_py(DOCS_CHECK, ["--repo", str(bad_repo), "--strict"], cwd=base)
            self.assertEqual(r_strict.returncode, 1, r_strict.stdout + r_strict.stderr)
            for tag in (
                "[remote-but-ci]",
                "[decision-fields]",
                "[decision-duplicate]",
                "[decision-supersede]",
                "[decision-index]",
                "[broken-link]",
            ):
                self.assertIn(tag, r_strict.stdout)

            # 3. Unsafe --repo inputs fail closed with exit 2
            sym_repo = base / "sym_repo"
            sym_repo.symlink_to(clean_repo)
            reg_file = base / "not_a_dir.txt"
            reg_file.write_text("x\n", encoding="utf-8")
            for bad_repo_arg in (
                str(base / "missing_dir"),
                str(reg_file),
                str(sym_repo),
                str(base / ".." / "escape"),
                "/dev/null",
                "/proc",
            ):
                r_bad = _run_py(DOCS_CHECK, ["--repo", bad_repo_arg, "--strict"], cwd=base)
                self.assertEqual(r_bad.returncode, 2, f"{bad_repo_arg}: {r_bad.stdout}{r_bad.stderr}")

    def test_scripts_hygiene_zero_network_imports_and_json_rs_parity(self) -> None:
        for script in (IMG_CHECK, DOCS_CHECK):
            self.assertTrue(script.is_file(), f"missing {script}")
            mode = stat.S_IMODE(script.stat().st_mode)
            self.assertTrue(mode & stat.S_IXUSR, f"{script} must be executable")
            head = script.read_text(encoding="utf-8").splitlines()[:5]
            self.assertTrue(any("SPDX-License-Identifier:" in line for line in head), f"missing SPDX in {script}")
            py_compile.compile(str(script), doraise=True)
            tree = ast.parse(script.read_text(encoding="utf-8"), filename=str(script))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], NETWORK_IMPORTS, str(script))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], NETWORK_IMPORTS, str(script))

        self.assertEqual(RUST_JSON.read_bytes(), SHELL_JSON.read_bytes())


if __name__ == "__main__":
    unittest.main()
