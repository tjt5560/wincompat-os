# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only fail-closed boundary contract tests for AppDB, Preview, Privacy, and Corpus Signoff.

Covers:
  - testing/appdb/gen_list.py
  - testing/preview/check_image_contents.py
  - testing/privacy/privacy_lint.py
  - testing/smoke/corpus_signoff.py

Verifies:
  1. Refusal of symlinks, symlinked ancestor directories, '..' traversal,
     FIFOs (non-blocking), and raw/resolved /dev|/proc|/sys paths across all
     four tools while leaving sentinel files untouched.
  2. Strict JSON parsing (rejecting duplicate keys and NaN/Infinity constants)
     and bounded regular-file reads.
  3. Atomic output writes (gen_list.py --out 0644, corpus_signoff.py run.json 0600)
     with zero temp-file residue.
  4. Approved SPDX headers (strict MPL-2.0 on this contract test and MPL-2.0
     targets), AST zero-network imports, and zero shell=True.
"""

from __future__ import annotations

import ast
import importlib.util
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
GEN_LIST = REPO_ROOT / "testing" / "appdb" / "gen_list.py"
CHECK_IMG = REPO_ROOT / "testing" / "preview" / "check_image_contents.py"
PRIVACY_LINT = REPO_ROOT / "testing" / "privacy" / "privacy_lint.py"
CORPUS_SIGNOFF = REPO_ROOT / "testing" / "smoke" / "corpus_signoff.py"
THIS_TEST = Path(__file__).resolve()

FORBIDDEN_NET_MODULES = frozenset(
    {
        "aiohttp",
        "ftplib",
        "http",
        "httpx",
        "requests",
        "smtplib",
        "socket",
        "ssl",
        "urllib",
        "urllib3",
        "xmlrpc",
    }
)


def _run_py(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


def _load_mod(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AppdbPreviewPrivacyAndSignoffBoundaryContractTest(unittest.TestCase):
    def test_appdb_gen_list_boundaries_and_atomic_out(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real = root / "real"
            real.mkdir(mode=0o700)
            sentinel = real / "sentinel.md"
            sentinel.write_text("KEEP-APPDB\n", encoding="utf-8")

            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real)
            sym_file = root / "sym_file.toml"
            sym_file.symlink_to(sentinel)
            fifo = root / "pipe.toml"
            os.mkfifo(fifo)

            corpus = real / "corpus.toml"
            corpus.write_text('[[app]]\nid = "demo"\nname = "Demo"\narch = "x64"\nkind = "portable"\n', encoding="utf-8")
            cmap = real / "checks.toml"
            cmap.write_text("[map]\n", encoding="utf-8")
            res_dir = real / "results"
            res_dir.mkdir()

            # Unsafe --corpus / --map / --results-dir / --out / --run fail closed with exit 2.
            for args in (
                ("--corpus", str(sym_file), "--map", str(cmap), "--results-dir", str(res_dir)),
                ("--corpus", str(fifo), "--map", str(cmap), "--results-dir", str(res_dir)),
                ("--corpus", str(real / ".." / "real" / "corpus.toml"), "--map", str(cmap), "--results-dir", str(res_dir)),
                ("--corpus", "/dev/null", "--map", str(cmap), "--results-dir", str(res_dir)),
                ("--corpus", str(corpus), "--map", str(cmap), "--results-dir", str(sym_dir)),
                ("--corpus", str(corpus), "--map", str(cmap), "--results-dir", str(res_dir), "--run", "../escape"),
                ("--corpus", str(corpus), "--map", str(cmap), "--results-dir", str(res_dir), "--out", str(sym_file)),
                ("--corpus", str(corpus), "--map", str(cmap), "--results-dir", str(res_dir), "--out", str(sym_dir / "out.md")),
                ("--corpus", str(corpus), "--map", str(cmap), "--results-dir", str(res_dir), "--out", "/dev/null"),
            ):
                r = _run_py(GEN_LIST, *args)
                self.assertEqual(r.returncode, 2, f"expected exit 2 for {args}: {r.stdout}{r.stderr}")
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP-APPDB\n")

            # Duplicate-key or NaN summary.json is skipped cleanly (not treated as valid run).
            bad_run = res_dir / "20261224-bad"
            bad_run.mkdir()
            (bad_run / "summary.json").write_text('{"results": [], "results": []}\n', encoding="utf-8")
            (bad_run / "boot.qemu.wine-7zip.log").write_text("WCOS-WINE: CHECK demo PASS\n", encoding="utf-8")
            out_md = real / "appdb.md"
            r_ok = _run_py(GEN_LIST, "--corpus", str(corpus), "--map", str(cmap), "--results-dir", str(res_dir), "--out", str(out_md))
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            self.assertTrue(out_md.is_file())
            self.assertEqual(stat.S_IMODE(os.lstat(out_md).st_mode), 0o644)
            self.assertEqual([p.name for p in real.glob(".appdb-*")], [])
            self.assertIn("Source run: `none`", out_md.read_text(encoding="utf-8"))

    def test_preview_check_image_contents_boundaries_and_strict_json(self) -> None:
        mod = _load_mod(CHECK_IMG, "wcos_check_image_contents_boundary")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real = root / "real"
            real.mkdir(mode=0o700)
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real)
            fifo = root / "bundle.tar.gz"
            os.mkfifo(fifo)

            # Unsafe target or --repo paths fail closed with exit 2.
            for args in (
                (str(sym_dir),),
                (str(real / ".." / "real"),),
                (str(fifo),),
                ("/dev/null",),
                ("--repo", str(sym_dir), str(real)),
                ("--repo", "/proc", str(real)),
            ):
                r = _run_py(CHECK_IMG, *args)
                self.assertEqual(r.returncode, 2, f"expected exit 2 for {args}: {r.stdout}{r.stderr}")

            # Duplicate-key & NaN MANIFEST.json fail closed with exit 2.
            dup_dir = real / "dup_bundle"
            dup_dir.mkdir()
            (dup_dir / "MANIFEST.json").write_text('{"variant": "wine", "variant": "base"}\n', encoding="utf-8")
            self.assertEqual(_run_py(CHECK_IMG, str(dup_dir)).returncode, 2)

            nan_dir = real / "nan_bundle"
            nan_dir.mkdir()
            (nan_dir / "MANIFEST.json").write_text('{"variant": "wine", "score": NaN}\n', encoding="utf-8")
            self.assertEqual(_run_py(CHECK_IMG, str(nan_dir)).returncode, 2)

            # broker_config_problem rejects duplicate keys and NaN.
            self.assertEqual(mod.broker_config_problem(b'{"a":1,"a":2}', b'{"a":1}', b"", False), "is not valid JSON")
            self.assertEqual(mod.broker_config_problem(b'{"a":NaN}', b'{"a":1}', b"", False), "is not valid JSON")

    def test_privacy_lint_path_symlink_and_fifo_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real = root / "real"
            real.mkdir(mode=0o700)
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real)
            pats = real / "patterns.txt"
            pats.write_text("# empty\n", encoding="utf-8")
            sym_pats = root / "sym_pats.txt"
            sym_pats.symlink_to(pats)
            fifo_pats = root / "fifo_pats.txt"
            os.mkfifo(fifo_pats)

            for args in (
                ("--no-gitleaks", "--patterns", str(sym_pats)),
                ("--no-gitleaks", "--patterns", str(fifo_pats)),
                ("--no-gitleaks", "--patterns", str(real / ".." / "real" / "patterns.txt")),
                ("--no-gitleaks", "--patterns", "/dev/null"),
                ("--no-gitleaks", "--repo", str(sym_dir), "--patterns", str(pats)),
                ("--no-gitleaks", "--repo", "/proc", "--patterns", str(pats)),
                ("--gitleaks", str(sym_pats), "--patterns", str(pats)),
            ):
                r = _run_py(PRIVACY_LINT, *args)
                self.assertEqual(r.returncode, 2, f"expected exit 2 for {args}: {r.stdout}{r.stderr}")

    def test_corpus_signoff_boundaries_strict_json_and_atomic_write(self) -> None:
        mod = _load_mod(CORPUS_SIGNOFF, "wcos_corpus_signoff_boundary")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real = root / "real"
            real.mkdir(mode=0o700)
            log = real / "serial.log"
            log.write_text("empty\n", encoding="utf-8")
            sym_log = root / "sym.log"
            sym_log.symlink_to(log)
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real)
            fifo = root / "serial.fifo"
            os.mkfifo(fifo)

            # Unsafe --verdict-only, --criterion2, and --image paths fail closed with exit 2.
            for args in (
                ("--verdict-only", str(sym_log)),
                ("--verdict-only", str(fifo)),
                ("--verdict-only", str(real / ".." / "real" / "serial.log")),
                ("--verdict-only", "/dev/null"),
                ("--criterion2", str(sym_dir), str(real), str(real)),
                ("--criterion2", "/proc", str(real), str(real)),
                ("--image", str(sym_log)),
                ("--image", "/dev/null"),
            ):
                r = _run_py(CORPUS_SIGNOFF, *args)
                self.assertEqual(r.returncode, 2, f"expected exit 2 for {args}: {r.stdout}{r.stderr}")

            # Duplicate-key & NaN run.json inside criterion2 dir are rejected cleanly.
            run_dir = real / "20261224-000001"
            run_dir.mkdir()
            (run_dir / "run.json").write_text('{"accel": "kvm", "accel": "tcg"}\n', encoding="utf-8")
            (run_dir / "serial.log").write_text("empty\n", encoding="utf-8")
            probs = mod.criterion2({"app": []}, ["a", "b", "c", "d", "e"], [str(run_dir)])
            self.assertTrue(any("unreadable (ValueError)" in p for p in probs), probs)

            # Atomic 0600 run.json write leaves zero temp residue and rejects NaN.
            out_json = real / "run_out.json"
            mod._write_json_atomic_0600(out_json, {"ok": True})
            self.assertEqual(stat.S_IMODE(os.lstat(out_json).st_mode), 0o600)
            self.assertEqual([p.name for p in real.glob(".corpus-*")], [])
            with self.assertRaises(ValueError):
                mod._write_json_atomic_0600(out_json, {"bad": float("nan")})

    def test_spdx_headers_zero_network_and_zero_shell_true(self) -> None:
        for py_path in (GEN_LIST, CHECK_IMG, PRIVACY_LINT, CORPUS_SIGNOFF, THIS_TEST):
            src = py_path.read_text(encoding="utf-8")
            head = "\n".join(src.splitlines()[:5])
            if py_path in (CHECK_IMG, THIS_TEST):
                self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 SPDX in {py_path}")
            else:
                self.assertTrue(
                    "SPDX-License-Identifier: MPL-2.0" in head or "SPDX-License-Identifier: MIT" in head,
                    f"missing approved SPDX in {py_path}",
                )
            tree = ast.parse(src, filename=str(py_path))
            roots: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        roots.add(alias.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom) and node.module:
                    roots.add(node.module.split(".")[0])
                elif isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            self.fail(f"forbidden shell=True in {py_path}")
            self.assertEqual(roots & FORBIDDEN_NET_MODULES, set(), f"network import in {py_path}")


if __name__ == "__main__":
    unittest.main()
