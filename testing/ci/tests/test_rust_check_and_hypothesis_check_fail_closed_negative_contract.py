#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline fail-closed negative/edge-case contract test for rust_check.py and hypothesis_check.py."""
from __future__ import annotations

import ast
import importlib.util
import os
import pathlib
import py_compile
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
RUST_CHECK = ROOT / "testing" / "ci" / "rust_check.py"
HYP_CHECK = ROOT / "testing" / "ci" / "hypothesis_check.py"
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


def _load_module(path: pathlib.Path, mod_name: str):
    spec = importlib.util.spec_from_file_location(mod_name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class RustCheckAndHypothesisCheckFailClosedNegativeContractTest(unittest.TestCase):
    def test_rust_check_fail_closed_negative_cases(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            empty_root = base / "empty_root"
            empty_root.mkdir()

            # 1. Empty root: --smoke exits 77 (SKIP), --list exits 0 with empty output
            r_smoke = _run_py(RUST_CHECK, ["--smoke", "--root", str(empty_root)], cwd=base)
            self.assertEqual(r_smoke.returncode, 77, r_smoke.stdout + r_smoke.stderr)
            self.assertIn("SKIP: rust-check: no Rust crates found", r_smoke.stdout)

            r_list = _run_py(RUST_CHECK, ["--list", "--root", str(empty_root)], cwd=base)
            self.assertEqual(r_list.returncode, 0, r_list.stdout + r_list.stderr)
            self.assertEqual(r_list.stdout.strip(), "")

            # 2. Unsafe --root inputs fail closed with exit 2
            sym_root = base / "sym_root"
            sym_root.symlink_to(empty_root)
            reg_file = base / "not_a_dir.txt"
            reg_file.write_text("x\n", encoding="utf-8")

            for bad_args in (
                ["--root", str(base / "missing_dir")],
                ["--root", str(reg_file)],
                ["--root", str(sym_root)],
                ["--root", str(base / ".." / "escape")],
                ["--root", "/dev/null"],
                ["--root", "/proc"],
                ["--root", ""],
                ["--gate", "not-a-gate", "--root", str(empty_root)],
            ):
                r = _run_py(RUST_CHECK, bad_args, cwd=base)
                self.assertEqual(r.returncode, 2, f"{bad_args}: {r.stdout}{r.stderr}")

            # 3. Symlinked subdir holding a Cargo.toml is ignored by discovery (--list)
            ext_crate = base / "external_crate"
            ext_crate.mkdir()
            (ext_crate / "Cargo.toml").write_text('[package]\nname = "ext"\nversion = "0.1.0"\n', encoding="utf-8")
            (empty_root / "linked_crate").symlink_to(ext_crate)
            r_sym_list = _run_py(RUST_CHECK, ["--list", "--root", str(empty_root)], cwd=base)
            self.assertEqual(r_sym_list.returncode, 0, r_sym_list.stdout + r_sym_list.stderr)
            self.assertEqual(r_sym_list.stdout.strip(), "")

            # 4. Crate present without docs/LICENSE_ALLOWLIST.md fails closed on --gate license (exit 1)
            crate_root = base / "crate_root"
            crate_root.mkdir()
            (crate_root / "Cargo.toml").write_text('[package]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8")
            r_lic = _run_py(RUST_CHECK, ["--root", str(crate_root), "--gate", "license"], cwd=base)
            self.assertEqual(r_lic.returncode, 1, r_lic.stdout + r_lic.stderr)
            self.assertIn("FAIL: rust-check:", r_lic.stdout)

            # 5. Direct helper checks: strict JSON + symlink/size rejection in _read_regular_bytes
            rc_mod = _load_module(RUST_CHECK, "_wcos_rust_check_under_test")
            with self.assertRaises(ValueError):
                rc_mod._strict_json_loads('{"a": 1, "a": 2}')
            with self.assertRaises(ValueError):
                rc_mod._strict_json_loads('{"x": NaN}')
            sym_file = base / "sym_file.toml"
            sym_file.symlink_to(reg_file)
            with self.assertRaises(ValueError):
                rc_mod._read_regular_bytes(sym_file, 1024, label="test")
            with self.assertRaises(ValueError):
                rc_mod._read_regular_bytes(reg_file, 0, label="test")

    def test_hypothesis_check_fail_closed_negative_cases(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)

            # 1. Invalid --max-examples and unknown CLI flags fail closed with exit 2
            for bad_args in (
                ["--max-examples", "0"],
                ["--max-examples", "-5"],
                ["--max-examples", "10001"],
                ["--max-examples", "abc"],
                ["--max-examples", "1.5"],
                ["--max-examples", ""],
                ["--unknown-flag"],
            ):
                r = _run_py(HYP_CHECK, bad_args, cwd=base)
                self.assertEqual(r.returncode, 2, f"{bad_args}: {r.stdout}{r.stderr}")

            # 2. Valid bounded invocation under HOME=/nonexistent exits 0 (pass) or 77 (not installed)
            r_ok = _run_py(HYP_CHECK, ["--max-examples", "5"], cwd=base)
            self.assertIn(r_ok.returncode, (0, 77), r_ok.stdout + r_ok.stderr)

            # 3. Direct helper checks: _validate_max_examples + _scrub_pii
            hyp_mod = _load_module(HYP_CHECK, "_wcos_hyp_check_under_test")
            self.assertEqual(hyp_mod._validate_max_examples("42"), 42)
            for bad_val in (True, False, 0, -1, 10001, "10\n", "٢٠"):
                with self.assertRaises(ValueError):
                    hyp_mod._validate_max_examples(bad_val)
            win_sample = "C:\\" + "Users" + "\\bob\\file"
            scrubbed = hyp_mod._scrub_pii("err in /home/alice/secret and " + win_sample)
            self.assertNotIn("alice", scrubbed)
            self.assertNotIn("bob", scrubbed)

    def test_scripts_hygiene_zero_network_imports_and_json_rs_parity(self) -> None:
        for script in (RUST_CHECK, HYP_CHECK):
            self.assertTrue(script.is_file(), f"missing {script}")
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
