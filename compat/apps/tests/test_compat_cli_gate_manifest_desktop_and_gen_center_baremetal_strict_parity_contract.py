#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed contract for compat_cli,
compat_gate, setup_manifest, desktop_metadata, and gen_compat_center.

Verifies missing/corrupt manifests and corpus TOML, 0o555 read-only output
and prefix directories (zero partial files, zero tracebacks), and spaced /
non-ASCII path safety.
"""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
COMPAT_CLI_PY = REPO_ROOT / "compat" / "apps" / "compat_cli.py"
COMPAT_GATE_PY = REPO_ROOT / "compat" / "apps" / "compat_gate.py"
SETUP_MANIFEST_PY = REPO_ROOT / "compat" / "apps" / "setup_manifest.py"
DESKTOP_METADATA_PY = REPO_ROOT / "compat" / "apps" / "desktop_metadata.py"
GEN_COMPAT_CENTER_PY = REPO_ROOT / "compat" / "apps" / "gen_compat_center.py"
DEFAULT_CORPUS = REPO_ROOT / "compat" / "apps" / "corpus.toml"
DEFAULT_STATUS = REPO_ROOT / "docs" / "compat" / "COMPATIBILITY_LIST.md"


def _load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run_py(script: pathlib.Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


class BareMetalCliGateManifestDesktopGenCenterContractTest(unittest.TestCase):
    def test_compat_cli_corrupt_and_nondict_compat_center_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-bm-cli-") as td:
            root = pathlib.Path(td)
            spaced = root / "folder with spaces café"
            spaced.mkdir()

            nondict = spaced / "compat_center.json"
            nondict.write_text("[]", encoding="utf-8")
            proc = _run_py(COMPAT_CLI_PY, ["--compat-center", str(nondict), "search", "7z"])
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)

            trunc = spaced / "truncated.json"
            trunc.write_text('{"apps": [', encoding="utf-8")
            proc2 = _run_py(COMPAT_CLI_PY, ["--compat-center", str(trunc), "search", "7z"])
            self.assertEqual(proc2.returncode, 2, proc2.stderr)
            self.assertNotIn("Traceback", proc2.stderr)

    def test_compat_gate_missing_corrupt_nondict_and_symlink_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-bm-gate-") as td:
            root = pathlib.Path(td)
            bad_toml = root / "corrupt corpus.toml"
            bad_toml.write_text("[[app]\nid = 'broken'\n", encoding="utf-8")
            nondict_cc = root / "compat_center.json"
            nondict_cc.write_text("[]", encoding="utf-8")

            proc_bad_toml = _run_py(
                COMPAT_GATE_PY,
                ["--corpus", str(bad_toml), "--compat-center", str(nondict_cc), "--status-doc", str(DEFAULT_STATUS), "--json"],
            )
            self.assertEqual(proc_bad_toml.returncode, 1, proc_bad_toml.stderr)
            self.assertNotIn("Traceback", proc_bad_toml.stderr)
            self.assertFalse(json.loads(proc_bad_toml.stdout)["ok"])

            proc_nondict = _run_py(
                COMPAT_GATE_PY,
                ["--corpus", str(DEFAULT_CORPUS), "--compat-center", str(nondict_cc), "--status-doc", str(DEFAULT_STATUS), "--json"],
            )
            self.assertEqual(proc_nondict.returncode, 1, proc_nondict.stderr)
            self.assertNotIn("Traceback", proc_nondict.stderr)
            self.assertFalse(json.loads(proc_nondict.stdout)["ok"])

            sym = root / "sym-corpus.toml"
            sym.symlink_to(DEFAULT_CORPUS)
            proc_sym = _run_py(COMPAT_GATE_PY, ["--corpus", str(sym)])
            self.assertEqual(proc_sym.returncode, 2, proc_sym.stderr)
            self.assertNotIn("Traceback", proc_sym.stderr)

    def test_setup_manifest_readonly_output_corrupt_input_and_nonascii_path(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-bm-sm-") as td:
            root = pathlib.Path(td)
            state_dir = root / "state café"
            profiles_dir = root / "profiles café"
            state_dir.mkdir(mode=0o700)
            profiles_dir.mkdir(mode=0o700)

            ro_dir = root / "ro-out"
            ro_dir.mkdir(mode=0o700)
            os.chmod(ro_dir, 0o555)
            try:
                proc_ro = _run_py(
                    SETUP_MANIFEST_PY,
                    [
                        "--state-root", str(state_dir),
                        "--profiles-dir", str(profiles_dir),
                        "export",
                        "--output", str(ro_dir / "manifest.json"),
                    ],
                )
                self.assertEqual(proc_ro.returncode, 2, proc_ro.stderr)
                self.assertNotIn("Traceback", proc_ro.stderr)
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            # Corrupt manifest fails closed
            bad_mf = root / "bad manifest.json"
            bad_mf.write_text('{"schema": "wcos-setup-manifest-v1",', encoding="utf-8")
            proc_val = _run_py(SETUP_MANIFEST_PY, ["validate", str(bad_mf)])
            self.assertEqual(proc_val.returncode, 2, proc_val.stderr)
            self.assertNotIn("Traceback", proc_val.stderr)

            # Clean export & validate on spaced/non-ASCII path leaves zero .tmp files
            ok_out_dir = root / "out café"
            ok_out_dir.mkdir(mode=0o700)
            out_file = ok_out_dir / "setup manifest.json"
            proc_ok = _run_py(
                SETUP_MANIFEST_PY,
                [
                    "--state-root", str(state_dir),
                    "--profiles-dir", str(profiles_dir),
                    "export",
                    "--output", str(out_file),
                ],
            )
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            self.assertEqual([p.name for p in ok_out_dir.iterdir()], ["setup manifest.json"])

    def test_desktop_metadata_readonly_dir_and_nondict_compat_center(self) -> None:
        dm = _load("wcos_desktop_metadata_bm_test", DESKTOP_METADATA_PY)
        with tempfile.TemporaryDirectory(prefix="wcos-bm-dm-") as td:
            root = pathlib.Path(td)

            # Non-dict compat_center.json fails closed without AttributeError traceback
            bad_cc = root / "nondict café.json"
            bad_cc.write_text("[]", encoding="utf-8")
            with self.assertRaises(ValueError):
                dm.audit_corpus_metadata(bad_cc)

            # 0o555 read-only target dir fails closed with zero partial files
            ro_dir = root / "ro-apps"
            ro_dir.mkdir(mode=0o700)
            os.chmod(ro_dir, 0o555)
            try:
                with self.assertRaises(PermissionError):
                    dm._atomic_write_text(ro_dir / "wcos-app.desktop", "[Desktop Entry]\n")
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            # Spaced / non-ASCII writable directory succeeds cleanly with zero .tmp residue
            ok_dir = root / "apps café"
            ok_dir.mkdir(mode=0o700)
            dm._atomic_write_text(ok_dir / "wcos-test.desktop", "[Desktop Entry]\nName=Test\n")
            self.assertEqual([p.name for p in ok_dir.iterdir()], ["wcos-test.desktop"])

    def test_gen_compat_center_corrupt_corpus_readonly_out_and_clean_write(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-bm-gcc-") as td:
            root = pathlib.Path(td)

            # Malformed corpus structure (valid TOML, missing required keys) fails closed exit 2
            bad_struct = root / "bad-struct.toml"
            bad_struct.write_text("[[app]]\nname = 'Missing ID'\n", encoding="utf-8")
            proc_bad = _run_py(GEN_COMPAT_CENTER_PY, ["--corpus", str(bad_struct), "--out", str(root / "out.md")])
            self.assertEqual(proc_bad.returncode, 2, proc_bad.stderr)
            self.assertNotIn("Traceback", proc_bad.stderr)

            # 0o555 read-only output directory fails closed with exit 2 and zero partial files
            ro_dir = root / "ro-out"
            ro_dir.mkdir(mode=0o700)
            os.chmod(ro_dir, 0o555)
            try:
                proc_ro = _run_py(
                    GEN_COMPAT_CENTER_PY,
                    ["--corpus", str(DEFAULT_CORPUS), "--data", str(ro_dir / "compat_center.json"), "--write"],
                )
                self.assertEqual(proc_ro.returncode, 2, proc_ro.stderr)
                self.assertNotIn("Traceback", proc_ro.stderr)
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            # Writable spaced / non-ASCII path writes cleanly with zero leftover .tmp files
            ok_dir = root / "gen café"
            ok_dir.mkdir(mode=0o700)
            proc_ok = _run_py(
                GEN_COMPAT_CENTER_PY,
                ["--corpus", str(DEFAULT_CORPUS), "--data", str(ok_dir / "compat_center.json"), "--write"],
            )
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            self.assertEqual([p.name for p in ok_dir.iterdir()], ["compat_center.json"])


if __name__ == "__main__":
    unittest.main()
