#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / clean git-archive / offline fail-closed parity contract for
`shell/mockup/{fonts.py,screenshot.py}` and `shell/spike/harness/{scoring.py,spike_harness.py}`.
"""

from __future__ import annotations

import ast
import errno
import importlib.util
import os
import pathlib
import re
import tempfile
import unittest
from unittest import mock

REPO = pathlib.Path(__file__).resolve().parents[3]
TARGETS = {
    "fonts.py": REPO / "shell" / "mockup" / "fonts.py",
    "screenshot.py": REPO / "shell" / "mockup" / "screenshot.py",
    "scoring.py": REPO / "shell" / "spike" / "harness" / "scoring.py",
    "spike_harness.py": REPO / "shell" / "spike" / "harness" / "spike_harness.py",
}


def _load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestMockupAndSpikeHarnessBaremetalStrictParity(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.fonts = _load_module("wcos_mockup_fonts_parity", TARGETS["fonts.py"])
        cls.scoring = _load_module("wcos_spike_scoring_parity", TARGETS["scoring.py"])
        cls.harness = _load_module("wcos_spike_harness_parity", TARGETS["spike_harness.py"])

    def test_spdx_headers_and_clean_non_git_archive_parity(self) -> None:
        for name, path in TARGETS.items():
            raw = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(raw.splitlines()[:3]), name)
            tree = ast.parse(raw)
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    self.assertNotIn(".git/", node.value, f"{name} references .git/")

    def test_unified_pii_scrubbing_across_all_four_modules(self) -> None:
        samples = [
            ("/home/alice/docs/a.png", "alice"),
            ("/Users/bob/Desktop/b.json", "bob"),
            ("/run/media/carol/USB/c.log", "carol"),
            ("/media/dave/DATA/d.log", "dave"),
            ("/mnt/eve/share/e.log", "eve"),
            ("C:" + "\\" + "Users" + "\\" + "frank" + "\\" + "file.txt", "frank"),
        ]
        for mod_name, mod in (
            ("fonts.py", self.fonts),
            ("scoring.py", self.scoring),
            ("spike_harness.py", self.harness),
        ):
            for sample, secret in samples:
                scrubbed = mod._scrub_pii(sample)
                self.assertNotIn(secret, scrubbed, f"{mod_name} leaked {secret!r} in {scrubbed!r}")
                self.assertIn("<user-path>", scrubbed, f"{mod_name} missing placeholder for {sample!r}")

        ss_raw = TARGETS["screenshot.py"].read_text(encoding="utf-8")
        ss_patterns = [
            node.value.args[0].value
            for node in ast.walk(ast.parse(ss_raw))
            if isinstance(node, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id == "_USER_PATH_RE" for t in node.targets)
            and isinstance(node.value, ast.Call)
            and node.value.args
            and isinstance(node.value.args[0], ast.Constant)
        ]
        self.assertEqual(len(ss_patterns), 1)
        ss_pattern = re.compile(ss_patterns[0], re.IGNORECASE)
        for sample, secret in samples + [(sample.replace("/", "\\"), secret) for sample, secret in samples]:
            scrubbed = ss_pattern.sub("<user-path>", sample)
            self.assertNotIn(secret, scrubbed, f"screenshot.py leaked {secret!r}")
            self.assertIn("<user-path>", scrubbed)
        self.assertIn("_USER_PATH_RE.sub(", ss_raw)
        self.assertNotIn("{safe_path}", ss_raw)
        self.assertIn("_scrub_pii(safe_path)", ss_raw)
        self.assertIn("_scrub_pii(diff_path)", ss_raw)
        self.assertIn("_scrub_pii(OUT)", ss_raw)

    def test_backslash_normalized_dotdot_traversal_refusal(self) -> None:
        for bad in ("../escape", "a\\..\\b", "..\\secret"):
            with self.assertRaises(ValueError):
                self.fonts._validate_font_path(bad)
            with self.assertRaises(ValueError):
                self.scoring._validate_safe_file_path(bad)
            with self.assertRaises(ValueError):
                self.harness._validate_safe_path(bad, "test path")

        ss_raw = TARGETS["screenshot.py"].read_text(encoding="utf-8")
        self.assertIn('if ".." in raw.replace("\\\\", "/").split("/"):', ss_raw)

    def test_unreadable_0o000_file_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "locked.json"
            p.write_text('{"ok": true}\n', encoding="utf-8")
            os.chmod(p, 0o000)
            try:
                with self.assertRaises(PermissionError):
                    self.fonts._sha256_regular_file(str(p))
                with self.assertRaises(PermissionError):
                    self.scoring._read_regular_text(str(p))
                with self.assertRaises(PermissionError):
                    self.harness._read_regular_text(str(p))
            finally:
                os.chmod(p, 0o600)

        ss_raw = TARGETS["screenshot.py"].read_text(encoding="utf-8")
        self.assertIn("(st.st_mode & 0o444) == 0", ss_raw)

    def test_deepest_ancestor_0o555_pre_mkdir_refusal_and_zero_residue(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ro = pathlib.Path(td) / "ro_parent"
            ro.mkdir(mode=0o700)
            os.chmod(ro, 0o555)
            nested_dir = ro / "nested" / "sub"
            nested_file = nested_dir / "out.json"
            try:
                with self.assertRaises(PermissionError):
                    self.harness._assert_writable_dir(str(nested_dir), "output dir")
                with self.assertRaises(PermissionError):
                    self.harness._write_json_atomic(str(nested_file), {"ok": True})
                self.assertEqual(list(ro.iterdir()), [], "must leave zero subdirs or .tmp residue")
            finally:
                os.chmod(ro, 0o700)

        ss_raw = TARGETS["screenshot.py"].read_text(encoding="utf-8")
        self.assertIn("_assert_writable_dir(parent, \"output parent directory\")", ss_raw)
        self.assertIn("_assert_writable_dir(OUT, '--out')", ss_raw)
        self.assertIn("_assert_writable_dir(BASELINE_DIR, 'baseline directory')", ss_raw)

    def test_fat32_tolerant_chmod_and_fchmod(self) -> None:
        for err_no in (errno.EPERM, errno.EOPNOTSUPP):
            with mock.patch.object(os, "fchmod", side_effect=OSError(err_no, "fat32")):
                self.harness._best_effort_fchmod(0, 0o600)
            with tempfile.TemporaryDirectory() as td:
                missing_target = os.path.join(td, "nonexistent-test")
                with mock.patch.object(os, "chmod", side_effect=OSError(err_no, "fat32")):
                    self.harness._best_effort_chmod(missing_target, 0o700)

        ss_raw = TARGETS["screenshot.py"].read_text(encoding="utf-8")
        self.assertIn("def _best_effort_fchmod(", ss_raw)
        self.assertIn("_best_effort_fchmod(fd, 0o600)", ss_raw)

    def test_contract_suite_is_strictly_offline(self) -> None:
        tree = ast.parse(pathlib.Path(__file__).read_text(encoding="utf-8"))
        forbidden = {"urllib", "http", "socket", "requests", "ftplib", "smtplib"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], forbidden)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], forbidden)


if __name__ == "__main__":
    unittest.main()
