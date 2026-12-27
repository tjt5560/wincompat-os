#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root negative/edge-case & PII-scrubbing contract test for:
  - shell/mockup/fonts.py
  - shell/mockup/screenshot.py
  - shell/spike/harness/scoring.py
  - shell/spike/harness/spike_harness.py

Runs strictly offline under HOME=/nonexistent with zero PYTHONPATH, temp dirs
only, zero QEMU, zero cargo build, and verifies json.rs byte-identical parity.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TARGETS = (
    "shell/mockup/fonts.py",
    "shell/mockup/screenshot.py",
    "shell/spike/harness/scoring.py",
    "shell/spike/harness/spike_harness.py",
)

FORBIDDEN_NET_IMPORTS = (
    "urllib",
    "http.client",
    "requests",
    "httpx",
    "aiohttp",
    "socket",
)

PII_SAMPLES = (
    "/root/private/token.json",
    "/home/alice/secret/file.txt",
    "/Home/Bob/notes.txt",
    "/users/carol/profile.png",
    "c:\\users\\dave\\desktop\\out.json",
    "/mnt/secret-drive/dump.log",
)


def _clean_env() -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C.UTF-8",
    }
    return env


def _load_module(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class MockupAndSpikeHarnessPiiAndEdgeCasesTests(unittest.TestCase):
    def test_spdx_zero_network_imports_and_json_rs_parity(self) -> None:
        for rel in TARGETS:
            p = ROOT / rel
            self.assertTrue(p.is_file(), f"Missing target script: {rel}")
            text = p.read_text(encoding="utf-8")
            header = "\n".join(text.splitlines()[:4])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", header, rel)
            for mod_name in FORBIDDEN_NET_IMPORTS:
                self.assertIsNone(
                    re.search(rf"^\s*(?:import|from)\s+{re.escape(mod_name)}\b", text, re.M),
                    f"Forbidden network import {mod_name!r} in {rel}",
                )
        self.assertEqual(
            (ROOT / "shell/native/src/json.rs").read_bytes(),
            (ROOT / "security/rust-verifier/src/json.rs").read_bytes(),
        )

    def test_case_insensitive_and_root_pii_scrubbing_all_four_scripts(self) -> None:
        fonts_mod = _load_module("wcos_test_fonts_1355", "shell/mockup/fonts.py")
        scoring_mod = _load_module("wcos_test_scoring_1355", "shell/spike/harness/scoring.py")
        harness_mod = _load_module("wcos_test_harness_1355", "shell/spike/harness/spike_harness.py")

        # screenshot.py runs module-level CLI code on import, so verify its regex
        # directly via source inspection + CLI stderr scrubbing below.
        screenshot_src = (ROOT / "shell/mockup/screenshot.py").read_text(encoding="utf-8")
        self.assertIn("re.IGNORECASE", screenshot_src)
        self.assertIn("_scrub_pii(x) for x in", screenshot_src)
        tree = ast.parse(screenshot_src)
        nodes = [
            n for n in tree.body
            if (isinstance(n, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "_USER_PATH_RE" for t in n.targets))
            or (isinstance(n, ast.FunctionDef) and n.name == "_scrub_pii")
        ]
        self.assertEqual(len(nodes), 2)
        namespace = {"re": re}
        exec(compile(ast.Module(body=nodes, type_ignores=[]), "shell/mockup/screenshot.py", "exec"), namespace)
        self.assertTrue(namespace["_USER_PATH_RE"].flags & re.IGNORECASE)
        scrub = namespace["_scrub_pii"]
        for sample in PII_SAMPLES + (
            "/ROOT/private/token.json",
            "\\ROOT\\private\\token.json",
            "%2Froot%2Fprivate%2Ftoken.json",
        ):
            scrubbed = scrub(f"failed opening {sample} now")
            self.assertIn("<user-path>", scrubbed, f"screenshot.py failed to scrub {sample!r}")
            for leak in ("alice", "Bob", "carol", "dave", "private", "token.json", "secret-drive"):
                self.assertNotIn(leak, scrubbed, f"screenshot.py leaked {leak!r} from {sample!r}")
        for bare in ("/root", "/ROOT"):
            self.assertEqual(scrub(f"failed in {bare}"), "failed in <user-path>")
        self.assertEqual(scrub("/rootfs-wine/drive_c"), "/rootfs-wine/drive_c")

        for mod_label, mod in (
            ("fonts.py", fonts_mod),
            ("scoring.py", scoring_mod),
            ("spike_harness.py", harness_mod),
        ):
            for sample in PII_SAMPLES:
                scrubbed = mod._scrub_pii(f"failed opening {sample} now")
                self.assertIn("<user-path>", scrubbed, f"{mod_label} failed to scrub {sample!r}")
                for leak in ("alice", "Bob", "carol", "dave", "/root/private", "secret-drive"):
                    self.assertNotIn(leak, scrubbed, f"{mod_label} leaked {leak!r} from {sample!r}")

    def test_not_a_directory_and_nested_file_ancestor_fail_closed(self) -> None:
        fonts_mod = _load_module("wcos_test_fonts_nad", "shell/mockup/fonts.py")
        scoring_mod = _load_module("wcos_test_scoring_nad", "shell/spike/harness/scoring.py")
        harness_mod = _load_module("wcos_test_harness_nad", "shell/spike/harness/spike_harness.py")

        with tempfile.TemporaryDirectory(prefix="wcos-shell-1355-") as td:
            reg = Path(td) / "not_a_dir"
            reg.write_text("file", encoding="utf-8")
            nested = str(reg / "sub" / "item.json")

            with self.assertRaises(ValueError):
                fonts_mod._sha256_regular_file(nested)

            with self.assertRaises(ValueError):
                scoring_mod._validate_safe_file_path(nested, "input")

            with self.assertRaises(ValueError):
                harness_mod._assert_writable_dir(nested, "--out")

            with self.assertRaises(ValueError):
                harness_mod._validate_safe_path(nested, "--out", expect_dir=True)

            # CLI verification for screenshot.py, scoring.py, and spike_harness.py
            for script, args in (
                ("shell/mockup/screenshot.py", ["--out", nested]),
                ("shell/spike/harness/scoring.py", [nested]),
                ("shell/spike/harness/spike_harness.py", ["--score", nested]),
                ("shell/spike/harness/spike_harness.py", ["--out", nested]),
            ):
                r = subprocess.run(
                    [sys.executable, str(ROOT / script), *args],
                    env=_clean_env(),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(r.returncode, 2, f"{script} {args} rc={r.returncode} err={r.stderr}")
                self.assertNotIn("Traceback", r.stderr)

    def test_cli_scrubs_root_and_mixed_case_user_paths_and_rejects_bad_inputs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-shell-1355-cli-") as td:
            td_path = Path(td)

            # Unreadable mode-0000 JSON fails closed cleanly in scoring.py
            unreadable = td_path / "secret.json"
            unreadable.write_text("{}", encoding="utf-8")
            unreadable.chmod(0o000)
            try:
                r = subprocess.run(
                    [sys.executable, str(ROOT / "shell/spike/harness/scoring.py"), str(unreadable)],
                    env=_clean_env(),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertNotIn("Traceback", r.stderr)
            finally:
                unreadable.chmod(0o600)

            # Missing /root path in scoring.py and spike_harness.py is scrubbed
            for script, args in (
                ("shell/spike/harness/scoring.py", ["/root/private-dir/missing.json"]),
                ("shell/spike/harness/spike_harness.py", ["--score", "/root/private-dir/missing-dir"]),
                ("shell/mockup/screenshot.py", ["--out", "/root/private-dir/../escape"]),
            ):
                r = subprocess.run(
                    [sys.executable, str(ROOT / script), *args],
                    env=_clean_env(),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(r.returncode, 2, f"{script} {args} rc={r.returncode} err={r.stderr}")
                self.assertNotIn("private-dir", r.stderr)
                self.assertNotIn("Traceback", r.stderr)

            # Malformed bool/NaN/duplicate-key JSON in scoring.py fails closed
            for name, payload in (
                ("bool_metric.json", json.dumps([{"name": "gtk", "metrics": {"startup_ms_median": True}, "gates": {}}])),
                ("nan_metric.json", '[{"name": "gtk", "metrics": {"startup_ms_median": NaN}, "gates": {}}]'),
                ("dup_key.json", '{"a": 1, "a": 2}'),
            ):
                bad = td_path / name
                bad.write_text(payload, encoding="utf-8")
                r = subprocess.run(
                    [sys.executable, str(ROOT / "shell/spike/harness/scoring.py"), str(bad)],
                    env=_clean_env(),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(r.returncode, 2, f"{name}: rc={r.returncode} err={r.stderr}")
                self.assertNotIn("Traceback", r.stderr)


if __name__ == "__main__":
    unittest.main()
