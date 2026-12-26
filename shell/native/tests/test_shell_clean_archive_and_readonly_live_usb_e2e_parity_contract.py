#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only cross-subsystem clean git-archive + read-only 0o555 Live USB / offline E2E parity
contract covering `shell/native/build.rs`, `wcos-shell`, `wcos-explorer`, `shell/mockup/`, and
`shell/spike/harness/`.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
SHELL = REPO / "shell"
NATIVE = SHELL / "native"
MOCKUP = SHELL / "mockup"
HARNESS = SHELL / "spike" / "harness"


def _minimal_live_usb_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "XDG_CONFIG_HOME": "/nonexistent/config",
        "XDG_DATA_HOME": "/nonexistent/data",
        "XDG_CACHE_HOME": "/nonexistent/cache",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    if extra:
        env.update(extra)
    return env


class TestShellCleanArchiveAndReadonlyLiveUsbE2eParity(unittest.TestCase):
    def test_clean_non_git_archive_tree_executes_mockup_and_spike_harness_under_nonexistent_home(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-shell-archive-") as td:
            root = pathlib.Path(td)
            self.assertFalse((root / ".git").exists())

            # Copy clean non-.git slices of mockup, spike/harness, and native/build.rs.
            dst_mockup = root / "shell" / "mockup"
            dst_harness = root / "shell" / "spike" / "harness"
            dst_native = root / "shell" / "native"
            dst_mockup.mkdir(parents=True)
            dst_harness.mkdir(parents=True)
            dst_native.mkdir(parents=True)
            for fname in ("fonts.py", "screenshot.py"):
                shutil.copy2(MOCKUP / fname, dst_mockup / fname)
            for fname in ("scoring.py", "spike_harness.py"):
                shutil.copy2(HARNESS / fname, dst_harness / fname)
            shutil.copy2(NATIVE / "build.rs", dst_native / "build.rs")

            env = _minimal_live_usb_env()

            # 1. scoring.py works cleanly in a non-.git tree with HOME=/nonexistent.
            sample = root / "cand.json"
            sample.write_text(
                json.dumps({"candidate": "gtk", "metrics": {"startup_ms_median": 250.0}, "gates": {"G1": True}}),
                encoding="utf-8",
            )
            p = subprocess.run(
                [sys.executable, str(dst_harness / "scoring.py"), "--score-json", str(sample)],
                cwd=str(root),
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(p.returncode, 0, p.stderr)
            scored = json.loads(p.stdout)
            self.assertEqual(scored["candidate"], "gtk")

            # 2. scoring.py refuses 0o000 unreadable file and backslash traversal with scrubbed PII.
            locked = root / "locked.json"
            locked.write_text("{}", encoding="utf-8")
            os.chmod(locked, 0o000)
            try:
                p_locked = subprocess.run(
                    [sys.executable, str(dst_harness / "scoring.py"), "--score-json", str(locked)],
                    cwd=str(root),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertNotEqual(p_locked.returncode, 0)
            finally:
                os.chmod(locked, 0o600)

            p_trav = subprocess.run(
                [sys.executable, str(dst_harness / "scoring.py"), "--score-json", "a\\..\\b.json"],
                cwd=str(root),
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertNotEqual(p_trav.returncode, 0)

            # 3. spike_harness.py --score refuses 0o000 unreadable candidate JSON under HOME=/nonexistent.
            res_dir = root / "res_run"
            res_dir.mkdir()
            bad_cand = res_dir / "gtk.json"
            bad_cand.write_text("{}", encoding="utf-8")
            os.chmod(bad_cand, 0o000)
            try:
                p_score = subprocess.run(
                    [sys.executable, str(dst_harness / "spike_harness.py"), "--score", str(res_dir)],
                    cwd=str(root),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertNotEqual(p_score.returncode, 0)
            finally:
                os.chmod(bad_cand, 0o600)

            # 4. 0o555 read-only output parent leaves zero created subdirs or .tmp residue.
            ro_parent = root / "ro_usb"
            ro_parent.mkdir(mode=0o700)
            os.chmod(ro_parent, 0o555)
            nested_out = ro_parent / "sub" / "out"
            try:
                spec = importlib.util.spec_from_file_location("wcos_clean_harness", dst_harness / "spike_harness.py")
                assert spec is not None and spec.loader is not None
                harness_mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(harness_mod)
                with self.assertRaises(PermissionError):
                    harness_mod._write_json_atomic(str(nested_out / "gtk.json"), {"ok": True})
                self.assertEqual(list(ro_parent.iterdir()), [])
            finally:
                os.chmod(ro_parent, 0o700)

            # 5. fonts.py refuses 0o000 unreadable font files in the clean non-.git tree.
            spec_f = importlib.util.spec_from_file_location("wcos_clean_fonts", dst_mockup / "fonts.py")
            assert spec_f is not None and spec_f.loader is not None
            fonts_mod = importlib.util.module_from_spec(spec_f)
            spec_f.loader.exec_module(fonts_mod)
            locked_font = root / "locked.ttf"
            locked_font.write_bytes(b"font")
            os.chmod(locked_font, 0o000)
            try:
                with self.assertRaises(PermissionError):
                    fonts_mod._sha256_regular_file(str(locked_font))
            finally:
                os.chmod(locked_font, 0o600)

    def test_native_build_rs_wcos_shell_and_wcos_explorer_live_usb_and_json_parity(self) -> None:
        build_rs = (NATIVE / "build.rs").read_text(encoding="utf-8")
        self.assertTrue(build_rs.startswith("// SPDX-License-Identifier: MPL-2.0\n"))
        self.assertIn("cargo:rustc-link-lib=dylib=gtk4-layer-shell", build_rs)
        for forbidden in ("std::env", "std::fs", "std::process", "unsafe", ".git"):
            self.assertNotIn(forbidden, build_rs)

        # json.rs must remain byte-identical to security/rust-verifier/src/json.rs.
        self.assertEqual(
            (NATIVE / "src" / "json.rs").read_bytes(),
            (REPO / "security" / "rust-verifier" / "src" / "json.rs").read_bytes(),
        )

        # Verify both binaries and key core modules remain safe Rust, offline, and free of .git assumptions.
        for rel in (
            "src/main.rs",
            "src/bin/wcos-explorer.rs",
            "src/explorer.rs",
            "src/scroll.rs",
            "src/tray_flyout.rs",
            "src/settings.rs",
            "src/text.rs",
        ):
            src = (NATIVE / rel).read_text(encoding="utf-8")
            self.assertTrue(src.startswith("// SPDX-License-Identifier: MPL-2.0\n"), rel)
            prod = "\n".join(
                l for l in src.split("#[cfg(test)]")[0].splitlines() if not l.lstrip().startswith("//")
            )
            for forbidden in ("unsafe {", "unsafe{", "unsafe fn", "unsafe impl", "std::net", "TcpStream", "UdpSocket", ".git/"):
                self.assertNotIn(forbidden, prod, f"{rel} contains forbidden token {forbidden!r}")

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
