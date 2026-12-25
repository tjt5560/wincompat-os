#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only compat lifecycle & crash-explainer parity contract test.

Verifies offline byte-for-byte determinism, atomic 0600 outputs, fail-closed
symlink and path-traversal refusal (including `..` traversal to `/dev/null`
and `..` app_id escapes), strict MPL-2.0 SPDX headers, and zero network imports
across:
  - compat/apps/crash_explainer.py
  - compat/apps/setup_manifest.py
  - compat/apps/controller_launch.py
  - compat/apps/shader_cache.py
"""

from __future__ import annotations

import ast
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
CRASH_EXPLAINER = REPO_ROOT / "compat/apps/crash_explainer.py"
SETUP_MANIFEST = REPO_ROOT / "compat/apps/setup_manifest.py"
CONTROLLER_LAUNCH = REPO_ROOT / "compat/apps/controller_launch.py"
SHADER_CACHE = REPO_ROOT / "compat/apps/shader_cache.py"

COVERED_MODULES = (
    CRASH_EXPLAINER,
    SETUP_MANIFEST,
    CONTROLLER_LAUNCH,
    SHADER_CACHE,
    Path(__file__).resolve(),
)

FORBIDDEN_NET_MODULES = frozenset(
    {
        "urllib",
        "http",
        "socket",
        "ssl",
        "ftplib",
        "smtplib",
        "requests",
        "httpx",
        "aiohttp",
        "xmlrpc",
    }
)


def _run(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=str(REPO_ROOT),
        text=True,
        capture_output=True,
        check=False,
    )


class TestCompatLifecycleAndCrashExplainerParityContract(unittest.TestCase):
    def test_01_offline_determinism_and_0600_outputs_across_all_four_modules(self) -> None:
        """All four compat lifecycle tools emit byte-identical offline JSON and 0600 files."""
        with tempfile.TemporaryDirectory(prefix="wcos-compat-parity-") as td:
            root = Path(td)
            state_root = root / "state"
            profiles_dir = root / "profiles"
            controller_dir = root / "controller"
            cache_root = root / "shader-cache"
            input_dir = root / "input-by-id"
            for d in (state_root, profiles_dir, controller_dir, cache_root, input_dir):
                d.mkdir(parents=True, exist_ok=True)

            # 1) crash_explainer.py: byte-identical JSON + PII scrubbing via --stderr-file
            stderr_file = root / "sample.stderr"
            stderr_file.write_text(
                "0024:err:module:import_dll Library vcruntime140_1.dll not found "
                "for /home/alice/apps/demo.exe contact alice@example.org C:\\Users\\Alice\\app.exe\n",
                encoding="utf-8",
            )
            c1 = _run(
                CRASH_EXPLAINER,
                "--app-id",
                "demo-app",
                "--exit-code",
                "53",
                "--stderr-file",
                str(stderr_file),
            )
            c2 = _run(
                CRASH_EXPLAINER,
                "--app-id",
                "demo-app",
                "--exit-code",
                "53",
                "--stderr-file",
                str(stderr_file),
            )
            self.assertEqual(c1.returncode, 0, c1.stderr)
            self.assertEqual(c2.returncode, 0, c2.stderr)
            self.assertEqual(c1.stdout, c2.stdout)
            c_payload = json.loads(c1.stdout)
            self.assertEqual(c_payload["category"], "missing-dll")
            self.assertIn("vcruntime140_1.dll", c_payload["detected_dlls"])
            self.assertNotIn("alice@example.org", c1.stdout)
            self.assertNotIn("/home/alice", c1.stdout)
            self.assertNotIn("C:\\\\Users\\\\Alice", c1.stdout)

            # 2) setup_manifest.py: byte-identical export, 0600 output, validate, dry-run restore
            manifest_out = root / "setup-manifest.json"
            m1 = _run(
                SETUP_MANIFEST,
                "--state-root",
                str(state_root),
                "--profiles-dir",
                str(profiles_dir),
                "export",
                "--output",
                str(manifest_out),
            )
            m2 = _run(
                SETUP_MANIFEST,
                "--state-root",
                str(state_root),
                "--profiles-dir",
                str(profiles_dir),
                "export",
            )
            self.assertEqual(m1.returncode, 0, m1.stderr)
            self.assertEqual(m2.returncode, 0, m2.stderr)
            self.assertEqual(m1.stdout, m2.stdout)
            self.assertEqual(stat.S_IMODE(manifest_out.lstat().st_mode), 0o600)
            m_payload = json.loads(m1.stdout)
            self.assertEqual(m_payload["schema"], "wcos-compat-setup-manifest-v1")
            self.assertFalse(m_payload["contains_binaries"])

            mv = _run(SETUP_MANIFEST, "validate", str(manifest_out))
            self.assertEqual(mv.returncode, 0, mv.stderr)
            self.assertTrue(json.loads(mv.stdout)["ok"])

            r1 = _run(
                SETUP_MANIFEST,
                "--state-root",
                str(state_root),
                "--profiles-dir",
                str(profiles_dir),
                "restore",
                "--dry-run",
                str(manifest_out),
            )
            r2 = _run(
                SETUP_MANIFEST,
                "--state-root",
                str(state_root),
                "--profiles-dir",
                str(profiles_dir),
                "restore",
                "--dry-run",
                str(manifest_out),
            )
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertEqual(r1.stdout, r2.stdout)
            self.assertTrue(json.loads(r1.stdout)["dry_run"])

            # 3) controller_launch.py: 0600 set + byte-identical show and catalog
            cl_set = _run(
                CONTROLLER_LAUNCH,
                "--state-root",
                str(state_root),
                "--controller-dir",
                str(controller_dir),
                "set",
                "demo-app",
                "--fullscreen-mode",
                "borderless",
                "--controller-profile",
                "gamepad",
                "--hud-preset",
                "fps",
                "--sort-category",
                "game",
            )
            self.assertEqual(cl_set.returncode, 0, cl_set.stderr)
            cfg_file = controller_dir / "demo-app.json"
            self.assertTrue(cfg_file.is_file())
            self.assertEqual(stat.S_IMODE(cfg_file.lstat().st_mode), 0o600)

            s1 = _run(CONTROLLER_LAUNCH, "--controller-dir", str(controller_dir), "show", "demo-app")
            s2 = _run(CONTROLLER_LAUNCH, "--controller-dir", str(controller_dir), "show", "demo-app")
            self.assertEqual(s1.returncode, 0, s1.stderr)
            self.assertEqual(s1.stdout, s2.stdout)

            cat1 = _run(
                CONTROLLER_LAUNCH,
                "--state-root",
                str(state_root),
                "--profiles-dir",
                str(profiles_dir),
                "--controller-dir",
                str(controller_dir),
                "catalog",
                "--gpu-tier",
                "Full",
                "--cache-root",
                str(cache_root),
                "--input-dir",
                str(input_dir),
            )
            cat2 = _run(
                CONTROLLER_LAUNCH,
                "--state-root",
                str(state_root),
                "--profiles-dir",
                str(profiles_dir),
                "--controller-dir",
                str(controller_dir),
                "catalog",
                "--gpu-tier",
                "Full",
                "--cache-root",
                str(cache_root),
                "--input-dir",
                str(input_dir),
            )
            self.assertEqual(cat1.returncode, 0, cat1.stderr)
            self.assertEqual(cat1.stdout, cat2.stdout)
            self.assertEqual(json.loads(cat1.stdout)["schema"], "wcos-controller-launch-v1")

            # 4) shader_cache.py: byte-identical env/inspect/list + 0600 driver stamp
            e1 = _run(SHADER_CACHE, "--cache-root", str(cache_root), "env", "demo-app")
            e2 = _run(SHADER_CACHE, "--cache-root", str(cache_root), "env", "demo-app")
            self.assertEqual(e1.returncode, 0, e1.stderr)
            self.assertEqual(e1.stdout, e2.stdout)

            d1 = _run(
                SHADER_CACHE,
                "--cache-root",
                str(cache_root),
                "check-driver",
                "demo-app",
                "--driver-stamp",
                "mesa-25.1.0",
            )
            self.assertEqual(d1.returncode, 0, d1.stderr)
            stamp_file = cache_root / "demo-app" / "driver_stamp.json"
            self.assertTrue(stamp_file.is_file())
            self.assertEqual(stat.S_IMODE(stamp_file.lstat().st_mode), 0o600)

            i1 = _run(SHADER_CACHE, "--cache-root", str(cache_root), "inspect", "demo-app")
            i2 = _run(SHADER_CACHE, "--cache-root", str(cache_root), "inspect", "demo-app")
            self.assertEqual(i1.returncode, 0, i1.stderr)
            self.assertEqual(i1.stdout, i2.stdout)

    def test_02_symlink_and_path_traversal_refusal_parity(self) -> None:
        """All four modules refuse symlinks, /dev|/proc|/sys, and .. traversal with exit 2."""
        with tempfile.TemporaryDirectory(prefix="wcos-compat-sec-") as td:
            root = Path(td)
            sentinel = root / "sentinel.txt"
            sentinel.write_text("DO_NOT_TOUCH\n", encoding="utf-8")
            sym_file = root / "link.json"
            sym_file.symlink_to(sentinel)
            sym_dir = root / "link-dir"
            sym_dir.symlink_to(root)
            traversal_dev_null = str(root / "a" / "b" / ".." / ".." / ".." / ".." / ".." / ".." / "dev" / "null")

            # crash_explainer.py
            for bad in (str(sym_file), "/dev/null", "/proc/version", traversal_dev_null):
                r = _run(CRASH_EXPLAINER, "--app-id", "demo-app", "--exit-code", "1", "--stderr-file", bad)
                self.assertEqual(r.returncode, 2, f"crash_explainer should refuse {bad}: {r.stdout} {r.stderr}")

            # setup_manifest.py
            for bad_out in (str(sym_file), "/dev/null", traversal_dev_null):
                r = _run(
                    SETUP_MANIFEST,
                    "--state-root",
                    str(root / "st"),
                    "--profiles-dir",
                    str(root / "pr"),
                    "export",
                    "--output",
                    bad_out,
                )
                self.assertEqual(r.returncode, 2, f"setup_manifest export should refuse {bad_out}")
            for bad_in in (str(sym_file), "/dev/null", "/proc/version", traversal_dev_null):
                r = _run(SETUP_MANIFEST, "validate", bad_in)
                self.assertEqual(r.returncode, 2, f"setup_manifest validate should refuse {bad_in}")

            # controller_launch.py
            for bad_dir in (str(sym_dir), "/dev/null", "/proc/self", traversal_dev_null):
                r = _run(CONTROLLER_LAUNCH, "--controller-dir", bad_dir, "show", "demo-app")
                self.assertEqual(r.returncode, 2, f"controller_launch should refuse controller-dir {bad_dir}")
            r_trav_id = _run(CONTROLLER_LAUNCH, "--controller-dir", str(root / "ctrl"), "show", "../escape")
            self.assertEqual(r_trav_id.returncode, 2)

            # shader_cache.py
            for bad_root in (str(sym_dir), "/dev/null", "/sys/kernel", traversal_dev_null):
                r = _run(SHADER_CACHE, "--cache-root", bad_root, "inspect", "demo-app")
                self.assertEqual(r.returncode, 2, f"shader_cache should refuse cache-root {bad_root}")
            r_sc_id = _run(SHADER_CACHE, "--cache-root", str(root / "sc"), "inspect", "../escape")
            self.assertEqual(r_sc_id.returncode, 2)

            # Symlink inside shader cache backend refused fail-closed
            sc_root = root / "sc-sym"
            dxvk_dir = sc_root / "demo-app" / "dxvk"
            dxvk_dir.mkdir(parents=True)
            (dxvk_dir / "evil.bin").symlink_to(sentinel)
            r_sc_sym = _run(SHADER_CACHE, "--cache-root", str(sc_root), "inspect", "demo-app")
            self.assertEqual(r_sc_sym.returncode, 2)

            # Sentinel untouched across all adversarial calls
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "DO_NOT_TOUCH\n")

    def test_03_hygiene_spdx_and_zero_network_imports(self) -> None:
        """All four modules and this test carry MPL-2.0 SPDX and zero network imports."""
        for path in COVERED_MODULES:
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:256], f"Missing SPDX in {path}")
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"Forbidden import {top} in {path}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"Forbidden import-from {top} in {path}")


if __name__ == "__main__":
    unittest.main()
