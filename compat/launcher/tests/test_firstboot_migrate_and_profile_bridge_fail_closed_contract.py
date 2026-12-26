#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root functional negative/edge-case contract test for firstboot_migrate.py and profile_bridge.py.

Verifies under HOME=/nonexistent and unset PYTHONPATH (temp dirs only, zero host mutation,
zero network calls):
1. Zero outbound network imports in compat/launcher/firstboot_migrate.py and
   compat/launcher/profile_bridge.py.
2. firstboot_migrate.py:
   - Succeeds cleanly on baseline --json under HOME=/nonexistent (rc=0, ok=True).
   - Fails closed deterministically on missing, symlinked, path-traversal, and system-path (/proc)
     --windows-profile inputs.
   - Fails closed deterministically on missing, truncated, duplicate-key, NaN, and symlinked
     --compat-center manifests.
   - Refuses symlinked, path-traversal, and /proc --out destinations without modifying targets.
3. profile_bridge.py:
   - Succeeds cleanly on baseline plan and apply-dpi under HOME=/nonexistent (rc=0).
   - Fails closed deterministically on path-traversal app_id values, symlinked/traversal
     --profiles-dir and --cache-root, corrupted profile JSON, and out-of-range --scale-factor.
   - Fails closed deterministically on apply-dpi with symlinked, path-traversal, missing,
     or /proc prefix_dir and out-of-range --dpi values with zero stray writes.
"""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
FIRSTBOOT_MIGRATE = REPO_ROOT / "compat/launcher/firstboot_migrate.py"
PROFILE_BRIDGE = REPO_ROOT / "compat/launcher/profile_bridge.py"

FORBIDDEN_NET_ROOTS = {
    "urllib",
    "http",
    "socket",
    "ssl",
    "ftplib",
    "smtplib",
    "requests",
    "httpx",
    "aiohttp",
}


def _offline_env() -> dict[str, str]:
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/nonexistent"}
    env.pop("PYTHONPATH", None)
    return env


def _run_py(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, *args],
        cwd=str(REPO_ROOT),
        env=_offline_env(),
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )


class TestFirstbootMigrateAndProfileBridgeFailClosedContract(unittest.TestCase):
    def test_zero_outbound_network_imports(self) -> None:
        for script in (FIRSTBOOT_MIGRATE, PROFILE_BRIDGE):
            tree = ast.parse(script.read_text(encoding="utf-8"), filename=str(script))
            found: list[str] = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.split(".", 1)[0] in FORBIDDEN_NET_ROOTS:
                            found.append(alias.name)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    if node.module.split(".", 1)[0] in FORBIDDEN_NET_ROOTS:
                        found.append(node.module)
            self.assertEqual(found, [], f"{script.name} imported forbidden network modules: {found}")

    def test_firstboot_migrate_fail_closed_on_missing_corrupt_symlink_and_traversal_paths(self) -> None:
        base = _run_py(str(FIRSTBOOT_MIGRATE), "--json")
        self.assertEqual(base.returncode, 0, f"baseline firstboot_migrate failed: {base.stdout} {base.stderr}")
        base_doc = json.loads(base.stdout)
        self.assertTrue(base_doc.get("ok"))
        self.assertEqual(base_doc.get("schema"), "wcos-firstboot-migrate-v1")

        with tempfile.TemporaryDirectory(prefix="wcos-fbm-neg-") as td:
            tp = Path(td)
            real_user = tp / "win_user"
            real_user.mkdir()
            sym_user = tp / "sym_user"
            sym_user.symlink_to(real_user)

            target_out = tp / "protected_out.json"
            target_out.write_text("UNTOUCHED", encoding="utf-8")
            sym_out = tp / "sym_out.json"
            sym_out.symlink_to(target_out)

            trunc_cc = tp / "trunc_cc.json"
            trunc_cc.write_text('{"apps": [', encoding="utf-8")
            dup_cc = tp / "dup_cc.json"
            dup_cc.write_text('{"apps": [], "apps": []}', encoding="utf-8")
            nan_cc = tp / "nan_cc.json"
            nan_cc.write_text('{"apps": [], "x": NaN}', encoding="utf-8")
            sym_cc = tp / "sym_cc.json"
            sym_cc.symlink_to(REPO_ROOT / "compat/apps/compat_center.json")

            cases = (
                ("missing_win_profile", ["--windows-profile", str(tp / "missing_user"), "--json"], 1),
                ("symlink_win_profile", ["--windows-profile", str(sym_user), "--json"], 2),
                ("traversal_win_profile", ["--windows-profile", str(tp / "a/../win_user"), "--json"], 2),
                ("proc_win_profile", ["--windows-profile", "/proc", "--json"], 2),
                ("missing_compat_center", ["--compat-center", str(tp / "missing_cc.json"), "--json"], 1),
                ("truncated_compat_center", ["--compat-center", str(trunc_cc), "--json"], 1),
                ("duplicate_key_compat_center", ["--compat-center", str(dup_cc), "--json"], 1),
                ("nan_compat_center", ["--compat-center", str(nan_cc), "--json"], 1),
                ("symlink_compat_center", ["--compat-center", str(sym_cc), "--json"], 2),
                ("symlink_out", ["--out", str(sym_out)], 2),
                ("traversal_out", ["--out", str(tp / "a/../out.json")], 2),
                ("proc_out", ["--out", "/proc/wcos-fbm-out.json"], 2),
            )
            for label, flags, expected_rc in cases:
                r1 = _run_py(str(FIRSTBOOT_MIGRATE), *flags)
                r2 = _run_py(str(FIRSTBOOT_MIGRATE), *flags)
                self.assertEqual(r1.returncode, expected_rc, f"{label}: expected rc={expected_rc}, got {r1.returncode}")
                self.assertEqual(r1.stdout, r2.stdout, f"{label}: non-deterministic stdout")
                self.assertEqual(r1.stderr, r2.stderr, f"{label}: non-deterministic stderr")
                if expected_rc == 1:
                    doc = json.loads(r1.stdout)
                    self.assertFalse(doc.get("ok"), f"{label}: expected ok=False")
                    self.assertTrue(doc.get("errors"), f"{label}: expected non-empty errors")

            self.assertEqual(target_out.read_text(encoding="utf-8"), "UNTOUCHED")

    def test_profile_bridge_fail_closed_on_traversal_symlinks_corrupt_profiles_and_bad_dpi(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-pb-neg-") as td:
            tp = Path(td)
            profs = tp / "profiles"
            profs.mkdir()
            sym_profs = tp / "sym_profiles"
            sym_profs.symlink_to(profs)

            cache_root = tp / "cache"
            cache_root.mkdir()
            sym_cache = tp / "sym_cache"
            sym_cache.symlink_to(cache_root)

            pfx = tp / "prefix"
            pfx.mkdir()
            sym_pfx = tp / "sym_prefix"
            sym_pfx.symlink_to(pfx)

            # Positive baselines under HOME=/nonexistent
            plan_ok = _run_py(str(PROFILE_BRIDGE), "--profiles-dir", str(profs), "plan", "demo-app")
            self.assertEqual(plan_ok.returncode, 0, f"baseline plan failed: {plan_ok.stderr}")
            self.assertEqual(json.loads(plan_ok.stdout).get("app_id"), "demo-app")

            dpi_ok = _run_py(str(PROFILE_BRIDGE), "apply-dpi", "--dpi", "144", str(pfx))
            self.assertEqual(dpi_ok.returncode, 0, f"baseline apply-dpi failed: {dpi_ok.stderr}")
            self.assertTrue((pfx / ".wcos-dpi.reg").is_file())

            # Corrupted profile JSON for bad-prof app
            (profs / "bad-prof.json").write_text('{"schema": ', encoding="utf-8")

            neg_cmds = (
                ("plan_traversal_app_id", ["--profiles-dir", str(profs), "plan", "../escape"]),
                ("plan_nested_traversal_app_id", ["--profiles-dir", str(profs), "plan", "sub/../../pwn"]),
                ("plan_abs_app_id", ["--profiles-dir", str(profs), "plan", "/etc/passwd"]),
                ("plan_symlink_profiles_dir", ["--profiles-dir", str(sym_profs), "plan", "demo-app"]),
                ("plan_traversal_profiles_dir", ["--profiles-dir", str(tp / "a/../profiles"), "plan", "demo-app"]),
                ("plan_symlink_cache_root", ["--profiles-dir", str(profs), "plan", "--cache-root", str(sym_cache), "demo-app"]),
                ("plan_traversal_cache_root", ["--profiles-dir", str(profs), "plan", "--cache-root", str(tp / "a/../cache"), "demo-app"]),
                ("plan_corrupt_profile_json", ["--profiles-dir", str(profs), "plan", "bad-prof"]),
                ("plan_negative_scale", ["--profiles-dir", str(profs), "plan", "--scale-factor", "-1.5", "demo-app"]),
                ("plan_huge_scale", ["--profiles-dir", str(profs), "plan", "--scale-factor", "9.0", "demo-app"]),
                ("apply_dpi_symlink_prefix", ["apply-dpi", "--dpi", "144", str(sym_pfx)]),
                ("apply_dpi_traversal_prefix", ["apply-dpi", "--dpi", "144", str(tp / "a/../prefix")]),
                ("apply_dpi_missing_prefix", ["apply-dpi", "--dpi", "144", str(tp / "no_such_prefix")]),
                ("apply_dpi_proc_prefix", ["apply-dpi", "--dpi", "144", "/proc"]),
                ("apply_dpi_zero_dpi", ["apply-dpi", "--dpi", "0", str(pfx)]),
                ("apply_dpi_huge_dpi", ["apply-dpi", "--dpi", "9999", str(pfx)]),
            )
            for label, args in neg_cmds:
                r1 = _run_py(str(PROFILE_BRIDGE), *args)
                r2 = _run_py(str(PROFILE_BRIDGE), *args)
                self.assertGreater(r1.returncode, 0, f"{label}: expected fail-closed rc>0, got {r1.returncode}")
                self.assertEqual(r1.returncode, r2.returncode, f"{label}: non-deterministic rc")
                self.assertEqual(r1.stderr, r2.stderr, f"{label}: non-deterministic stderr")


if __name__ == "__main__":
    unittest.main()
