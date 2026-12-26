#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root functional negative/edge-case contract test for app_installer.py and setup_manifest.py.

Verifies under HOME=/nonexistent and unset PYTHONPATH (temp dirs only, zero host mutation,
zero network calls):
1. Zero outbound network imports in compat/apps/app_installer.py and compat/apps/setup_manifest.py.
2. app_installer.py:
   - Installs a valid PE fixture (hello_min.exe) cleanly into isolated temp state/desktop roots
     and passes verify.
   - Fails closed deterministically on path-traversal app_id values (../escape, sub/../../pwn,
     /etc/passwd) across install/inspect/verify/uninstall.
   - Fails closed on symlinked source binary, symlinked state-root/desktop-dir, and non-PE
     truncated binaries with zero installed state created.
   - Fails closed on SHA-256 checksum mismatch when the installed binary is tampered after install.
3. setup_manifest.py:
   - Exports a valid manifest from the temp state-root and passes validate cleanly.
   - Fails closed deterministically on missing manifest, truncated JSON, duplicate-key JSON,
     NaN JSON, symlinked manifest, unknown schema version, tampered integrity_sha256, and
     path-traversal app_id inside manifest entries across both validate and restore, with zero
     profiles written on failed restore.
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
APP_INSTALLER = REPO_ROOT / "compat/apps/app_installer.py"
SETUP_MANIFEST = REPO_ROOT / "compat/apps/setup_manifest.py"
BASELINE_EXE = REPO_ROOT / "compat/peloader/fixtures/bin/hello_min.exe"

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


class TestAppInstallerAndSetupManifestFailClosedContract(unittest.TestCase):
    def test_zero_outbound_network_imports(self) -> None:
        for script in (APP_INSTALLER, SETUP_MANIFEST):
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

    def test_app_installer_fail_closed_on_traversal_symlinks_bad_pe_and_sha256_mismatch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-inst-neg-") as td:
            tp = Path(td)
            state = tp / "state"
            desktop = tp / "desktop"
            state.mkdir()
            desktop.mkdir()

            # 1. Path-traversal app_id rejected deterministically
            bad_ids = ("../escape", "sub/../../pwn", "/etc/passwd")
            for bad_id in bad_ids:
                for subcmd in (
                    ["install", "--app-id", bad_id, "--display-name", "Bad", "--source", str(BASELINE_EXE)],
                    ["inspect", bad_id],
                    ["verify", bad_id],
                    ["uninstall", bad_id],
                ):
                    r1 = _run_py(str(APP_INSTALLER), "--state-root", str(state), "--desktop-dir", str(desktop), *subcmd)
                    r2 = _run_py(str(APP_INSTALLER), "--state-root", str(state), "--desktop-dir", str(desktop), *subcmd)
                    self.assertGreater(r1.returncode, 0, f"{subcmd}: expected fail-closed rc>0, got {r1.returncode}")
                    self.assertEqual(r1.returncode, r2.returncode, f"{subcmd}: non-deterministic rc")
                    self.assertEqual(r1.stderr, r2.stderr, f"{subcmd}: non-deterministic stderr")

            # 2. Symlinked source binary, symlinked state-root, symlinked desktop-dir, and non-PE binary rejected
            sym_exe = tp / "link.exe"
            sym_exe.symlink_to(BASELINE_EXE)
            sym_state = tp / "state-link"
            sym_state.symlink_to(state)
            sym_desktop = tp / "desktop-link"
            sym_desktop.symlink_to(desktop)
            not_pe = tp / "not_a_pe.exe"
            not_pe.write_bytes(b"NOT_A_PE_BINARY_PAYLOAD")

            neg_installs = (
                ("symlink_source", state, desktop, sym_exe),
                ("symlink_state_root", sym_state, desktop, BASELINE_EXE),
                ("symlink_desktop_dir", state, sym_desktop, BASELINE_EXE),
                ("non_pe_binary", state, desktop, not_pe),
            )
            for label, st, dt, src in neg_installs:
                res = _run_py(
                    str(APP_INSTALLER),
                    "--state-root",
                    str(st),
                    "--desktop-dir",
                    str(dt),
                    "install",
                    "--app-id",
                    "bad-app",
                    "--display-name",
                    "Bad App",
                    "--source",
                    str(src),
                )
                self.assertGreater(res.returncode, 0, f"{label}: expected fail-closed rc>0, got {res.returncode}")
                self.assertFalse((state / "apps" / "bad-app").exists(), f"{label}: left residue in state/apps")

            # 3. Positive install baseline + SHA-256 tamper detection on verify
            ok_inst = _run_py(
                str(APP_INSTALLER),
                "--state-root",
                str(state),
                "--desktop-dir",
                str(desktop),
                "install",
                "--app-id",
                "demo-app",
                "--display-name",
                "Demo App",
                "--source",
                str(BASELINE_EXE),
            )
            self.assertEqual(ok_inst.returncode, 0, f"baseline install failed: {ok_inst.stderr}")
            ok_ver = _run_py(
                str(APP_INSTALLER), "--state-root", str(state), "--desktop-dir", str(desktop), "verify", "demo-app"
            )
            self.assertEqual(ok_ver.returncode, 0, f"baseline verify failed: {ok_ver.stdout} {ok_ver.stderr}")

            installed_exes = list(state.rglob("*.exe"))
            self.assertTrue(installed_exes, "expected installed .exe under state root")
            installed_exes[0].write_bytes(b"MZ" + b"\x00" * 64)

            tampered_ver = _run_py(
                str(APP_INSTALLER), "--state-root", str(state), "--desktop-dir", str(desktop), "verify", "demo-app"
            )
            self.assertGreater(tampered_ver.returncode, 0, "tampered binary verify should fail closed")

    def test_setup_manifest_fail_closed_on_missing_malformed_schema_checksum_and_traversal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-mani-neg-") as td:
            tp = Path(td)
            state = tp / "state"
            desktop = tp / "desktop"
            profiles = tp / "profiles"
            restore_profiles = tp / "restore-profiles"
            state.mkdir()
            desktop.mkdir()
            profiles.mkdir()
            restore_profiles.mkdir()

            # Install one app so export produces a real non-empty manifest
            inst = _run_py(
                str(APP_INSTALLER),
                "--state-root",
                str(state),
                "--desktop-dir",
                str(desktop),
                "install",
                "--app-id",
                "demo-app",
                "--display-name",
                "Demo App",
                "--source",
                str(BASELINE_EXE),
            )
            self.assertEqual(inst.returncode, 0, f"install failed: {inst.stderr}")

            good_manifest = tp / "good_manifest.json"
            exp = _run_py(
                str(SETUP_MANIFEST),
                "--state-root",
                str(state),
                "--profiles-dir",
                str(profiles),
                "export",
                "--output",
                str(good_manifest),
            )
            self.assertEqual(exp.returncode, 0, f"export failed: {exp.stderr}")
            val_ok = _run_py(
                str(SETUP_MANIFEST),
                "--state-root",
                str(state),
                "--profiles-dir",
                str(profiles),
                "validate",
                str(good_manifest),
            )
            self.assertEqual(val_ok.returncode, 0, f"baseline validate failed: {val_ok.stdout} {val_ok.stderr}")

            base_doc = json.loads(good_manifest.read_text(encoding="utf-8"))

            # Build adversarial manifest files
            trunc_m = tp / "truncated.json"
            trunc_m.write_text('{"schema": ', encoding="utf-8")

            dup_m = tp / "dup_key.json"
            dup_m.write_text('{"schema": "a", "schema": "b"}', encoding="utf-8")

            nan_m = tp / "nan.json"
            nan_m.write_text('{"schema": "x", "count": NaN}', encoding="utf-8")

            sym_m = tp / "symlink_manifest.json"
            sym_m.symlink_to(good_manifest)

            bad_schema = dict(base_doc)
            bad_schema["schema"] = "wcos-setup-manifest/v999"
            bad_schema_m = tp / "unknown_schema.json"
            bad_schema_m.write_text(json.dumps(bad_schema), encoding="utf-8")

            bad_sha = dict(base_doc)
            bad_sha["integrity_sha256"] = "0" * 64
            bad_sha_m = tp / "bad_sha.json"
            bad_sha_m.write_text(json.dumps(bad_sha), encoding="utf-8")

            trav_doc = json.loads(good_manifest.read_text(encoding="utf-8"))
            if trav_doc.get("apps"):
                trav_doc["apps"][0]["app_id"] = "../escape"
            trav_m = tp / "traversal_app_id.json"
            trav_m.write_text(json.dumps(trav_doc), encoding="utf-8")

            neg_manifests = (
                ("missing", tp / "does_not_exist.json"),
                ("truncated_json", trunc_m),
                ("duplicate_key", dup_m),
                ("nan_json", nan_m),
                ("symlink_manifest", sym_m),
                ("unknown_schema", bad_schema_m),
                ("checksum_mismatch", bad_sha_m),
                ("traversal_app_id", trav_m),
            )
            for label, mpath in neg_manifests:
                v1 = _run_py(
                    str(SETUP_MANIFEST),
                    "--state-root",
                    str(state),
                    "--profiles-dir",
                    str(restore_profiles),
                    "validate",
                    str(mpath),
                )
                v2 = _run_py(
                    str(SETUP_MANIFEST),
                    "--state-root",
                    str(state),
                    "--profiles-dir",
                    str(restore_profiles),
                    "validate",
                    str(mpath),
                )
                self.assertGreater(v1.returncode, 0, f"validate {label}: expected rc>0, got {v1.returncode}")
                self.assertEqual(v1.returncode, v2.returncode, f"validate {label}: non-deterministic rc")
                self.assertEqual(v1.stderr, v2.stderr, f"validate {label}: non-deterministic stderr")

                rst = _run_py(
                    str(SETUP_MANIFEST),
                    "--state-root",
                    str(state),
                    "--profiles-dir",
                    str(restore_profiles),
                    "restore",
                    str(mpath),
                )
                self.assertGreater(rst.returncode, 0, f"restore {label}: expected rc>0, got {rst.returncode}")
                self.assertEqual(list(restore_profiles.iterdir()), [], f"restore {label}: mutated restore_profiles")


if __name__ == "__main__":
    unittest.main()
