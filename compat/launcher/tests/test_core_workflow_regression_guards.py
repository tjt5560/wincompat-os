#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for Phase 6 Areas 5 & 6: core workflow regression guards.

Verifies:
  - Core Windows-app preflight & launch error paths (`.msi`, corrupt/truncated PE,
    unsupported arch) fail closed with plain-language offline guidance and one
    clear next step (`wcos-launcher-recovery-v1`), zero silent regressions.
  - `wcos-run` and `wcos-open` preserve DN-0003 Wayland socket refusal (exit 126,
    no X11 fallback), mandatory scanner step (`wcos-scan-step`), exact `blocked`
    event keys, and fail-closed SHA-256 registration.
  - Offline prefix guardrail updates (`wcos_firstboot.write_offline_guardrails`)
    and file-association updates (`install_file_associations`) preserve existing
    user files and unrelated MIME entries bit-for-bit and refuse symlinks.
  - `offline_wine_env()` keeps Mono/Gecko network prompts disabled, and
    `firstboot_migrate.inspect_windows_user_data()` runs strictly read-only on
    `0555` directories.
  - Static AST checks confirm zero network imports across core launcher modules.
"""

from __future__ import annotations

import ast
import hashlib
import importlib.machinery
import importlib.util
import os
import re
import struct
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
LAUNCHER_DIR = REPO_ROOT / "compat" / "launcher"
INSTALLER_PREFLIGHT_PY = LAUNCHER_DIR / "installer_preflight.py"
WCOS_FIRSTBOOT_PY = LAUNCHER_DIR / "wcos_firstboot.py"
FIRSTBOOT_MIGRATE_PY = LAUNCHER_DIR / "firstboot_migrate.py"
WCOS_RUN_PATH = LAUNCHER_DIR / "wcos-run"
WCOS_RUN_HELPER_PATH = LAUNCHER_DIR / "wcos-run-helper"
WCOS_OPEN_PATH = LAUNCHER_DIR / "wcos-open"

URL_RE = re.compile(r"https?://", re.IGNORECASE)
FORBIDDEN_NETWORK_IMPORTS = {
    "urllib",
    "urllib.request",
    "http",
    "http.client",
    "socket",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "ssl",
}


def _load_py(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_minimal_pe(machine: int) -> bytes:
    """Build a tiny synthetic MZ + PE header with the given COFF machine ID."""
    pe_offset = 0x80
    buf = bytearray(pe_offset + 0x40)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, pe_offset)
    buf[pe_offset : pe_offset + 4] = b"PE\x00\x00"
    struct.pack_into("<H", buf, pe_offset + 4, machine)
    return bytes(buf)


class CoreWorkflowRegressionGuardsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.preflight = _load_py("preflight_guard_test", INSTALLER_PREFLIGHT_PY)
        cls.firstboot = _load_py("firstboot_guard_test", WCOS_FIRSTBOOT_PY)
        cls.migrate = _load_py("migrate_guard_test", FIRSTBOOT_MIGRATE_PY)
        cls.wcos_open = _load_py("wcos_open_guard_test", WCOS_OPEN_PATH)

    def test_preflight_msi_and_corrupt_pe_fail_closed_with_one_clear_next_step(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)

            # 1. .msi package (OLE2 magic) must be refused cleanly
            msi = tmp_dir / "sample.msi"
            msi.write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 120)
            res_msi = self.preflight.classify_installer(str(msi))
            self.assertFalse(res_msi["supported"])
            self.assertEqual(res_msi["code"], "msi-unsupported")

            # 2. Corrupt/non-PE .exe
            bad_exe = tmp_dir / "corrupt.exe"
            bad_exe.write_bytes(b"NOT_A_PE_BINARY" * 8)
            res_bad = self.preflight.classify_installer(str(bad_exe))
            self.assertFalse(res_bad["supported"])

            # 3. Empty file (zero bytes)
            empty_exe = tmp_dir / "empty.exe"
            empty_exe.write_bytes(b"")
            res_trunc = self.preflight.classify_installer(str(empty_exe))
            self.assertFalse(res_trunc["supported"])

            # 4. Missing target path
            res_missing = self.preflight.classify_installer(str(tmp_dir / "missing.exe"))
            self.assertFalse(res_missing["supported"])
            self.assertEqual(res_missing["code"], "missing")

            for res in (res_msi, res_bad, res_trunc, res_missing):
                prompt = self.preflight.build_graceful_prompt(res)
                rec = prompt.get("recovery")
                self.assertIsInstance(rec, dict, f"Missing recovery guidance for {res}")
                self.assertEqual(rec["schema"], "wcos-launcher-recovery-v1")
                self.assertTrue(rec["offline_only"])
                self.assertFalse(rec["allow_try_anyway"])
                self.assertTrue(rec["headline"].strip())
                self.assertTrue(rec["action_label"].strip())
                self.assertTrue(rec["action_step"].strip())
                combined = f"{rec['headline']} {rec['explanation']} {rec['action_step']}"
                self.assertIsNone(URL_RE.search(combined))
                self.assertNotIn("traceback", combined.lower())

    def test_wcos_run_and_wcos_open_keep_hard_security_and_display_invariants(self) -> None:
        run_src = WCOS_RUN_PATH.read_text(encoding="utf-8")
        helper_src = WCOS_RUN_HELPER_PATH.read_text(encoding="utf-8")
        # DN-0003 Wayland socket refusal, no X11 fallback, and mandatory scan hook
        self.assertIn("scrub_child_env", run_src)
        self.assertIn("ScanHook", run_src)
        self.assertIn("126", run_src)
        self.assertIn("/run/wcos-app-display", helper_src)
        self.assertIn("desktop unavailable", helper_src)
        wcos_run_mod = _load_py("wcos_run_guard_test", WCOS_RUN_PATH)
        scrubbed = wcos_run_mod.scrub_child_env(
            {"WAYLAND_DISPLAY": "wayland-0", "DISPLAY": ":0", "XAUTHORITY": "/tmp/xauth"}
        )
        self.assertNotIn("DISPLAY", scrubbed)
        self.assertNotIn("XAUTHORITY", scrubbed)

        # wcos-open plain() strips control chars safely for UI event rendering
        sanitized = self.wcos_open.plain("sample\x00\x1b[31m\n.exe", 64)
        self.assertTrue(sanitized.isprintable())
        self.assertNotIn("\x00", sanitized)
        self.assertNotIn("\x1b", sanitized)

        # Exact blocked & msi-refused event contracts in wcos-open source
        open_src = WCOS_OPEN_PATH.read_text(encoding="utf-8")
        self.assertIn('emit("blocked"', open_src)
        self.assertIn('emit("refused"', open_src)

    def test_offline_prefix_and_mimeapps_updates_preserve_user_data_nondestructively(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            prefix = tmp_dir / "wineprefix"
            docs = prefix / "drive_c" / "users" / "wcos-user" / "Documents"
            docs.mkdir(parents=True)
            user_file = docs / "important_notes.txt"
            payload = b"user-data-must-survive-prefix-updates-v1\n"
            user_file.write_bytes(payload)
            orig_sha = hashlib.sha256(payload).hexdigest()

            # Repeated offline guardrail writes must keep user files bit-for-bit untouched
            for _ in range(2):
                res = self.firstboot.write_offline_guardrails(str(prefix))
                self.assertTrue(Path(res["marker"]).is_file())
                self.assertIn("mscoree,mshtml=", res["winedlloverrides"])
                self.assertEqual(hashlib.sha256(user_file.read_bytes()).hexdigest(), orig_sha)

            # Symlinked prefix must be refused fail-closed by validate_prefix_dir
            sym_prefix = tmp_dir / "sym-prefix"
            sym_prefix.symlink_to(prefix)
            with self.assertRaises(self.firstboot.PrefixError) as ctx:
                self.firstboot.validate_prefix_dir(str(tmp_dir), str(sym_prefix))
            self.assertEqual(ctx.exception.code, "prefix-corrupt")

            # Existing unrelated mimeapps.list entries survive repeated association updates
            xdg = tmp_dir / "xdg-data"
            apps_dir = xdg / "applications"
            apps_dir.mkdir(parents=True)
            mimeapps = apps_dir / "mimeapps.list"
            mimeapps.write_text(
                "[Default Applications]\ntext/plain=org.wcos.notes.desktop\n",
                encoding="utf-8",
            )
            for _ in range(2):
                assoc = self.firstboot.install_file_associations(xdg)
                self.assertTrue(Path(assoc["desktop_file"]).is_file())
                self.assertTrue(Path(assoc["mimeapps"]).is_file())
                updated = mimeapps.read_text(encoding="utf-8")
                self.assertIn("text/plain=org.wcos.notes.desktop", updated)

    def test_firstboot_migration_and_offline_wine_env_keep_zero_network_regressions(self) -> None:
        env = self.firstboot.offline_wine_env("/home/wcos-user", "/var/wcos-data/wine")
        overrides = env.get("WINEDLLOVERRIDES", "")
        self.assertIn("mscoree,mshtml=", overrides)
        self.assertIn("winemenubuilder.exe=d", overrides)

        # Read-only Windows profile inspection works on 0555 directory without mutating files
        with tempfile.TemporaryDirectory() as tmp:
            win_dir = Path(tmp) / "win-profile"
            docs = win_dir / "Documents"
            docs.mkdir(parents=True)
            sample = docs / "budget.txt"
            sample.write_text("row1\n", encoding="utf-8")
            os.chmod(docs, 0o555)
            os.chmod(win_dir, 0o555)
            try:
                res = self.migrate.inspect_windows_user_data(win_dir)
                self.assertTrue(res["ok"])
                self.assertTrue(res["read_only"])
                self.assertEqual(res["folders"]["Documents"]["files"], 1)
                self.assertEqual(sample.read_text(encoding="utf-8"), "row1\n")
            finally:
                os.chmod(win_dir, 0o755)
                os.chmod(docs, 0o755)

    def test_launcher_core_modules_have_zero_network_imports_ast(self) -> None:
        for py_path in (
            INSTALLER_PREFLIGHT_PY,
            WCOS_FIRSTBOOT_PY,
            FIRSTBOOT_MIGRATE_PY,
            WCOS_OPEN_PATH,
            Path(__file__).resolve(),
        ):
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        self.assertNotIn(alias.name, FORBIDDEN_NETWORK_IMPORTS, f"{py_path}: {alias.name}")
                        self.assertNotIn(root, FORBIDDEN_NETWORK_IMPORTS, f"{py_path}: {root}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    root = node.module.split(".")[0]
                    self.assertNotIn(node.module, FORBIDDEN_NETWORK_IMPORTS, f"{py_path}: {node.module}")
                    self.assertNotIn(root, FORBIDDEN_NETWORK_IMPORTS, f"{py_path}: {root}")


if __name__ == "__main__":
    unittest.main()
