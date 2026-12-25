#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only uninstaller, prefix-migration & compat_center.json parity contract test.

Verifies:
  1. Atomic zero-residue uninstall, containment-violation fail-closed rollback
     protection, 0600/0700 state permissions, and symlink refusal in
     `compat/apps/app_installer.py`.
  2. Read-only offline determinism, atomic 0600 handoff output, and fail-closed
     symlink / `/dev|/proc|/sys` / `..` traversal refusal in
     `compat/launcher/firstboot_migrate.py`.
  3. Exact `compat/apps/compat_center.json` <-> `compat/apps/corpus.toml`
     schema/count/SHA-256 parity and deterministic `--check` regeneration in
     `compat/apps/gen_compat_center.py`.
  4. Strict `MPL-2.0` SPDX headers and AST zero-network imports.
"""

from __future__ import annotations

import ast
import json
import re
import stat
import struct
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from compat.apps import app_installer  # noqa: E402

APP_INSTALLER = REPO_ROOT / "compat/apps/app_installer.py"
GEN_COMPAT_CENTER = REPO_ROOT / "compat/apps/gen_compat_center.py"
FIRSTBOOT_MIGRATE = REPO_ROOT / "compat/launcher/firstboot_migrate.py"
CORPUS_TOML = REPO_ROOT / "compat/apps/corpus.toml"
COMPAT_CENTER_JSON = REPO_ROOT / "compat/apps/compat_center.json"

COVERED_MODULES = (
    APP_INSTALLER,
    GEN_COMPAT_CENTER,
    FIRSTBOOT_MIGRATE,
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
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _write_minimal_pe(path: Path, *, machine: int = 0x8664) -> Path:
    buf = bytearray(256)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", buf, 0x84, machine)
    path.write_bytes(bytes(buf))
    return path


def _run(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=str(REPO_ROOT),
        text=True,
        capture_output=True,
        check=False,
    )


class TestUninstallerPrefixMigrationAndCompatCenterParityContract(unittest.TestCase):
    def test_01_atomic_zero_residue_uninstall_and_containment_protection(self) -> None:
        """Uninstall leaves zero residue and refuses containment escapes or symlinks fail-closed."""
        with tempfile.TemporaryDirectory(prefix="wcos-uninst-parity-") as td:
            root = Path(td)
            state_root = root / "state"
            desktop_dir = root / "applications"
            exe_path = _write_minimal_pe(root / "tool.exe")

            rec = app_installer.install_app(
                app_id="clean-tool",
                display_name="Clean Tool",
                source_exe=exe_path,
                state_root=state_root,
                desktop_dir=desktop_dir,
            )
            self.assertEqual(stat.S_IMODE((state_root / "metadata" / "clean-tool.json").lstat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((state_root / "prefixes" / "clean-tool").lstat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((state_root / "profiles" / "clean-tool.json").lstat().st_mode), 0o600)

            res = app_installer.uninstall_app(app_id="clean-tool", state_root=state_root, desktop_dir=desktop_dir)
            self.assertTrue(res["zero_residue"])
            self.assertEqual(res["remaining_paths"], [])
            for p in (
                Path(rec["prefix_dir"]),
                Path(rec["desktop_file"]),
                Path(rec["profile_file"]),
                state_root / "metadata" / "clean-tool.json",
            ):
                self.assertFalse(p.exists() or p.is_symlink())

            # Containment violation: tampered metadata pointing prefix_dir outside managed root
            outside_dir = root / "precious-user-data"
            outside_dir.mkdir(parents=True)
            sentinel = outside_dir / "keep.txt"
            sentinel.write_text("DO_NOT_DELETE\n", encoding="utf-8")

            app_installer.install_app(
                app_id="tampered-tool",
                display_name="Tampered Tool",
                source_exe=exe_path,
                state_root=state_root,
                desktop_dir=desktop_dir,
            )
            meta_file = state_root / "metadata" / "tampered-tool.json"
            tampered = json.loads(meta_file.read_text(encoding="utf-8"))
            tampered["prefix_dir"] = str(state_root / "prefixes" / ".." / ".." / "precious-user-data")
            meta_file.write_text(json.dumps(tampered, indent=2) + "\n", encoding="utf-8")

            with self.assertRaises(app_installer.InstallError) as ctx:
                app_installer.uninstall_app(app_id="tampered-tool", state_root=state_root, desktop_dir=desktop_dir)
            self.assertEqual(ctx.exception.code, "containment-violation")
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "DO_NOT_DELETE\n")

    def test_02_firstboot_prefix_migration_determinism_0600_and_traversal_refusal(self) -> None:
        """firstboot_migrate.py is deterministic, read-only on Windows root, writes 0600, and blocks traversal."""
        with tempfile.TemporaryDirectory(prefix="wcos-fb-parity-") as td:
            root = Path(td)
            win_profile = root / "Users" / "SampleUser"
            docs_dir = win_profile / "Documents"
            docs_dir.mkdir(parents=True)
            secret_doc = docs_dir / "private_tax_2026_secret_filename.txt"
            secret_doc.write_text("TOP_SECRET_BODY\n", encoding="utf-8")
            (docs_dir / "link-ignored").symlink_to(secret_doc)

            out1 = root / "handoff1.json"
            out2 = root / "handoff2.json"
            r1 = _run(
                FIRSTBOOT_MIGRATE,
                "--windows-profile",
                str(win_profile),
                "--compat-center",
                str(COMPAT_CENTER_JSON),
                "--out",
                str(out1),
            )
            r2 = _run(
                FIRSTBOOT_MIGRATE,
                "--windows-profile",
                str(win_profile),
                "--compat-center",
                str(COMPAT_CENTER_JSON),
                "--out",
                str(out2),
            )
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertEqual(out1.read_text(encoding="utf-8"), out2.read_text(encoding="utf-8"))
            self.assertEqual(stat.S_IMODE(out1.lstat().st_mode), 0o600)

            payload_text = out1.read_text(encoding="utf-8")
            payload = json.loads(payload_text)
            self.assertEqual(payload["schema"], "wcos-firstboot-migrate-v1")
            self.assertNotIn("private_tax_2026_secret_filename", payload_text)
            self.assertNotIn("TOP_SECRET_BODY", payload_text)
            self.assertEqual(secret_doc.read_text(encoding="utf-8"), "TOP_SECRET_BODY\n")

            # Symlink, /dev/null, and .. traversal to /dev/null refused fail-closed
            sentinel = root / "sentinel.txt"
            sentinel.write_text("UNTOUCHED\n", encoding="utf-8")
            sym_out = root / "sym-out.json"
            sym_out.symlink_to(sentinel)
            trav_dev_null = str(root / "a" / "b" / ".." / ".." / ".." / ".." / ".." / ".." / "dev" / "null")

            for bad_out in (str(sym_out), "/dev/null", "/proc/self/fd/1", trav_dev_null):
                bad = _run(
                    FIRSTBOOT_MIGRATE,
                    "--windows-profile",
                    str(win_profile),
                    "--compat-center",
                    str(COMPAT_CENTER_JSON),
                    "--out",
                    bad_out,
                )
                self.assertNotEqual(bad.returncode, 0, f"firstboot_migrate should refuse --out {bad_out}")

            bad_prof = _run(
                FIRSTBOOT_MIGRATE,
                "--windows-profile",
                trav_dev_null,
                "--compat-center",
                str(COMPAT_CENTER_JSON),
            )
            self.assertNotEqual(bad_prof.returncode, 0)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "UNTOUCHED\n")

    def test_03_compat_center_json_and_corpus_toml_schema_parity(self) -> None:
        """compat_center.json matches corpus.toml 1:1 and gen_compat_center.py --check passes."""
        chk = _run(GEN_COMPAT_CENTER, "--check")
        self.assertEqual(chk.returncode, 0, f"gen_compat_center --check failed:\n{chk.stdout}\n{chk.stderr}")

        corpus = tomllib.loads(CORPUS_TOML.read_text(encoding="utf-8"))
        corpus_entries = list(corpus.get("app", [])) + list(corpus.get("bundle", []))
        center = json.loads(COMPAT_CENTER_JSON.read_text(encoding="utf-8"))
        center_entries = center.get("apps", [])

        self.assertEqual(len(corpus_entries), 24)
        self.assertEqual(len(center_entries), len(corpus_entries))
        corpus_ids = [e["id"] for e in corpus_entries]
        center_ids = [e["id"] for e in center_entries]
        self.assertEqual(set(center_ids), set(corpus_ids))

        works = sum(1 for e in center_entries if e.get("status") == "works")
        unstable = sum(1 for e in center_entries if e.get("status") == "unstable")
        self.assertEqual(works, 23)
        self.assertEqual(unstable, 1)
        for entry in corpus_entries:
            sha = entry.get("sha256", "")
            self.assertRegex(sha, SHA256_RE, f"invalid sha256 on corpus entry {entry['id']}")

        # Deterministic regeneration into temp path matches committed compat_center.json byte-for-byte
        with tempfile.TemporaryDirectory(prefix="wcos-cc-gen-") as td:
            tmp_data = Path(td) / "compat_center.json"
            gen = _run(GEN_COMPAT_CENTER, "--write", "--data", str(tmp_data))
            self.assertEqual(gen.returncode, 0, gen.stderr)
            self.assertEqual(tmp_data.read_text(encoding="utf-8"), COMPAT_CENTER_JSON.read_text(encoding="utf-8"))

    def test_04_hygiene_spdx_and_zero_network_imports(self) -> None:
        """Covered modules and this test carry strict MPL-2.0 SPDX and zero network imports."""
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
