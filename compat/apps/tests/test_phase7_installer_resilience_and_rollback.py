#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only installer/uninstaller resilience & rollback tests for P7-20 and P7-29.

Exercises compat/apps/app_installer.py (P7-20) and compat/apps/prefix_undo.py (P7-29)
across NSIS, Inno Setup, MSI, and portable-zip edge cases:
  - MSI refusal (`msi-unsupported`) with zero prefix/metadata/desktop/profile residue.
  - NSIS and Inno Setup PE stub install, verify, and zero-residue uninstall.
  - Corrupt/truncated/unsupported-arch/scan-blocked PE rejection with zero residue.
  - Portable-zip path-traversal (ZipSlip), symlink entry, and corrupt-archive refusal,
    plus clean portable-zip extraction -> install -> uninstall lifecycle.
  - Failed mid-install rollback leaving zero stray desktop, profile, metadata, or prefix residue.
  - Clean prefix_undo.py (P7-29) snapshot creation, registry/file mutation rollback, and
    fail-closed refusal to restore tampered snapshots.

Host-only, zero network, stdlib-only, <1 s.
"""

from __future__ import annotations

import ast
import io
import os
import stat
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[3]
COMPAT_APPS = REPO / "compat" / "apps"
if str(COMPAT_APPS) not in sys.path:
    sys.path.insert(0, str(COMPAT_APPS))

import app_installer  # noqa: E402
import prefix_undo  # noqa: E402

FORBIDDEN_NET_MODULES = frozenset(
    {
        "socket",
        "urllib",
        "http",
        "requests",
        "ftplib",
        "smtplib",
        "ssl",
        "aiohttp",
        "httpx",
        "xmlrpc",
    }
)


def _make_minimal_pe(*, machine: int = 0x8664, marker: bytes = b"") -> bytes:
    """Build a minimal syntactically valid MZ + PE\\0\\0 binary for host-only tests."""
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    pe = bytearray(24)
    pe[0:4] = b"PE\x00\x00"
    struct.pack_into("<H", pe, 4, machine)
    return bytes(dos) + bytes(pe) + marker


def _safe_extract_portable_zip(archive_path: Path, dest_dir: Path) -> list[Path]:
    """Fail-closed portable-zip extractor refusing ZipSlip, absolute paths, and symlinks."""
    dest_resolved = dest_dir.resolve()
    extracted: list[Path] = []
    with zipfile.ZipFile(archive_path, "r") as zf:
        for info in zf.infolist():
            name = info.filename
            if name.startswith(("/", "\\")) or ".." in Path(name).parts:
                raise ValueError(f"path traversal refused in zip member: {name!r}")
            # Reject Unix symlink entries encoded in external_attr.
            unix_mode = (info.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(unix_mode):
                raise ValueError(f"symlink entry refused in zip member: {name!r}")
            target = (dest_dir / name).resolve()
            try:
                target.relative_to(dest_resolved)
            except ValueError as exc:
                raise ValueError(f"zip member escapes target root: {name!r}") from exc
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src:
                target.write_bytes(src.read())
            extracted.append(target)
    return extracted


class TestPhase7InstallerResilienceAndRollback(unittest.TestCase):
    def _assert_zero_residue(self, app_id: str, state_root: Path, desktop_dir: Path) -> None:
        self.assertFalse((state_root / "prefixes" / app_id).exists())
        self.assertFalse((state_root / "metadata" / f"{app_id}.json").exists())
        self.assertFalse((state_root / "profiles" / f"{app_id}.json").exists())
        self.assertFalse((desktop_dir / f"wcos-app-{app_id}.desktop").exists())

    def test_01_msi_refusal_and_corrupt_truncated_payloads_leave_zero_residue(self) -> None:
        """MSI packages and corrupt/truncated/bad-arch/scan-blocked EXEs fail closed with zero residue."""
        with tempfile.TemporaryDirectory(prefix="wcos-inst-res-") as td:
            root = Path(td)
            state_root = root / "state"
            desktop_dir = root / "desktop"

            # 1. Direct .msi package (OLE2 header) -> msi-unsupported
            msi_file = root / "setup.msi"
            msi_file.write_bytes(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1" + b"\x00" * 128)
            with self.assertRaises(app_installer.InstallError) as ctx:
                app_installer.install_app(
                    app_id="msi-test-app",
                    display_name="MSI Test",
                    source_exe=msi_file,
                    state_root=state_root,
                    desktop_dir=desktop_dir,
                )
            self.assertEqual(ctx.exception.code, "msi-unsupported")
            self._assert_zero_residue("msi-test-app", state_root, desktop_dir)

            # 2. Truncated (<64B), missing MZ, out-of-range PE offset, missing PE\0\0, unsupported ARM64
            bad_payloads = [
                ("tiny.exe", b"MZ" + b"\x00" * 10, "not-pe"),
                ("not-mz.exe", b"ELF" + b"\x00" * 128, "not-pe"),
                (
                    "bad-pe-off.exe",
                    b"MZ" + b"\x00" * 0x3A + struct.pack("<I", 0xFFFF0) + b"\x00" * 64,
                    "not-pe",
                ),
                (
                    "bad-pe-sig.exe",
                    b"MZ" + b"\x00" * 0x3A + struct.pack("<I", 0x80) + b"\x00" * 0x40 + b"NOPE" + b"\x00" * 32,
                    "not-pe",
                ),
                ("arm64.exe", _make_minimal_pe(machine=0xAA64), "unsupported-arch"),
            ]
            for fname, data, expected_code in bad_payloads:
                p = root / fname
                p.write_bytes(data)
                aid = fname.replace(".", "-")
                with self.assertRaises(app_installer.InstallError) as exc_ctx:
                    app_installer.install_app(
                        app_id=aid,
                        display_name=fname,
                        source_exe=p,
                        state_root=state_root,
                        desktop_dir=desktop_dir,
                    )
                self.assertEqual(exc_ctx.exception.code, expected_code, f"Wrong error code for {fname}")
                self._assert_zero_residue(aid, state_root, desktop_dir)

            # 3. Scan-blocked valid PE leaves zero residue
            valid_exe = root / "blocked.exe"
            valid_exe.write_bytes(_make_minimal_pe(machine=0x8664))
            with self.assertRaises(app_installer.InstallError) as scan_ctx:
                app_installer.install_app(
                    app_id="scan-blocked-app",
                    display_name="Blocked App",
                    source_exe=valid_exe,
                    state_root=state_root,
                    desktop_dir=desktop_dir,
                    scan_hook=lambda _p: (False, "synthetic-test-block"),
                )
            self.assertEqual(scan_ctx.exception.code, "scan-blocked")
            self._assert_zero_residue("scan-blocked-app", state_root, desktop_dir)

    def test_02_nsis_and_inno_setup_install_verify_and_zero_residue_uninstall(self) -> None:
        """NSIS (x86) and Inno Setup (x64) PE payloads install, verify, and uninstall with zero residue."""
        with tempfile.TemporaryDirectory(prefix="wcos-nsis-inno-") as td:
            root = Path(td)
            state_root = root / "state"
            desktop_dir = root / "desktop"

            cases = [
                ("nsis-sample-1.0", "NSIS Sample", 0x014C, "x86", b"NullsoftInst\x00payload"),
                ("inno-sample-2.0", "Inno Setup Sample", 0x8664, "x86_64", b"Inno Setup Setup Data (6.2.0)"),
            ]
            for aid, name, machine, expected_arch, marker in cases:
                src = root / f"{aid}.exe"
                src.write_bytes(_make_minimal_pe(machine=machine, marker=marker))
                rec = app_installer.install_app(
                    app_id=aid,
                    display_name=name,
                    source_exe=src,
                    state_root=state_root,
                    desktop_dir=desktop_dir,
                )
                self.assertEqual(rec["arch"], expected_arch)
                ver = app_installer.verify_app(aid, state_root=state_root, desktop_dir=desktop_dir)
                self.assertTrue(ver["ok"], f"verify_app failed for {aid}: {ver}")

                un = app_installer.uninstall_app(app_id=aid, state_root=state_root, desktop_dir=desktop_dir)
                self.assertTrue(un["zero_residue"], f"uninstall_app left residue for {aid}: {un}")
                self._assert_zero_residue(aid, state_root, desktop_dir)

    def test_03_portable_zip_path_traversal_corrupt_archive_and_clean_lifecycle(self) -> None:
        """Portable-zip ZipSlip, symlink entries, and truncated archives are refused; clean zips install."""
        with tempfile.TemporaryDirectory(prefix="wcos-zip-res-") as td:
            root = Path(td)
            state_root = root / "state"
            desktop_dir = root / "desktop"

            # 1. ZipSlip traversal archive
            slip_zip = root / "zipslip.zip"
            with zipfile.ZipFile(slip_zip, "w") as zf:
                zf.writestr("../../evil.exe", _make_minimal_pe())
            with self.assertRaises(ValueError):
                _safe_extract_portable_zip(slip_zip, root / "extract-slip")

            # 2. Symlink entry inside zip
            sym_zip = root / "symlink.zip"
            with zipfile.ZipFile(sym_zip, "w") as zf:
                zi = zipfile.ZipInfo("app/link.exe")
                zi.create_system = 3
                zi.external_attr = (stat.S_IFLNK | 0o777) << 16
                zf.writestr(zi, "/etc/passwd")
            with self.assertRaises(ValueError):
                _safe_extract_portable_zip(sym_zip, root / "extract-sym")

            # 3. Corrupt / truncated zip archive
            corrupt_zip = root / "corrupt.zip"
            corrupt_zip.write_bytes(b"PK\x03\x04truncated-archive")
            with self.assertRaises(zipfile.BadZipFile):
                _safe_extract_portable_zip(corrupt_zip, root / "extract-corrupt")

            # 4. Clean portable zip -> extract -> install -> verify -> uninstall
            clean_zip = root / "portable-tool.zip"
            with zipfile.ZipFile(clean_zip, "w") as zf:
                zf.writestr("portable-tool/tool.exe", _make_minimal_pe(machine=0x8664))
            extracted = _safe_extract_portable_zip(clean_zip, root / "extract-clean")
            self.assertEqual(len(extracted), 1)
            rec = app_installer.install_app(
                app_id="portable-zip-tool",
                display_name="Portable Zip Tool",
                source_exe=extracted[0],
                state_root=state_root,
                desktop_dir=desktop_dir,
            )
            self.assertEqual(rec["app_id"], "portable-zip-tool")
            ver = app_installer.verify_app("portable-zip-tool", state_root=state_root, desktop_dir=desktop_dir)
            self.assertTrue(ver["ok"])
            un = app_installer.uninstall_app(
                app_id="portable-zip-tool",
                state_root=state_root,
                desktop_dir=desktop_dir,
            )
            self.assertTrue(un["zero_residue"])
            self._assert_zero_residue("portable-zip-tool", state_root, desktop_dir)

    def test_04_failed_mid_install_rolls_back_with_zero_stray_residue(self) -> None:
        """A failure after prefix, desktop shortcut, and profile creation rolls back atomically."""
        with tempfile.TemporaryDirectory(prefix="wcos-midfail-") as td:
            root = Path(td)
            state_root = root / "state"
            desktop_dir = root / "desktop"
            src = root / "midfail.exe"
            src.write_bytes(_make_minimal_pe(machine=0x8664))

            real_atomic = app_installer._atomic_write_text

            def _fail_on_metadata(target: Path, content: str, mode: int) -> None:
                if target.name == "midfail-app.json":
                    raise OSError("simulated disk-full during metadata write")
                real_atomic(target, content, mode)

            with mock.patch.object(app_installer, "_atomic_write_text", side_effect=_fail_on_metadata):
                with self.assertRaises(OSError):
                    app_installer.install_app(
                        app_id="midfail-app",
                        display_name="Midfail App",
                        source_exe=src,
                        state_root=state_root,
                        desktop_dir=desktop_dir,
                    )

            # Prefix, desktop shortcut, profile, and metadata must all be absent.
            self._assert_zero_residue("midfail-app", state_root, desktop_dir)

    def test_05_prefix_undo_snapshot_restores_registry_and_blocks_tampered_snapshot(self) -> None:
        """prefix_undo.py cleanly restores registry/prefix state and refuses tampered snapshots."""
        with tempfile.TemporaryDirectory(prefix="wcos-undo-res-") as td:
            root = Path(td)
            state_root = root / "state"
            desktop_dir = root / "desktop"
            src = root / "undoapp.exe"
            src.write_bytes(_make_minimal_pe(machine=0x8664))

            app_installer.install_app(
                app_id="undo-test-app",
                display_name="Undo Test App",
                source_exe=src,
                state_root=state_root,
                desktop_dir=desktop_dir,
            )
            prefix_dir = state_root / "prefixes" / "undo-test-app"
            sys_reg = prefix_dir / "system.reg"
            usr_reg = prefix_dir / "user.reg"
            orig_sys = "WINE REGISTRY Version 2\n[Software\\\\WCOS]\n\"State\"=\"clean\"\n"
            orig_usr = "WINE REGISTRY Version 2\n[Control Panel\\\\Desktop]\n\"LogPixels\"=dword:00000060\n"
            sys_reg.write_text(orig_sys, encoding="utf-8")
            usr_reg.write_text(orig_usr, encoding="utf-8")

            snap = prefix_undo.create_snapshot(
                "undo-test-app",
                label="pre-upgrade",
                snapshot_id="snap-clean-001",
                state_root=state_root,
            )
            self.assertEqual(snap["manifest"]["snapshot_id"], "snap-clean-001")

            # Simulate broken upgrade: corrupt registry hives + drop stray file
            sys_reg.write_text("CORRUPTED REGISTRY\n", encoding="utf-8")
            usr_reg.unlink()
            stray = prefix_dir / "drive_c" / "stray-bad-dll.dll"
            stray.write_bytes(b"bad-dll")

            # Restore snapshot -> original registry hives restored, stray file gone
            restored = prefix_undo.restore_snapshot(
                "undo-test-app",
                "snap-clean-001",
                state_root=state_root,
            )
            self.assertTrue(restored["verified"])
            self.assertEqual(sys_reg.read_text(encoding="utf-8"), orig_sys)
            self.assertEqual(usr_reg.read_text(encoding="utf-8"), orig_usr)
            self.assertFalse(stray.exists())

            # Tamper with snapshot payload on disk -> restore_snapshot must fail closed
            tampered_payload = state_root / "snapshots" / "undo-test-app" / "snap-clean-001" / "payload" / "system.reg"
            tampered_payload.write_text("TAMPERED", encoding="utf-8")
            with self.assertRaises(prefix_undo.UndoError):
                prefix_undo.restore_snapshot("undo-test-app", "snap-clean-001", state_root=state_root)
            # Live prefix stays intact after refused restore
            self.assertEqual(sys_reg.read_text(encoding="utf-8"), orig_sys)

    def test_06_hygiene_spdx_and_zero_network_imports(self) -> None:
        """Keep strict MPL-2.0 SPDX and zero network imports."""
        self_path = Path(__file__)
        src = self_path.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(src.splitlines()[:5]))
        tree = ast.parse(src, filename=str(self_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES)


if __name__ == "__main__":
    unittest.main()
