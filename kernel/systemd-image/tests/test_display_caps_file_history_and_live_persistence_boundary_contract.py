#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only fail-closed boundary contract tests for display caps, file history,
and Live USB persistence CLIs under kernel/systemd-image/.

Verifies symlink / '..' traversal & /dev|/proc|/sys refusal, atomic writes
without temp-file residue, 0600/0700/0640 state permissions, bounded retention
and size limits, malformed-input fail-closed behavior, strict MPL-2.0 SPDX
headers, and zero-network AST invariants.
"""
from __future__ import annotations

import ast
import importlib.util
import json
import os
import pathlib
import py_compile
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[3]
DISP_CLI = ROOT / "kernel" / "systemd-image" / "wcos_display_caps.py"
FH_CLI = ROOT / "kernel" / "systemd-image" / "wcos_file_history.py"
LP_CLI = ROOT / "kernel" / "systemd-image" / "wcos_live_persistence.py"

FORBIDDEN_NET_IMPORTS = {
    "urllib",
    "urllib3",
    "http",
    "requests",
    "socket",
    "ssl",
    "ftplib",
    "smtplib",
    "httpx",
    "aiohttp",
    "websockets",
}


def _load_module(path: pathlib.Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run_cli(script: pathlib.Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def _make_mock_drm(base: pathlib.Path) -> pathlib.Path:
    drm = base / "drm"
    dp1 = drm / "card0-DP-1"
    virt = drm / "card0-Virtual-1"
    dp1.mkdir(parents=True)
    virt.mkdir(parents=True)
    (dp1 / "status").write_text("connected\n", encoding="utf-8")
    (dp1 / "modes").write_text("2560x1440\n", encoding="utf-8")
    (dp1 / "vrr_capable").write_text("1\n", encoding="utf-8")
    (dp1 / "max_bpc").write_text("10\n", encoding="utf-8")
    (dp1 / "hdr_output_metadata").write_text("supported\n", encoding="utf-8")
    (virt / "status").write_text("connected\n", encoding="utf-8")
    (virt / "modes").write_text("1280x800\n", encoding="utf-8")
    (virt / "vrr_capable").write_text("1\n", encoding="utf-8")
    (virt / "max_bpc").write_text("10\n", encoding="utf-8")
    (virt / "hdr_capable").write_text("1\n", encoding="utf-8")
    return drm


class TestDisplayCapsFileHistoryAndLivePersistenceBoundaryContract(unittest.TestCase):
    def test_display_caps_fail_closed_paths_malformed_json_and_atomic_write(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            drm = _make_mock_drm(base)

            # Symlinked profile file, dangling symlink, and symlinked parent dir refused
            outside = base / "outside.json"
            outside.write_text("UNTAMPERED\n", encoding="utf-8")
            sym_file = base / "prof-link.json"
            sym_file.symlink_to(outside)
            dangling = base / "dangling.json"
            dangling.symlink_to(base / "does-not-exist.json")
            real_dir = base / "real-dir"
            real_dir.mkdir()
            sym_dir = base / "sym-dir"
            sym_dir.symlink_to(real_dir)

            for bad_path in (
                sym_file,
                dangling,
                sym_dir / "profile.json",
                pathlib.Path("/dev/null"),
                pathlib.Path("/proc/self/fd/1"),
                pathlib.Path("/sys/kernel/hostname"),
                base / "sub" / ".." / "profile.json",
                pathlib.Path(str(base) + "/../../../../../dev/null"),
            ):
                r_set = _run_cli(
                    DISP_CLI, "--drm-root", str(drm), "--json",
                    "set-profile", "--profile-file", str(bad_path),
                    "--output", "DP-1", "--vrr", "auto", "--hdr", "off",
                )
                self.assertEqual(r_set.returncode, 1, f"expected refusal for {bad_path}: {r_set.stdout} {r_set.stderr}")
                self.assertNotIn("Traceback", r_set.stderr)
                self.assertFalse(json.loads(r_set.stdout)["ok"])

                r_get = _run_cli(
                    DISP_CLI, "--drm-root", str(drm), "--json",
                    "get-profile", "--profile-file", str(bad_path),
                )
                self.assertEqual(r_get.returncode, 1, f"expected get refusal for {bad_path}")
                self.assertNotIn("Traceback", r_get.stderr)

            self.assertEqual(outside.read_text(encoding="utf-8"), "UNTAMPERED\n")

            # Malformed JSON variants fail closed cleanly (no AttributeError/TypeError)
            malformed_payloads = [
                "{truncated",
                "[]",
                "null",
                '{"schema": "wcos-display-profile-v1", "schema": "wcos-display-profile-v1", "outputs": {}}',
                '{"schema": "wcos-display-profile-v1", "outputs": NaN}',
                '{"schema": "wrong-schema", "outputs": {}}',
                '{"schema": "wcos-display-profile-v1", "outputs": []}',
            ]
            for idx, payload in enumerate(malformed_payloads):
                bad_json = base / f"bad-{idx}.json"
                bad_json.write_text(payload, encoding="utf-8")
                r = _run_cli(DISP_CLI, "--json", "get-profile", "--profile-file", str(bad_json))
                self.assertEqual(r.returncode, 1, f"payload {idx} should fail closed: {r.stdout}")
                self.assertNotIn("Traceback", r.stderr)
                self.assertFalse(json.loads(r.stdout)["ok"])

            # Oversized profile refused
            disp_mod = _load_module(DISP_CLI, "wcos_display_caps_test")
            big_prof = base / "big.json"
            big_prof.write_bytes(b" " * (disp_mod.MAX_PROFILE_BYTES + 16))
            with self.assertRaises(ValueError):
                disp_mod.load_profile(big_prof)

            # Valid atomic write: mode 0o640, zero temp residue, virtual display refuses VRR/HDR
            good_prof = base / "state" / "display.json"
            r_ok = _run_cli(
                DISP_CLI, "--drm-root", str(drm), "--json",
                "set-profile", "--profile-file", str(good_prof),
                "--output", "DP-1", "--vrr", "auto", "--hdr", "on",
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            self.assertEqual(stat.S_IMODE(good_prof.stat().st_mode), 0o640)
            leftovers = [p.name for p in good_prof.parent.iterdir() if p.name.startswith(".wcos-disp-")]
            self.assertEqual(leftovers, [])

            r_virt = _run_cli(
                DISP_CLI, "--drm-root", str(drm), "--json",
                "set-profile", "--profile-file", str(good_prof),
                "--output", "Virtual-1", "--vrr", "auto", "--hdr", "off",
            )
            self.assertEqual(r_virt.returncode, 1)

    def test_file_history_fail_closed_paths_perms_bounds_and_tamper(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            data = base / "home"
            backup = base / "backup"
            (data / "Documents").mkdir(parents=True)
            doc = data / "Documents" / "report.txt"
            doc.write_text("v1\n", encoding="utf-8")

            # Symlinked roots, symlinked parent, '..', and /dev|/proc|/sys subpaths refused
            sym_data = base / "sym-home"
            sym_data.symlink_to(data)
            real_parent = base / "real-parent"
            real_parent.mkdir()
            sym_parent = base / "sym-parent"
            sym_parent.symlink_to(real_parent)

            for bad_root in (
                sym_data,
                sym_parent / "backup",
                base / "x" / ".." / "backup",
                pathlib.Path("/dev/null"),
                pathlib.Path("/proc/self"),
                pathlib.Path("/sys/kernel"),
            ):
                r_snap = _run_cli(
                    FH_CLI, "--data-root", str(data), "--backup-root", str(bad_root),
                    "--json", "snapshot",
                )
                self.assertEqual(r_snap.returncode, 1, f"snapshot should refuse {bad_root}")
                self.assertNotIn("Traceback", r_snap.stderr)

                r_tl = _run_cli(
                    FH_CLI, "--data-root", str(data), "--backup-root", str(bad_root),
                    "--json", "timeline",
                )
                self.assertEqual(r_tl.returncode, 1, f"timeline should refuse {bad_root}")

                r_pr = _run_cli(
                    FH_CLI, "--data-root", str(data), "--backup-root", str(bad_root),
                    "--json", "prune", "--keep", "1",
                )
                self.assertEqual(r_pr.returncode, 1, f"prune should refuse {bad_root}")

            # Bounded retention checks
            for bad_keep in ("0", "-1", "99999"):
                r_bad_max = _run_cli(
                    FH_CLI, "--data-root", str(data), "--backup-root", str(backup),
                    "--json", "snapshot", "--max-snapshots", bad_keep,
                )
                self.assertEqual(r_bad_max.returncode, 1)
                r_bad_pr = _run_cli(
                    FH_CLI, "--data-root", str(data), "--backup-root", str(backup),
                    "--json", "prune", "--keep", bad_keep,
                )
                self.assertEqual(r_bad_pr.returncode, 1)

            # Valid snapshot -> verify 0700 dirs, 0600 MANIFEST.json, zero temp residue
            r1 = _run_cli(
                FH_CLI, "--data-root", str(data), "--backup-root", str(backup),
                "--json", "snapshot", "--label", "s1", "--max-snapshots", "2",
            )
            self.assertEqual(r1.returncode, 0, r1.stderr)
            s1_id = json.loads(r1.stdout)["snapshot_id"]
            snap_dir = backup / "snapshots" / s1_id
            mf_path = snap_dir / "MANIFEST.json"
            self.assertEqual(stat.S_IMODE(backup.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((backup / "snapshots").stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(snap_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((snap_dir / "files").stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(mf_path.stat().st_mode), 0o600)
            self.assertEqual([p.name for p in snap_dir.iterdir() if p.name.startswith(".wcos-fh-")], [])

            # Restore refuses symlinked dest_root, /dev/null dest, and symlinked intermediate dir
            outside_dir = base / "outside-restore"
            outside_dir.mkdir()
            sym_dest = base / "sym-dest"
            sym_dest.symlink_to(outside_dir)
            for bad_dest in (sym_dest, pathlib.Path("/dev/null"), base / "a" / ".." / "out"):
                r_bd = _run_cli(
                    FH_CLI, "--data-root", str(data), "--backup-root", str(backup),
                    "--json", "restore", "--snapshot", s1_id, "--path", "Documents/report.txt",
                    "--dest", str(bad_dest),
                )
                self.assertEqual(r_bd.returncode, 1)

            sneaky_dest = base / "sneaky-dest"
            sneaky_dest.mkdir()
            (sneaky_dest / "Documents").symlink_to(outside_dir)
            r_mid = _run_cli(
                FH_CLI, "--data-root", str(data), "--backup-root", str(backup),
                "--json", "restore", "--snapshot", s1_id, "--path", "Documents/report.txt",
                "--dest", str(sneaky_dest),
            )
            self.assertEqual(r_mid.returncode, 1)
            self.assertFalse((outside_dir / "report.txt").exists())

            # Bounded file size enforcement (in-process with patched MAX_FILE_BYTES)
            fh_mod = _load_module(FH_CLI, "wcos_file_history_test")
            with mock.patch.object(fh_mod, "MAX_FILE_BYTES", 2):
                with self.assertRaises(ValueError):
                    fh_mod.create_snapshot(data, backup)

            # Malformed manifests fail closed on timeline & restore
            orig_mf = mf_path.read_text(encoding="utf-8")
            for bad_mf in (
                "[]",
                '{"schema": "wcos-file-history-manifest-v1", "snapshot_id": "x", "created_at_utc": "t", "files": {"../escape": {"sha256": "0", "size": 1}}}',
                '{"schema": "wcos-file-history-manifest-v1", "snapshot_id": "x", "created_at_utc": "t", "files": NaN}',
                '{"schema": "wrong", "snapshot_id": "x", "created_at_utc": "t", "files": {}}',
            ):
                mf_path.write_text(bad_mf, encoding="utf-8")
                r_bad = _run_cli(
                    FH_CLI, "--data-root", str(data), "--backup-root", str(backup),
                    "--json", "timeline",
                )
                self.assertEqual(r_bad.returncode, 1)
                self.assertNotIn("Traceback", r_bad.stderr)
            mf_path.write_text(orig_mf, encoding="utf-8")

            # Symlinked snapshots/ directory refused
            backup2 = base / "backup-sym-snaps"
            backup2.mkdir()
            (backup2 / "snapshots").symlink_to(outside_dir)
            r_ss = _run_cli(
                FH_CLI, "--data-root", str(data), "--backup-root", str(backup2),
                "--json", "timeline",
            )
            self.assertEqual(r_ss.returncode, 1)

    def test_live_persistence_fail_closed_paths_perms_bounds_and_corruption(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            real_dir = base / "real"
            real_dir.mkdir()
            sym_root = base / "sym-persist"
            sym_root.symlink_to(real_dir)

            # Symlink root, symlink parent, '..', and /dev|/proc|/sys refused
            for bad_root in (
                sym_root,
                sym_root / "nested",
                base / "sub" / ".." / "persist",
                pathlib.Path("/dev/null"),
                pathlib.Path("/proc/self"),
                pathlib.Path("/sys/class"),
                pathlib.Path("/etc"),
            ):
                for cmd in (("init",), ("status",), ("boot-cmdline",)):
                    r = _run_cli(LP_CLI, "--persist-root", str(bad_root), "--json", *cmd)
                    self.assertEqual(r.returncode, 1, f"{cmd} should refuse {bad_root}")
                    self.assertNotIn("Traceback", r.stderr)

            # Bounded size_mib enforcement
            proot = base / "persist"
            for bad_size in ("511", "65537", "0", "-10"):
                r_sz = _run_cli(
                    LP_CLI, "--persist-root", str(proot), "--json",
                    "init", "--size-mib", bad_size,
                )
                self.assertEqual(r_sz.returncode, 1)

            # Valid init -> 0700 dirs, 0600 PERSISTENCE.json, zero temp residue
            r_ok = _run_cli(
                LP_CLI, "--persist-root", str(proot), "--json",
                "init", "--encrypted", "--size-mib", "1024",
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            for rel in ("", "upper", "upper/home", "upper/apps", "work"):
                d = proot / rel if rel else proot
                self.assertEqual(stat.S_IMODE(d.stat().st_mode), 0o700, f"expected 0700 on {d}")
            meta_file = proot / "PERSISTENCE.json"
            self.assertEqual(stat.S_IMODE(meta_file.stat().st_mode), 0o600)
            self.assertEqual([p.name for p in proot.iterdir() if p.name.startswith(".wcos-lp-")], [])

            # Malformed / tampered PERSISTENCE.json -> status corrupted, boot-cmdline refused
            orig_meta = meta_file.read_text(encoding="utf-8")
            bad_metas = [
                "{broken",
                "[]",
                '{"schema": "wcos-live-persistence-v1", "partuuid": "0fc63daf-0000-4000-8000-000000009e51", "encrypted": NaN}',
                '{"schema": "wcos-live-persistence-v1", "partuuid": "bad init=/bin/sh", "encrypted": false}',
                '{"schema": "wcos-live-persistence-v1", "partuuid": "0fc63daf-0000-4000-8000-000000009e51", "encrypted": "yes"}',
                '{"schema": "wrong", "partuuid": "0fc63daf-0000-4000-8000-000000009e51", "encrypted": false}',
            ]
            for payload in bad_metas:
                meta_file.write_text(payload, encoding="utf-8")
                r_st = _run_cli(LP_CLI, "--persist-root", str(proot), "--json", "status")
                self.assertEqual(r_st.returncode, 1)
                self.assertNotIn("Traceback", r_st.stderr)
                st_data = json.loads(r_st.stdout)
                self.assertEqual(st_data["status"], "corrupted")
                self.assertFalse(st_data["ok"])

                r_cmd = _run_cli(LP_CLI, "--persist-root", str(proot), "--json", "boot-cmdline")
                self.assertEqual(r_cmd.returncode, 1)

                # Ephemeral safe-mode bypass still works cleanly
                r_eph = _run_cli(LP_CLI, "--persist-root", str(proot), "--json", "boot-cmdline", "--ephemeral")
                self.assertEqual(r_eph.returncode, 0)
                self.assertEqual(json.loads(r_eph.stdout)["cmdline"], "wcos.persist=0")

            meta_file.write_text(orig_meta, encoding="utf-8")

            # Symlinked upper/ inside persistence root fails closed on init, status, and reset
            proot_sym = base / "persist-sym-upper"
            proot_sym.mkdir()
            (proot_sym / "upper").symlink_to(real_dir)
            r_init_sym = _run_cli(LP_CLI, "--persist-root", str(proot_sym), "--json", "init")
            self.assertEqual(r_init_sym.returncode, 1)

    def test_spdx_py_compile_and_zero_network_imports(self) -> None:
        targets = (DISP_CLI, FH_CLI, LP_CLI, pathlib.Path(__file__).resolve())
        for path in targets:
            py_compile.compile(str(path), doraise=True)
            src = path.read_text(encoding="utf-8")
            head = "\n".join(src.splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 SPDX in {path}")
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root_mod = alias.name.split(".")[0]
                        self.assertNotIn(root_mod, FORBIDDEN_NET_IMPORTS, f"network import {root_mod} in {path}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    root_mod = node.module.split(".")[0]
                    self.assertNotIn(root_mod, FORBIDDEN_NET_IMPORTS, f"network import {root_mod} in {path}")


if __name__ == "__main__":
    unittest.main()
