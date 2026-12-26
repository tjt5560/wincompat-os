#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root functional negative/edge-case contract test for GPU sysext & file history.

Exercises:
  - kernel/sysext/verify-gpu-sysext.py: fail-closed behavior on missing, symlinked,
    path-traversal, /proc, invalid ABI hex, missing extension-release, missing required
    kernel module, tampered module SHA-256, ABI mismatch, and malformed/duplicate-key
    manifest JSON; deterministic error output and valid staged-directory baseline.
  - kernel/systemd-image/wcos_file_history.py: fail-closed behavior on overlapping roots,
    protected system roots (/etc, /proc), symlinked roots, path-traversal restore/snapshot
    arguments, symlink restore destination escape, tampered snapshot payload SHA-256,
    corrupted/duplicate-key MANIFEST.json, and unknown snapshot IDs; plus deterministic
    snapshot -> timeline -> dry-run -> restore round-trip.
  - Zero network imports in both scripts (AST check).

Zero network, zero QEMU, zero host-state mutation, zero PYTHONPATH.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SYSEXT_SCRIPT = REPO_ROOT / "kernel/sysext/verify-gpu-sysext.py"
HISTORY_SCRIPT = REPO_ROOT / "kernel/systemd-image/wcos_file_history.py"

FORBIDDEN_NET_MODULES = frozenset({"urllib", "http", "socket", "requests", "ftplib", "smtplib"})
TEST_KVER = "7.3.9-wcos"
TEST_BRANCH = "nvidia-open"
TEST_PKG = "nvidia-open-wcos"
TEST_ABI_SHA = "a" * 64
REQUIRED_MODS = ("nvidia", "nvidia-modeset", "nvidia-drm", "nvidia-uvm")


def _clean_env() -> dict[str, str]:
    env = dict(os.environ)
    env["HOME"] = "/nonexistent"
    env.pop("PYTHONPATH", None)
    return env


def _run_py(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        env=_clean_env(),
        capture_output=True,
        text=True,
        check=False,
    )


def _make_staged_sysext(root: Path, name: str = TEST_PKG) -> Path:
    art = root / name
    ext_dir = art / "usr/lib/extension-release.d"
    mp_dir = art / "usr/lib/modprobe.d"
    mod_dir = art / f"usr/lib/modules/{TEST_KVER}/updates/wcos-gpu"
    share_dir = art / "usr/share/wcos-gpu"
    for d in (ext_dir, mp_dir, mod_dir, share_dir):
        d.mkdir(parents=True)

    ext_rel = ext_dir / f"extension-release.{name}"
    ext_rel.write_text(
        f"ID=wcos\n"
        f"ARCHITECTURE=x86-64\n"
        f"WCOS_GPU_BRANCH={TEST_BRANCH}\n"
        f"WCOS_GPU_PACKAGE={TEST_PKG}\n"
        f"WCOS_DRIVER_VERSION=580.0.0\n"
        f"WCOS_KERNEL_RELEASE={TEST_KVER}\n"
        f"WCOS_KERNEL_ABI_SHA256={TEST_ABI_SHA}\n",
        encoding="utf-8",
    )
    mp_file = mp_dir / "60-wcos-nvidia.conf"
    mp_file.write_text("blacklist nouveau\noptions nvidia_drm modeset=1\n", encoding="utf-8")

    files_sha: dict[str, str] = {}
    for mod in REQUIRED_MODS:
        mf = mod_dir / f"{mod}.ko.zst"
        payload = f"fake-module-{mod}".encode("utf-8")
        mf.write_bytes(payload)
        rel = str(mf.relative_to(art))
        files_sha[rel] = hashlib.sha256(payload).hexdigest()

    for tracked in (ext_rel, mp_file):
        rel = str(tracked.relative_to(art))
        files_sha[rel] = hashlib.sha256(tracked.read_bytes()).hexdigest()

    manifest = {
        "extension_name": name,
        "branch": TEST_BRANCH,
        "kernel_release": TEST_KVER,
        "kernel_abi_sha256": TEST_ABI_SHA,
        "files_sha256": files_sha,
    }
    (share_dir / f"{name}.manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return art


class TestGpuSysextAndFileHistoryFailClosedNegativeContract(unittest.TestCase):
    def test_zero_network_imports_in_targets(self) -> None:
        for script in (SYSEXT_SCRIPT, HISTORY_SCRIPT):
            tree = ast.parse(script.read_text(encoding="utf-8"), filename=str(script))
            found: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        if top in FORBIDDEN_NET_MODULES:
                            found.add(top)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    if top in FORBIDDEN_NET_MODULES:
                        found.add(top)
            self.assertEqual(found, set(), f"unexpected network imports in {script.name}: {sorted(found)}")

    def test_verify_gpu_sysext_fail_closed_negative_cases(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            art = _make_staged_sysext(root / "ok")

            # 1. Valid baseline passes
            ok_res = _run_py(
                SYSEXT_SCRIPT,
                "--expected-kernel-release",
                TEST_KVER,
                "--expected-branch",
                TEST_BRANCH,
                "--expected-abi-sha256",
                TEST_ABI_SHA,
                "--json",
                str(art),
            )
            self.assertEqual(ok_res.returncode, 0, ok_res.stdout + ok_res.stderr)
            self.assertEqual(json.loads(ok_res.stdout)["status"], "pass")

            # 2. Missing artifact -> exit 1; symlink, traversal, /proc, invalid ABI hex -> exit 2
            r_miss = _run_py(SYSEXT_SCRIPT, "--json", str(root / "does-not-exist"))
            self.assertEqual(r_miss.returncode, 1)
            self.assertEqual(json.loads(r_miss.stdout)["status"], "fail")

            sym = root / "sym-ext"
            sym.symlink_to(art)
            for bad_args in (
                (str(sym),),
                (str(root / ".." / root.name / "ok" / TEST_PKG),),
                ("/proc/cmdline",),
                ("--expected-abi-sha256", "not-64-hex", str(art)),
            ):
                rb = _run_py(SYSEXT_SCRIPT, *bad_args)
                self.assertEqual(rb.returncode, 2, f"expected exit 2 for {bad_args}, got {rb.returncode}")

            # 3. ABI SHA-256 mismatch -> exit 1
            r_abi = _run_py(SYSEXT_SCRIPT, "--expected-abi-sha256", "b" * 64, "--json", str(art))
            self.assertEqual(r_abi.returncode, 1)
            self.assertTrue(any("kernel_abi_sha256" in e for e in json.loads(r_abi.stdout)["errors"]))

            # 4. Tampered kernel module bytes -> deterministic exit 1 (manifest_files_sha256 mismatch)
            tamper_art = _make_staged_sysext(root / "tamper")
            (tamper_art / f"usr/lib/modules/{TEST_KVER}/updates/wcos-gpu/nvidia.ko.zst").write_bytes(b"TAMPERED")
            rt1 = _run_py(SYSEXT_SCRIPT, "--json", str(tamper_art))
            rt2 = _run_py(SYSEXT_SCRIPT, "--json", str(tamper_art))
            self.assertEqual(rt1.returncode, 1)
            self.assertEqual((rt1.returncode, rt1.stdout, rt1.stderr), (rt2.returncode, rt2.stdout, rt2.stderr))
            self.assertTrue(any("manifest_files_sha256" in e for e in json.loads(rt1.stdout)["errors"]))

            # 5. Corrupted / duplicate-key manifest JSON -> exit 1
            dup_art = _make_staged_sysext(root / "dup")
            (dup_art / f"usr/share/wcos-gpu/{TEST_PKG}.manifest.json").write_text(
                '{"extension_name": "a", "extension_name": "b"}', encoding="utf-8"
            )
            r_dup = _run_py(SYSEXT_SCRIPT, "--json", str(dup_art))
            self.assertEqual(r_dup.returncode, 1)
            self.assertTrue(any("manifest_present" in e for e in json.loads(r_dup.stdout)["errors"]))

            # 6. Missing extension-release & missing required module -> exit 1
            miss_art = _make_staged_sysext(root / "miss")
            (miss_art / f"usr/lib/extension-release.d/extension-release.{TEST_PKG}").unlink()
            (miss_art / f"usr/lib/modules/{TEST_KVER}/updates/wcos-gpu/nvidia-uvm.ko.zst").unlink()
            r_m = _run_py(SYSEXT_SCRIPT, "--json", str(miss_art))
            self.assertEqual(r_m.returncode, 1)
            errs = json.loads(r_m.stdout)["errors"]
            self.assertTrue(any("extension_release" in e for e in errs))

    def test_file_history_fail_closed_and_deterministic_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            data_root = root / "data"
            backup_root = root / "backup"
            docs = data_root / "Documents"
            docs.mkdir(parents=True)
            backup_root.mkdir()
            note = docs / "notes.txt"
            note.write_text("v1-original-content\n", encoding="utf-8")

            # 1. Valid snapshot + timeline + dry-run + restore round-trip
            snap = _run_py(
                HISTORY_SCRIPT,
                "--data-root",
                str(data_root),
                "--backup-root",
                str(backup_root),
                "--json",
                "snapshot",
                "--label",
                "initial",
            )
            self.assertEqual(snap.returncode, 0, snap.stdout + snap.stderr)
            snap_id = json.loads(snap.stdout)["snapshot_id"]

            tl = _run_py(
                HISTORY_SCRIPT,
                "--data-root",
                str(data_root),
                "--backup-root",
                str(backup_root),
                "--json",
                "timeline",
            )
            self.assertEqual(tl.returncode, 0, tl.stderr)
            self.assertTrue(any(s["snapshot_id"] == snap_id for s in json.loads(tl.stdout)["entries"]))

            note.write_text("v2-modified-content\n", encoding="utf-8")
            dry = _run_py(
                HISTORY_SCRIPT,
                "--data-root",
                str(data_root),
                "--backup-root",
                str(backup_root),
                "--json",
                "restore",
                "--snapshot",
                snap_id,
                "--path",
                "Documents/notes.txt",
                "--dry-run",
            )
            self.assertEqual(dry.returncode, 0, dry.stderr)
            self.assertEqual(note.read_text(encoding="utf-8"), "v2-modified-content\n")

            rest = _run_py(
                HISTORY_SCRIPT,
                "--data-root",
                str(data_root),
                "--backup-root",
                str(backup_root),
                "--json",
                "restore",
                "--snapshot",
                snap_id,
                "--path",
                "Documents/notes.txt",
            )
            self.assertEqual(rest.returncode, 0, rest.stderr)
            self.assertEqual(note.read_text(encoding="utf-8"), "v1-original-content\n")

            # 2. Overlapping roots, protected system roots, symlink roots -> fail closed
            sym_backup = root / "sym-backup"
            sym_backup.symlink_to(backup_root)
            for bad_roots in (
                ("--data-root", str(data_root), "--backup-root", str(data_root / "nested-backup"), "snapshot"),
                ("--data-root", "/etc", "--backup-root", str(backup_root), "snapshot"),
                ("--data-root", str(data_root), "--backup-root", "/proc", "snapshot"),
                ("--data-root", str(data_root), "--backup-root", str(sym_backup), "snapshot"),
                ("--data-root", str(root / ".." / root.name / "data"), "--backup-root", str(backup_root), "snapshot"),
            ):
                rb = _run_py(HISTORY_SCRIPT, *bad_roots)
                self.assertNotEqual(rb.returncode, 0, f"expected failure for {bad_roots}")

            # 3. Path traversal & unknown snapshot on restore -> fail closed
            for bad_restore in (
                ("--snapshot", snap_id, "--path", "../escaped.txt"),
                ("--snapshot", snap_id, "--path", "/etc/passwd"),
                ("--snapshot", "../evil", "--path", "Documents/notes.txt"),
                ("--snapshot", "9999-99-99T99-99-99Z-missing", "--path", "Documents/notes.txt"),
                ("--snapshot", snap_id, "--path", "Documents/notes.txt", "--dest", str(root / ".." / "escape.txt")),
            ):
                rr = _run_py(
                    HISTORY_SCRIPT,
                    "--data-root",
                    str(data_root),
                    "--backup-root",
                    str(backup_root),
                    "restore",
                    *bad_restore,
                )
                self.assertNotEqual(rr.returncode, 0, f"expected restore refusal for {bad_restore}")

            # 4. Symlink destination escape on restore -> refused without modifying target
            outside = root / "outside-secret.txt"
            outside.write_text("do-not-touch\n", encoding="utf-8")
            sym_dest = root / "sym-dest.txt"
            sym_dest.symlink_to(outside)
            r_sym_dest = _run_py(
                HISTORY_SCRIPT,
                "--data-root",
                str(data_root),
                "--backup-root",
                str(backup_root),
                "restore",
                "--snapshot",
                snap_id,
                "--path",
                "Documents/notes.txt",
                "--dest",
                str(sym_dest),
            )
            self.assertNotEqual(r_sym_dest.returncode, 0)
            self.assertEqual(outside.read_text(encoding="utf-8"), "do-not-touch\n")

            # 5. Tampered snapshot file payload (SHA-256 mismatch) -> refused without mutating live file
            snap_dir = backup_root / "snapshots" / snap_id
            note.write_text("live-untouched\n", encoding="utf-8")
            (snap_dir / "files" / "Documents" / "notes.txt").write_text("TAMPERED-BACKUP\n", encoding="utf-8")
            r_tamp = _run_py(
                HISTORY_SCRIPT,
                "--data-root",
                str(data_root),
                "--backup-root",
                str(backup_root),
                "restore",
                "--snapshot",
                snap_id,
                "--path",
                "Documents/notes.txt",
            )
            self.assertNotEqual(r_tamp.returncode, 0)
            self.assertEqual(note.read_text(encoding="utf-8"), "live-untouched\n")

            # 6. Corrupted / duplicate-key MANIFEST.json -> refused
            (snap_dir / "MANIFEST.json").write_text('{"schema": "a", "schema": "b"}', encoding="utf-8")
            r_bad_m = _run_py(
                HISTORY_SCRIPT,
                "--data-root",
                str(data_root),
                "--backup-root",
                str(backup_root),
                "restore",
                "--snapshot",
                snap_id,
                "--path",
                "Documents/notes.txt",
            )
            self.assertNotEqual(r_bad_m.returncode, 0)


if __name__ == "__main__":
    unittest.main()
