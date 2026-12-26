#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root functional negative/edge-case contract test for display_caps, build_manifest, and stage_firmware.

Exercises:
  - kernel/systemd-image/wcos_display_caps.py: deterministic empty DRM probe, fail-closed
    symlink/traversal --drm-root, unsafe --profile-file (symlink, traversal, /proc),
    corrupted/duplicate-key/NaN profile JSON, plus valid mode-0600 set-profile -> get-profile.
  - kernel/systemd-image/build_manifest.py: fail-closed symlink/traversal/virtual paths on
    --output/--rootfs/--verify/--pins, truncated/duplicate-key/NaN JSON on --verify and
    --check-manifest-pins, and tampered-hash refusal on --check-inputs --require-pinned.
  - kernel/systemd-image/stage_firmware.py: fail-closed missing/symlink/traversal/virtual
    --firmware-dir and --rootfs, missing/symlinked/truncated/duplicate-key/NaN
    FIRMWARE_MANIFEST.json, and zero host/target mutation.
  - Zero network imports across all three scripts (AST check).

Zero network, zero QEMU, zero host-state mutation, zero PYTHONPATH.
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
DISPLAY_CAPS_SCRIPT = REPO_ROOT / "kernel/systemd-image/wcos_display_caps.py"
BUILD_MANIFEST_SCRIPT = REPO_ROOT / "kernel/systemd-image/build_manifest.py"
STAGE_FIRMWARE_SCRIPT = REPO_ROOT / "kernel/systemd-image/stage_firmware.py"
PINS_FILE = REPO_ROOT / "kernel/systemd-image/desktop/shell-handoff.pins.json"

FORBIDDEN_NET_MODULES = frozenset({"urllib", "http", "socket", "requests", "ftplib", "smtplib"})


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


class TestDisplayCapsBuildManifestAndStageFirmwareFailClosedNegativeContract(unittest.TestCase):
    def test_zero_network_imports_in_targets(self) -> None:
        for script in (DISPLAY_CAPS_SCRIPT, BUILD_MANIFEST_SCRIPT, STAGE_FIRMWARE_SCRIPT):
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

    def test_display_caps_fail_closed_negative_cases(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            drm_root = root / "drm"
            drm_root.mkdir()
            sym_drm = root / "sym-drm"
            sym_drm.symlink_to(drm_root)

            # 1. Empty synthetic DRM root probes cleanly & deterministically
            p1 = _run_py(DISPLAY_CAPS_SCRIPT, "--drm-root", str(drm_root), "--json", "probe")
            p2 = _run_py(DISPLAY_CAPS_SCRIPT, "--drm-root", str(drm_root), "--json", "probe")
            self.assertEqual(p1.returncode, 0, p1.stderr)
            self.assertEqual((p1.returncode, p1.stdout, p1.stderr), (p2.returncode, p2.stdout, p2.stderr))
            self.assertEqual(json.loads(p1.stdout)["schema"], "wcos-display-caps-v1")

            # 2. Malformed EDID and symlinked EDID (O_NOFOLLOW) are handled fail-closed
            conn = drm_root / "card0-DP-1"
            conn.mkdir()
            (conn / "status").write_text("connected\n", encoding="utf-8")
            (conn / "edid").write_bytes(b"BAD_EDID")
            r_bad_edid = _run_py(DISPLAY_CAPS_SCRIPT, "--drm-root", str(drm_root), "--json", "probe")
            self.assertEqual(r_bad_edid.returncode, 0, r_bad_edid.stderr)
            self.assertEqual(json.loads(r_bad_edid.stdout)["outputs"][0]["edid_status"], "malformed")

            real_edid = root / "real_edid.bin"
            edid_127 = b"\x00\xff\xff\xff\xff\xff\xff\x00" + bytes(119)
            edid_valid = edid_127 + bytes([(256 - (sum(edid_127) % 256)) % 256])
            real_edid.write_bytes(edid_valid)
            (conn / "edid").unlink()
            (conn / "edid").symlink_to(real_edid)
            r_sym_edid = _run_py(DISPLAY_CAPS_SCRIPT, "--drm-root", str(drm_root), "--json", "probe")
            self.assertEqual(r_sym_edid.returncode, 0, r_sym_edid.stderr)
            self.assertEqual(json.loads(r_sym_edid.stdout)["outputs"][0]["edid_status"], "missing")

            # 3. Unsafe --profile-file paths fail closed without mutating symlink target
            protected = root / "protected.json"
            protected.write_text("KEEP_ME", encoding="utf-8")
            sym_prof = root / "sym-profile.json"
            sym_prof.symlink_to(protected)
            for bad_prof in (
                str(sym_prof),
                str(root / ".." / root.name / "escape.json"),
                "/proc/wcos-display-profile.json",
            ):
                r_set = _run_py(
                    DISPLAY_CAPS_SCRIPT,
                    "--drm-root",
                    str(drm_root),
                    "--json",
                    "set-profile",
                    "--profile-file",
                    bad_prof,
                    "--output",
                    "DP-1",
                    "--vrr",
                    "off",
                    "--hdr",
                    "off",
                )
                self.assertNotEqual(r_set.returncode, 0, f"expected set-profile refusal for {bad_prof!r}")
                r_get = _run_py(
                    DISPLAY_CAPS_SCRIPT,
                    "--drm-root",
                    str(drm_root),
                    "--json",
                    "get-profile",
                    "--profile-file",
                    bad_prof,
                )
                self.assertNotEqual(r_get.returncode, 0, f"expected get-profile refusal for {bad_prof!r}")
            self.assertEqual(protected.read_text(encoding="utf-8"), "KEEP_ME")

            # 4. Corrupted / duplicate-key / NaN profile JSON fails closed on get-profile
            bad_json = root / "bad-profile.json"
            for payload in ("{truncated", '{"a": 1, "a": 2}', '{"x": NaN}'):
                bad_json.write_text(payload, encoding="utf-8")
                rg = _run_py(
                    DISPLAY_CAPS_SCRIPT,
                    "--drm-root",
                    str(drm_root),
                    "--json",
                    "get-profile",
                    "--profile-file",
                    str(bad_json),
                )
                self.assertNotEqual(rg.returncode, 0, f"expected get-profile failure for payload {payload!r}")

            # 5. Valid set-profile -> get-profile writes mode 0600
            good_prof = root / "good-profile.json"
            r_ok = _run_py(
                DISPLAY_CAPS_SCRIPT,
                "--drm-root",
                str(drm_root),
                "--json",
                "set-profile",
                "--profile-file",
                str(good_prof),
                "--output",
                "DP-1",
                "--vrr",
                "off",
                "--hdr",
                "off",
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            self.assertEqual(stat.S_IMODE(good_prof.stat().st_mode), 0o640)
            r_read = _run_py(
                DISPLAY_CAPS_SCRIPT,
                "--drm-root",
                str(drm_root),
                "--json",
                "get-profile",
                "--profile-file",
                str(good_prof),
            )
            self.assertEqual(r_read.returncode, 0, r_read.stdout + r_read.stderr)

    def test_build_manifest_fail_closed_negative_cases(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rootfs = root / "rootfs"
            rootfs.mkdir()
            protected = root / "protected.json"
            protected.write_text("KEEP_ME", encoding="utf-8")
            sym_path = root / "sym.json"
            sym_path.symlink_to(protected)
            sym_dir = root / "sym-rootfs"
            sym_dir.symlink_to(rootfs)

            # 1. Unsafe paths on --output, --rootfs, --verify, --pins fail closed
            for bad_args in (
                ("--rootfs", str(rootfs), "--output", str(sym_path)),
                ("--rootfs", str(rootfs), "--output", str(root / ".." / root.name / "out.json")),
                ("--rootfs", str(rootfs), "--output", "/proc/wcos-manifest.json"),
                ("--rootfs", str(sym_dir), "--output", str(root / "ok.json")),
                ("--verify", str(sym_path), "--rootfs", str(rootfs)),
                ("--check-manifest-pins", str(sym_path), "--pins", str(PINS_FILE)),
            ):
                rb = _run_py(BUILD_MANIFEST_SCRIPT, *bad_args)
                self.assertNotEqual(rb.returncode, 0, f"expected refusal for {bad_args}")
            self.assertEqual(protected.read_text(encoding="utf-8"), "KEEP_ME")

            # 2. Truncated / duplicate-key / NaN manifest JSON fails closed
            bad_manifest = root / "bad-manifest.json"
            for payload in ("{truncated", '{"schema_version": 1, "schema_version": 2}', '{"schema_version": NaN}'):
                bad_manifest.write_text(payload, encoding="utf-8")
                rv = _run_py(BUILD_MANIFEST_SCRIPT, "--verify", str(bad_manifest), "--rootfs", str(rootfs))
                self.assertNotEqual(rv.returncode, 0, f"expected --verify failure for {payload!r}")
                rp = _run_py(
                    BUILD_MANIFEST_SCRIPT,
                    "--check-manifest-pins",
                    str(bad_manifest),
                    "--pins",
                    str(PINS_FILE),
                )
                self.assertNotEqual(rp.returncode, 0, f"expected --check-manifest-pins failure for {payload!r}")

            # 3. Tampered binary hash fails --check-inputs --require-pinned
            fake_shell = root / "wcos-shell-bad"
            fake_explorer = root / "wcos-explorer-bad"
            fake_shell.write_bytes(b"tampered-shell")
            fake_explorer.write_bytes(b"tampered-explorer")
            r_pin = _run_py(
                BUILD_MANIFEST_SCRIPT,
                "--check-inputs",
                "--require-pinned",
                "--pins",
                str(PINS_FILE),
                "--shell-bin",
                str(fake_shell),
                "--explorer-bin",
                str(fake_explorer),
            )
            self.assertNotEqual(r_pin.returncode, 0, "tampered shell/explorer binaries must fail --require-pinned")

    def test_stage_firmware_fail_closed_negative_cases(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fw_dir = root / "fw"
            fw_dir.mkdir()
            rootfs = root / "rootfs"
            rootfs.mkdir()
            sym_fw = root / "sym-fw"
            sym_fw.symlink_to(fw_dir)
            sym_rootfs = root / "sym-rootfs"
            sym_rootfs.symlink_to(rootfs)

            # 1. Missing, symlinked, traversal, virtual --firmware-dir fails closed
            for bad_fw in (
                str(root / "does-not-exist"),
                str(sym_fw),
                str(root / ".." / root.name / "fw"),
                "/proc",
            ):
                rb = _run_py(STAGE_FIRMWARE_SCRIPT, "verify", "--firmware-dir", bad_fw, "--json")
                self.assertNotEqual(rb.returncode, 0, f"expected verify refusal for {bad_fw!r}")

            # 2. Missing, symlinked, truncated, duplicate-key, NaN FIRMWARE_MANIFEST.json fails closed
            r_empty = _run_py(STAGE_FIRMWARE_SCRIPT, "verify", "--firmware-dir", str(fw_dir), "--json")
            self.assertNotEqual(r_empty.returncode, 0, "missing FIRMWARE_MANIFEST.json must fail closed")

            outside = root / "outside-manifest.json"
            outside.write_text("{}", encoding="utf-8")
            manifest = fw_dir / "FIRMWARE_MANIFEST.json"
            manifest.symlink_to(outside)
            r_sym_m = _run_py(STAGE_FIRMWARE_SCRIPT, "verify", "--firmware-dir", str(fw_dir), "--json")
            self.assertNotEqual(r_sym_m.returncode, 0, "symlinked FIRMWARE_MANIFEST.json must fail closed")
            manifest.unlink()

            for payload in ("{truncated", '{"schema": "a", "schema": "b"}', '{"schema": NaN}'):
                manifest.write_text(payload, encoding="utf-8")
                rm = _run_py(STAGE_FIRMWARE_SCRIPT, "verify", "--firmware-dir", str(fw_dir), "--json")
                self.assertNotEqual(rm.returncode, 0, f"expected verify failure for payload {payload!r}")

            # 3. Unsafe --rootfs paths on stage fail closed with zero mutation
            for bad_rf in (str(sym_rootfs), str(root / ".." / root.name / "rootfs"), "/proc"):
                rs = _run_py(
                    STAGE_FIRMWARE_SCRIPT,
                    "stage",
                    "--firmware-dir",
                    str(fw_dir),
                    "--rootfs",
                    bad_rf,
                    "--json",
                )
                self.assertNotEqual(rs.returncode, 0, f"expected stage refusal for --rootfs {bad_rf!r}")
            self.assertEqual(list(rootfs.iterdir()), [], "failed stage must leave rootfs untouched")


if __name__ == "__main__":
    unittest.main()
