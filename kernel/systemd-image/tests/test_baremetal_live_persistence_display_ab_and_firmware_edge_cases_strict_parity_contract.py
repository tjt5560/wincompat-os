#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict-parity contract for bare-metal Live USB edge cases across:
- kernel/systemd-image/wcos_live_persistence.py
- kernel/systemd-image/wcos_display_caps.py
- kernel/systemd-image/wcos_ab_rollback.py
- kernel/systemd-image/stage_firmware.py

Covers read-only/FAT32/exFAT persistence fallback without traceback, missing or
malformed DRM EDID/mode nodes on multi-GPU/headless hosts, FAT32 ESP & read-only
rollback safety, missing firmware blobs / non-writable staging destinations
leaving zero partial files, and zero-PII error redaction.

Offline, zero network, zero QEMU.
"""
from __future__ import annotations

import ast
import errno
import hashlib
import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
SYSIMG_DIR = REPO_ROOT / "kernel" / "systemd-image"

PERSIST_PY = SYSIMG_DIR / "wcos_live_persistence.py"
DISPLAY_PY = SYSIMG_DIR / "wcos_display_caps.py"
AB_PY = SYSIMG_DIR / "wcos_ab_rollback.py"
FW_PY = SYSIMG_DIR / "stage_firmware.py"

FORBIDDEN_NET_IMPORTS = {"socket", "urllib", "http", "requests", "ftplib", "smtplib", "aiohttp", "httpx"}


def _load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _make_valid_edid() -> bytes:
    buf = bytearray(128)
    buf[0:8] = b"\x00\xff\xff\xff\xff\xff\xff\x00"
    buf[18] = 1  # EDID 1.4
    buf[19] = 4
    buf[127] = (256 - (sum(buf[:127]) % 256)) % 256
    return bytes(buf)


def _make_valid_firmware_bundle(fw_dir: pathlib.Path) -> None:
    (fw_dir / "lib" / "firmware").mkdir(parents=True, exist_ok=True)
    (fw_dir / "WHENCE").write_text("Driver: test\nLicence: Redistributable\n", encoding="utf-8")
    (fw_dir / "LICENCE.test").write_text("Redistributable firmware license\n", encoding="utf-8")
    cats = {}
    for cat, rel in (
        ("gpu", "gpu/test_gpu.bin.zst"),
        ("wifi", "wifi/test_wifi.bin.zst"),
        ("bluetooth", "bt/test_bt.bin.zst"),
        ("sof_audio", "sof/test_sof.bin.zst"),
    ):
        blob = fw_dir / "lib" / "firmware" / rel
        blob.parent.mkdir(parents=True, exist_ok=True)
        payload = f"zst-payload-{cat}".encode("utf-8")
        blob.write_bytes(payload)
        cats[cat] = [
            {
                "path": rel,
                "sha256": hashlib.sha256(payload).hexdigest(),
                "redistributable": True,
                "license_file": "LICENCE.test",
            }
        ]
    manifest = {
        "schema": "wcos-firmware-bundle-v1",
        "offline_only": True,
        "telemetry_enabled": False,
        "upstream_tag": "20261225-test",
        "whence_file": "WHENCE",
        "categories": cats,
    }
    (fw_dir / "FIRMWARE_MANIFEST.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")


def _make_ab_esp(esp_dir: pathlib.Path) -> None:
    entries = esp_dir / "loader" / "entries"
    entries.mkdir(parents=True, exist_ok=True)
    (esp_dir / "EFI" / "wcos").mkdir(parents=True, exist_ok=True)
    (esp_dir / "EFI" / "wcos" / "vmlinuz-a").write_bytes(b"kernel-a")
    (esp_dir / "EFI" / "wcos" / "vmlinuz-b").write_bytes(b"kernel-b")
    (esp_dir / "loader" / "loader.conf").write_text("default wcos-b.conf\neditor no\n", encoding="utf-8")
    (entries / "wcos-a.conf").write_text(
        "title WCOS Slot A\nversion 10\nlinux /EFI/wcos/vmlinuz-a\n"
        "options root=PARTUUID=4f68bce3-0000-4000-8000-0000000000a1 ro\n",
        encoding="utf-8",
    )
    (entries / "wcos-b.conf").write_text(
        "title WCOS Slot B\nversion 11\nlinux /EFI/wcos/vmlinuz-b\n"
        "options root=PARTUUID=4f68bce3-0000-4000-8000-0000000000b2 ro\n",
        encoding="utf-8",
    )


class BaremetalLivePersistenceDisplayAbFirmwareContractTests(unittest.TestCase):
    def test_spdx_and_zero_network_ast_hygiene(self) -> None:
        targets = [PERSIST_PY, DISPLAY_PY, AB_PY, FW_PY, pathlib.Path(__file__).resolve()]
        for path in targets:
            text = path.read_text(encoding="utf-8")
            head = "\n".join(text.splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 SPDX in {path}")
            tree = ast.parse(text, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        self.assertNotIn(root, FORBIDDEN_NET_IMPORTS, f"forbidden import {root} in {path}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    root = node.module.split(".")[0]
                    self.assertNotIn(root, FORBIDDEN_NET_IMPORTS, f"forbidden import {root} in {path}")

    def test_live_persistence_readonly_fat32_and_corrupt_edges(self) -> None:
        mod = _load_module("wcos_live_persistence_bm_test", PERSIST_PY)

        # FAT32/exFAT EOPNOTSUPP/EPERM on chmod/fchmod is tolerated; EROFS is still raised.
        with mock.patch("os.chmod", side_effect=OSError(errno.EOPNOTSUPP, "not supported")):
            mod._best_effort_chmod(pathlib.Path("/tmp/fake"), 0o700)
        with mock.patch("os.fchmod", side_effect=OSError(errno.EPERM, "not permitted")):
            mod._best_effort_chmod(3, 0o600)
        with mock.patch("os.chmod", side_effect=OSError(errno.EROFS, "read-only")):
            with self.assertRaises(OSError):
                mod._best_effort_chmod(pathlib.Path("/tmp/fake"), 0o700)

        # PII redaction on /home, /run/media, /media paths.
        redacted = mod._redact_user_path("cannot write /run/media/alice_demo/WCOS/PERSISTENCE.json")
        self.assertNotIn("alice_demo", redacted)
        self.assertIn("/run/media/[REDACTED]/", redacted)

        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            ro_parent = base / "ro_usb"
            ro_parent.mkdir(mode=0o755)
            persist_dir = ro_parent / "persist"
            os.chmod(ro_parent, 0o555)
            try:
                # CLI init against non-writable parent fails closed with JSON ephemeral fallback, no traceback.
                cp = subprocess.run(
                    [sys.executable, str(PERSIST_PY), "--persist-root", str(persist_dir), "--json", "init"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(cp.returncode, 1)
                self.assertNotIn("Traceback", cp.stderr)
                payload = json.loads(cp.stdout)
                self.assertFalse(payload["ok"])
                self.assertEqual(payload["fallback"], "ephemeral")
                self.assertEqual(payload["cmdline"], "wcos.persist=0")

                # Ephemeral boot-cmdline still succeeds cleanly on read-only root.
                cp_eph = subprocess.run(
                    [sys.executable, str(PERSIST_PY), "--persist-root", str(persist_dir), "--json", "boot-cmdline", "--ephemeral"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(cp_eph.returncode, 0)
                self.assertEqual(json.loads(cp_eph.stdout)["cmdline"], "wcos.persist=0")
            finally:
                os.chmod(ro_parent, 0o755)

            # Corrupt non-UTF-8 PERSISTENCE.json yields clean status=corrupted, zero traceback.
            corrupt_root = base / "corrupt"
            corrupt_root.mkdir()
            (corrupt_root / "PERSISTENCE.json").write_bytes(b"\xff\xfe\x00\x80{bad")
            st = mod.get_status(corrupt_root)
            self.assertFalse(st["ok"])
            self.assertEqual(st["status"], "corrupted")

            # Mocked ST_RDONLY mount refuses init cleanly with ephemeral hint.
            fake_vfs = mock.Mock(f_flag=getattr(os, "ST_RDONLY", 1))
            with mock.patch("os.statvfs", return_value=fake_vfs):
                with self.assertRaisesRegex(ValueError, "read-only filesystem"):
                    mod.init_persistence(base / "st_ro_persist")

    def test_display_caps_multigpu_edid_malformed_modes_headless_and_readonly(self) -> None:
        mod = _load_module("wcos_display_caps_bm_test", DISPLAY_PY)

        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            drm = base / "drm"
            drm.mkdir()

            # card10-DP-1 (valid EDID + VRR), card2-DP-1 (malformed EDID + garbage modes + bad max_bpc), card0-eDP-1 (missing EDID).
            c10 = drm / "card10-DP-1"
            c10.mkdir()
            (c10 / "status").write_text("connected\n", encoding="utf-8")
            (c10 / "modes").write_text("2560x1440@144\n1920x1080\n", encoding="utf-8")
            (c10 / "vrr_capable").write_text("1\n", encoding="utf-8")
            (c10 / "max_bpc").write_text("10\n", encoding="utf-8")
            (c10 / "hdr_output_metadata").write_text("present\n", encoding="utf-8")
            (c10 / "edid").write_bytes(_make_valid_edid())

            c2 = drm / "card2-DP-1"
            c2.mkdir()
            (c2 / "status").write_text("connected\n", encoding="utf-8")
            (c2 / "modes").write_text("garbage-mode\n\x07notamode\n", encoding="utf-8")
            (c2 / "vrr_capable").write_text("0\n", encoding="utf-8")
            (c2 / "max_bpc").write_text("-1\n", encoding="utf-8")
            (c2 / "edid").write_bytes(b"\x00\x01\x02truncated")

            c0 = drm / "card0-eDP-1"
            c0.mkdir()
            (c0 / "status").write_text("connected\n", encoding="utf-8")
            (c0 / "modes").write_text("1920x1080\n", encoding="utf-8")

            caps = mod.probe_displays(drm)
            self.assertEqual(caps["connected_count"], 3)
            # Numeric card ordering: card0, card2, card10 (not lexicographical card0, card10, card2).
            self.assertEqual([o["connector"] for o in caps["outputs"]], ["card0-eDP-1", "card2-DP-1", "card10-DP-1"])

            out0, out2, out10 = caps["outputs"]
            self.assertEqual(out0["edid_status"], "missing")
            self.assertIsNone(out0["fallback_reason"])

            self.assertEqual(out2["edid_status"], "malformed")
            self.assertEqual(out2["preferred_mode"], "unknown")
            self.assertEqual(out2["mode_count"], 0)
            self.assertEqual(out2["max_bpc"], 8)
            self.assertEqual(out2["fallback_reason"], "malformed-edid")

            self.assertEqual(out10["edid_status"], "valid")
            self.assertTrue(out10["vrr_capable"])
            self.assertTrue(out10["hdr_capable"])
            self.assertEqual(out10["preferred_mode"], "2560x1440@144")

            # Multi-GPU disambiguation: card10-DP-1 supports VRR while card2-DP-1 does not.
            prof_file = base / "display_profile.json"
            res = mod.set_monitor_profile(prof_file, "card10-DP-1", "auto", "off", drm_root=drm)
            self.assertTrue(res["ok"])
            self.assertEqual(res["output"], "card10-DP-1")
            with self.assertRaisesRegex(ValueError, "does not support VRR"):
                mod.set_monitor_profile(prof_file, "card2-DP-1", "auto", "off", drm_root=drm)

            # Headless / missing drm_root degrades cleanly.
            headless = mod.probe_displays(base / "nonexistent-drm")
            self.assertEqual(headless["connected_count"], 0)
            self.assertEqual(headless["outputs"], [])

            # Read-only profile directory fails closed via CLI with exit 1, valid JSON, zero traceback.
            ro_dir = base / "ro_prof"
            ro_dir.mkdir(mode=0o755)
            os.chmod(ro_dir, 0o555)
            try:
                cp = subprocess.run(
                    [
                        sys.executable,
                        str(DISPLAY_PY),
                        "--drm-root",
                        str(drm),
                        "--json",
                        "set-profile",
                        "--profile-file",
                        str(ro_dir / "prof.json"),
                        "--output",
                        "card10-DP-1",
                        "--vrr",
                        "off",
                        "--hdr",
                        "off",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(cp.returncode, 1)
                self.assertNotIn("Traceback", cp.stderr)
                err_doc = json.loads(cp.stdout)
                self.assertFalse(err_doc["ok"])
            finally:
                os.chmod(ro_dir, 0o755)

            self.assertNotIn("bob_user", mod._redact_user_path("failed /home/bob_user/prof.json"))

    def test_ab_rollback_fat32_esp_readonly_and_dry_run_edges(self) -> None:
        mod = _load_module("wcos_ab_rollback_bm_test", AB_PY)

        # FAT32 ESP EOPNOTSUPP/EPERM on fchmod is tolerated.
        with mock.patch("os.fchmod", side_effect=OSError(errno.EOPNOTSUPP, "FAT32")):
            mod._best_effort_fchmod(3, 0o644)

        self.assertNotIn("carol_usb", mod._redact_user_path("error at /media/carol_usb/efi"))

        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            esp = base / "esp"
            _make_ab_esp(esp)
            state_dir = base / "state"
            state_dir.mkdir()
            state_file = state_dir / "ab-state.json"

            # Dry-run succeeds on read-only ESP without writing.
            os.chmod(esp / "loader", 0o555)
            os.chmod(esp / "loader" / "entries", 0o555)
            try:
                cp_dry = subprocess.run(
                    [
                        sys.executable,
                        str(AB_PY),
                        "--esp-dir",
                        str(esp),
                        "--state-file",
                        str(state_file),
                        "--active-slot",
                        "b",
                        "--json",
                        "arm-rollback",
                        "--dry-run",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(cp_dry.returncode, 0, cp_dry.stderr)
                self.assertTrue(json.loads(cp_dry.stdout)["ok"])

                # Real arm-rollback on read-only ESP fails closed with exit 2, zero traceback.
                cp_ro = subprocess.run(
                    [
                        sys.executable,
                        str(AB_PY),
                        "--esp-dir",
                        str(esp),
                        "--state-file",
                        str(state_file),
                        "--active-slot",
                        "b",
                        "arm-rollback",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(cp_ro.returncode, 2)
                self.assertNotIn("Traceback", cp_ro.stderr)
                self.assertIn("AB-ROLLBACK: ERROR", cp_ro.stderr)
            finally:
                os.chmod(esp / "loader" / "entries", 0o755)
                os.chmod(esp / "loader", 0o755)

            # Read-only state_file parent (via ST_RDONLY) aborts BEFORE mutating loader.conf on ESP.
            orig_loader = (esp / "loader" / "loader.conf").read_text(encoding="utf-8")
            with mock.patch.object(mod, "_is_readonly_fs", side_effect=[False, True]):
                with self.assertRaises(OSError):
                    mod.arm_rollback(esp, state_file, explicit_slot="b", dry_run=False)
            self.assertEqual((esp / "loader" / "loader.conf").read_text(encoding="utf-8"), orig_loader)

    def test_stage_firmware_missing_blob_and_nonwritable_destination_no_partials(self) -> None:
        mod = _load_module("stage_firmware_bm_test", FW_PY)

        with mock.patch("os.fchmod", side_effect=OSError(errno.EOPNOTSUPP, "FAT32")):
            mod._best_effort_fchmod(3, 0o644)
        self.assertNotIn("dave_usb", mod._redact_user_path("cannot stage /run/media/dave_usb/rootfs"))

        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            fw_dir = base / "fw"
            _make_valid_firmware_bundle(fw_dir)

            # 1) Non-writable dest_lic fails closed BEFORE staging any firmware blobs (zero partials).
            rootfs = base / "rootfs_ro_lic"
            (rootfs / "usr" / "lib" / "firmware").mkdir(parents=True)
            lic_dir = rootfs / "usr" / "share" / "licenses" / "wcos-firmware"
            lic_dir.mkdir(parents=True)
            os.chmod(lic_dir, 0o555)
            try:
                cp = subprocess.run(
                    [sys.executable, str(FW_PY), "stage", "--firmware-dir", str(fw_dir), "--rootfs", str(rootfs)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(cp.returncode, 2)
                self.assertNotIn("Traceback", cp.stderr)
                self.assertIn("not writable", cp.stderr)
                staged_blobs = list((rootfs / "usr" / "lib" / "firmware").rglob("*.zst"))
                self.assertEqual(staged_blobs, [], "must not leave partial firmware blobs when license dir is read-only")
            finally:
                os.chmod(lic_dir, 0o755)

            # 2) Non-directory existing path in rootfs fails closed cleanly.
            rootfs_bad = base / "rootfs_file_collision"
            (rootfs_bad / "usr").mkdir(parents=True)
            (rootfs_bad / "usr" / "lib").write_text("not-a-dir", encoding="utf-8")
            cp_bad = subprocess.run(
                [sys.executable, str(FW_PY), "stage", "--firmware-dir", str(fw_dir), "--rootfs", str(rootfs_bad)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cp_bad.returncode, 2)
            self.assertNotIn("Traceback", cp_bad.stderr)
            self.assertIn("non-directory destination refused", cp_bad.stderr)

            # 3) Missing firmware blob fails closed with exit 2 and zero traceback.
            (fw_dir / "lib" / "firmware" / "wifi" / "test_wifi.bin.zst").unlink()
            cp_miss = subprocess.run(
                [sys.executable, str(FW_PY), "verify", "--firmware-dir", str(fw_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cp_miss.returncode, 2)
            self.assertNotIn("Traceback", cp_miss.stderr)
            self.assertIn("missing or empty firmware blob", cp_miss.stderr)


if __name__ == "__main__":
    unittest.main()
