#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Offline P7-DRV firmware staging contract using synthetic redistributable trees.

All firmware bytes and licence texts are generated in temporary directories.
No downloads, QEMU, or image rebuilds.
"""

from __future__ import annotations

import ast
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[2]
STAGE_FIRMWARE = REPO_ROOT / "kernel" / "systemd-image" / "stage_firmware.py"


def _load_module() -> Any:
    spec = importlib.util.spec_from_file_location("wcos_p7_drv_stage_firmware", STAGE_FIRMWARE)
    if spec is None or spec.loader is None:
        raise RuntimeError("failed to load stage_firmware.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


SF = _load_module()

# category -> (firmware path, licence file)
FIXTURES = {
    "gpu": [
        ("amdgpu/gc_11_0_0_me.bin.zst", "licenses/LICENCE.amdgpu"),
        ("i915/adlp_dmc.bin.zst", "licenses/LICENCE.i915"),
        ("xe/lnl_guc.bin.zst", "licenses/LICENCE.i915"),
        ("nvidia/tu102/gsp/gsp.bin.zst", "licenses/LICENCE.nvidia"),
    ],
    "wifi": [
        ("iwlwifi-ty-a0-gf-a0-89.ucode.zst", "licenses/LICENCE.iwlwifi"),
        ("rtw89/rtw8852b_fw.bin.zst", "licenses/LICENCE.rtlwifi"),
    ],
    "bluetooth": [
        ("intel/ibt-0040-0041.sfi.zst", "licenses/LICENCE.ibt"),
        ("rtl_bt/rtl8852b_fw.bin.zst", "licenses/LICENCE.rtlbt"),
    ],
    "sof_audio": [
        ("intel/sof/sof-adl.ri.zst", "licenses/LICENCE.sof"),
        ("intel/sof-tplg/sof-adl-rt711.tplg.zst", "licenses/LICENCE.sof"),
    ],
}
CATEGORY_LABELS = {
    "gpu": "graphics",
    "wifi": "Wi-Fi",
    "bluetooth": "Bluetooth",
    "sof_audio": "Sound Open Firmware audio",
}


def _synthetic_zstd(name: str) -> bytes:
    """Build a single-segment Zstandard frame containing one raw block."""
    payload = f"synthetic redistributable firmware: {name}".encode("utf-8")
    assert len(payload) < 256
    header = (len(payload) << 3) | 1  # last block, raw block type
    return b"\x28\xb5\x2f\xfd" + b"\x20" + bytes([len(payload)]) + header.to_bytes(3, "little") + payload


def _snapshot(root: Path) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in sorted(dirnames + filenames):
            p = Path(dirpath) / name
            rel = str(p.relative_to(root))
            if p.is_symlink():
                out[rel] = ("symlink", os.readlink(p))
            elif p.is_dir():
                out[rel] = ("dir",)
            else:
                out[rel] = ("file", p.read_bytes())
    return out


class FirmwareStagingCategoriesContract(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wcos-fw-categories-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.counter = 0
        self.template = self.base / "template"
        self._build(self.template)

    def _build(self, fw: Path) -> None:
        (fw / "lib" / "firmware").mkdir(parents=True)
        (fw / "licenses").mkdir()
        categories: dict[str, list[dict[str, Any]]] = {}
        whence = ["Synthetic firmware bundle for offline testing.\n"]
        for cat, items in FIXTURES.items():
            categories[cat] = []
            for rel, lic in items:
                data = _synthetic_zstd(rel)
                blob = fw / "lib" / "firmware" / rel
                blob.parent.mkdir(parents=True, exist_ok=True)
                blob.write_bytes(data)
                (fw / lic).write_text(
                    f"Synthetic licence {Path(lic).name}.\n"
                    "Redistribution of this synthetic test data is permitted with this notice.\n",
                    encoding="utf-8",
                )
                whence.append(f"File: {rel}\nLicence: {lic}\n")
                categories[cat].append(
                    {
                        "path": rel,
                        "sha256": hashlib.sha256(data).hexdigest(),
                        "license_file": lic,
                        "redistributable": True,
                    }
                )
        (fw / "WHENCE").write_text("".join(whence), encoding="utf-8")
        manifest = {
            "schema": "wcos-firmware-bundle-v1",
            "offline_only": True,
            "telemetry_enabled": False,
            "upstream_tag": "synthetic-20261227",
            "whence_file": "WHENCE",
            "categories": categories,
        }
        (fw / SF.MANIFEST_NAME).write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    def fresh(self) -> tuple[Path, Path, dict[str, Any]]:
        self.counter += 1
        case = self.base / f"case-{self.counter}"
        case.mkdir()
        fw = case / "firmware"
        shutil.copytree(self.template, fw, symlinks=True)
        rootfs = case / "rootfs"
        rootfs.mkdir()
        (rootfs / "existing.txt").write_text("keep this file\n", encoding="utf-8")
        manifest = json.loads((fw / SF.MANIFEST_NAME).read_text(encoding="utf-8"))
        return fw, rootfs, manifest

    def cli(self, *args: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        old_mask = os.umask(0o077)
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = SF.main(list(args))
        finally:
            os.umask(old_mask)
        return rc, out.getvalue(), err.getvalue()

    def assert_refused(
        self,
        mutate: Callable[[Path, Path, dict[str, Any]], None],
        *expected: str,
    ) -> None:
        fw, rootfs, manifest = self.fresh()
        mutate(fw, rootfs, manifest)
        (fw / SF.MANIFEST_NAME).write_text(json.dumps(manifest), encoding="utf-8")
        before = _snapshot(rootfs)
        rc, out, err = self.cli("stage", "--firmware-dir", str(fw), "--rootfs", str(rootfs))
        self.assertEqual(rc, 2, msg=out + err)
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("error: "), msg=err)
        self.assertNotIn("Traceback", err)
        for text in expected:
            self.assertIn(text, err)
        self.assertEqual(_snapshot(rootfs), before, msg="refused staging changed the target system")

    def test_valid_categories_verify_and_stage_with_licences(self) -> None:
        fw, rootfs, manifest = self.fresh()
        env = os.environ.copy()
        env.pop("PYTHONPATH", None)
        env["HOME"] = "/nonexistent"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        verified = subprocess.run(
            [sys.executable, str(STAGE_FIRMWARE), "verify", "--firmware-dir", str(fw), "--json"],
            capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(verified.returncode, 0, msg=verified.stderr)
        summary = json.loads(verified.stdout)
        self.assertEqual(
            summary["category_counts"],
            {"gpu": 4, "wifi": 2, "bluetooth": 2, "sof_audio": 2},
        )
        self.assertEqual(summary["blob_count"], 10)
        self.assertEqual(summary["license_count"], 8)
        self.assertEqual(list(rootfs.iterdir()), [rootfs / "existing.txt"])

        staged = subprocess.run(
            [sys.executable, str(STAGE_FIRMWARE), "stage", "--firmware-dir", str(fw),
             "--rootfs", str(rootfs), "--json"],
            capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(staged.returncode, 0, msg=staged.stderr)
        self.assertEqual(json.loads(staged.stdout), summary)

        dest_fw = rootfs / "usr/lib/firmware"
        dest_lic = rootfs / "usr/share/licenses/wcos-firmware"
        expected_blobs = set()
        for entries in manifest["categories"].values():
            for entry in entries:
                rel = entry["path"]
                expected_blobs.add(rel)
                dst = dest_fw / rel
                self.assertEqual(dst.read_bytes(), (fw / "lib/firmware" / rel).read_bytes())
                self.assertEqual(hashlib.sha256(dst.read_bytes()).hexdigest(), entry["sha256"])
                self.assertEqual(stat.S_IMODE(dst.stat().st_mode), 0o644)
        actual = {str(p.relative_to(dest_fw)) for p in dest_fw.rglob("*") if p.is_file()}
        self.assertEqual(actual, expected_blobs)
        for rel in [SF.MANIFEST_NAME, "WHENCE", *summary["license_files"]]:
            self.assertEqual((dest_lic / rel).read_bytes(), (fw / rel).read_bytes())

        # Restaging the same verified bundle is allowed and deterministic.
        before = _snapshot(rootfs)
        self.assertEqual(SF.stage_firmware_bundle(fw, rootfs), summary)
        self.assertEqual(_snapshot(rootfs), before)

    def test_optional_ethernet_and_unknown_category(self) -> None:
        fw, rootfs, manifest = self.fresh()
        rel = "rtl_nic/rtl8125b-2.fw.zst"
        data = _synthetic_zstd(rel)
        blob = fw / "lib/firmware" / rel
        blob.parent.mkdir(parents=True)
        blob.write_bytes(data)
        lic = fw / "licenses/LICENCE.rtl_nic"
        lic.write_text("Synthetic Ethernet licence permitting redistribution.\n", encoding="utf-8")
        manifest["categories"]["ethernet"] = [{
            "path": rel,
            "sha256": hashlib.sha256(data).hexdigest(),
            "license_file": "licenses/LICENCE.rtl_nic",
            "redistributable": True,
        }]
        (fw / SF.MANIFEST_NAME).write_text(json.dumps(manifest), encoding="utf-8")
        summary = SF.stage_firmware_bundle(fw, rootfs)
        self.assertEqual(summary["category_counts"]["ethernet"], 1)
        self.assertEqual((rootfs / "usr/lib/firmware" / rel).read_bytes(), data)

        self.assert_refused(
            lambda fw, rootfs, m: m["categories"].__setitem__("unknown", []),
            "unknown firmware categories",
        )

    def test_missing_required_categories_are_refused(self) -> None:
        for cat, label in CATEGORY_LABELS.items():
            with self.subTest(category=cat, mode="absent"):
                self.assert_refused(
                    lambda fw, rootfs, m, c=cat: m["categories"].pop(c),
                    f"required firmware category '{cat}'",
                    f"Add at least one redistributable {label} firmware file.",
                )
            with self.subTest(category=cat, mode="empty"):
                self.assert_refused(
                    lambda fw, rootfs, m, c=cat: m["categories"].__setitem__(c, []),
                    f"required firmware category '{cat}'",
                    f"Add at least one redistributable {label} firmware file.",
                )

    def test_licence_failures_are_refused_in_every_category(self) -> None:
        for cat in FIXTURES:
            for value in (False, None, "true", 1):
                with self.subTest(category=cat, redistributable=value):
                    self.assert_refused(
                        lambda fw, rootfs, m, c=cat, v=value:
                            m["categories"][c][0].__setitem__("redistributable", v),
                        "must declare redistributable: true",
                        "Only firmware whose licence permits redistribution",
                    )
            with self.subTest(category=cat, mode="flag absent"):
                self.assert_refused(
                    lambda fw, rootfs, m, c=cat: m["categories"][c][0].pop("redistributable"),
                    "must declare redistributable: true",
                )
            for mode in ("missing", "empty", "whitespace", "binary"):
                def mutate(fw: Path, rootfs: Path, m: dict[str, Any], c: str = cat, how: str = mode) -> None:
                    lic = fw / m["categories"][c][0]["license_file"]
                    if how == "missing":
                        lic.unlink()
                    else:
                        lic.write_bytes({"empty": b"", "whitespace": b" \n\t", "binary": b"\xff\xfe\x00"}[how])
                with self.subTest(category=cat, mode=mode):
                    self.assert_refused(mutate, "license_file")

        for substitute in (SF.MANIFEST_NAME, "WHENCE", "lib/firmware/amdgpu/gc_11_0_0_me.bin.zst"):
            with self.subTest(substitute=substitute):
                self.assert_refused(
                    lambda fw, rootfs, m, v=substitute:
                        m["categories"]["gpu"][0].__setitem__("license_file", v),
                    "invalid license_file",
                    "Include a separate licence text file",
                )
        self.assert_refused(
            lambda fw, rootfs, m: (fw / "WHENCE").unlink(),
            "missing or empty whence_file",
            "Include the WHENCE file",
        )
        self.assert_refused(
            lambda fw, rootfs, m: (fw / "WHENCE").write_text("  \n", encoding="utf-8"),
            "whence_file",
        )

    def test_orphan_and_corrupted_blobs_are_refused(self) -> None:
        for rel in (
            "amdgpu/unlisted.bin.zst",
            "rtw89/unlisted.bin.zst",
            "rtl_bt/.hidden.zst",
            "intel/sof/unlisted.bin",
        ):
            with self.subTest(inside=rel):
                self.assert_refused(
                    lambda fw, rootfs, m, r=rel:
                        (fw / "lib/firmware" / r).write_bytes(_synthetic_zstd(r)),
                    "unlisted firmware blobs found under lib/firmware",
                    "Remove these files or add them to the manifest",
                )
        for rel in ("extra.bin.zst", "licenses/extra.ucode", "lib/extra.fw"):
            with self.subTest(outside=rel):
                self.assert_refused(
                    lambda fw, rootfs, m, r=rel: (fw / r).write_bytes(_synthetic_zstd(r)),
                    "unlisted firmware blobs found outside lib/firmware",
                    "Remove these files or place them under lib/firmware",
                )

        def drop_entry(fw: Path, rootfs: Path, m: dict[str, Any]) -> None:
            m["categories"]["wifi"].pop()

        self.assert_refused(drop_entry, "unlisted firmware blobs", "rtw89/rtw8852b_fw.bin.zst")
        for cat in FIXTURES:
            with self.subTest(corrupted=cat):
                self.assert_refused(
                    lambda fw, rootfs, m, c=cat:
                        (fw / "lib/firmware" / m["categories"][c][0]["path"]).write_bytes(b"changed"),
                    "sha256 mismatch",
                )

    def test_source_symlinks_are_refused(self) -> None:
        for cat in FIXTURES:
            for kind in ("blob", "licence"):
                def mutate(fw: Path, rootfs: Path, m: dict[str, Any], c: str = cat, k: str = kind) -> None:
                    entry = m["categories"][c][0]
                    target = fw / "lib/firmware" / entry["path"] if k == "blob" else fw / entry["license_file"]
                    outside = fw.parent / "outside"
                    outside.write_bytes(target.read_bytes())
                    target.unlink()
                    target.symlink_to(outside)
                with self.subTest(category=cat, kind=kind):
                    self.assert_refused(mutate, "symlink file refused", "Replace the symbolic link")

        def directory_link(fw: Path, rootfs: Path, m: dict[str, Any]) -> None:
            src = fw / "lib/firmware/intel"
            outside = fw.parent / "outside-intel"
            src.rename(outside)
            src.symlink_to(outside, target_is_directory=True)

        self.assert_refused(directory_link, "symlink directory refused", "Replace the symbolic link")
        self.assert_refused(
            lambda fw, rootfs, m: (fw / "licenses/dangling").symlink_to(fw.parent / "does-not-exist"),
            "symlink file refused",
        )

        fw, rootfs, _ = self.fresh()
        link = fw.parent / "bundle-link"
        link.symlink_to(fw, target_is_directory=True)
        rc, _, err = self.cli("verify", "--firmware-dir", str(link))
        self.assertEqual(rc, 2)
        self.assertIn("symlink firmware dir refused", err)
        self.assertIn("Use the actual directory", err)
        root_link = fw.parent / "rootfs-link"
        root_link.symlink_to(rootfs, target_is_directory=True)
        before = _snapshot(rootfs)
        rc, _, err = self.cli("stage", "--firmware-dir", str(fw), "--rootfs", str(root_link))
        self.assertEqual(rc, 2)
        self.assertIn("symlink stage rootfs refused", err)
        self.assertEqual(_snapshot(rootfs), before)

    def test_destination_symlinks_are_refused_before_any_write(self) -> None:
        cases = (
            ("usr/lib/firmware", True),
            ("usr/lib/firmware/intel", True),
            ("usr/lib/firmware/rtw89/rtw8852b_fw.bin.zst", False),
            ("usr/share/licenses/wcos-firmware/WHENCE", False),
            ("usr/share/licenses/wcos-firmware/licenses", True),
        )
        for rel, is_dir in cases:
            def mutate(fw: Path, rootfs: Path, m: dict[str, Any], r: str = rel, d: bool = is_dir) -> None:
                outside = fw.parent / "outside-target"
                if d:
                    outside.mkdir()
                    (outside / "sentinel").write_text("unchanged", encoding="utf-8")
                else:
                    outside.write_text("unchanged", encoding="utf-8")
                link = rootfs / r
                link.parent.mkdir(parents=True, exist_ok=True)
                link.symlink_to(outside, target_is_directory=d)

            with self.subTest(destination=rel):
                self.assert_refused(mutate, "symlink", "Replace the symbolic link" if "/" in rel and rel != "usr/lib/firmware" else "Use a real directory")

        self.assert_refused(
            lambda fw, rootfs, m: (rootfs / "usr/share/licenses/wcos-firmware/WHENCE").mkdir(parents=True),
            "conflicting destination",
        )

    def test_path_traversal_is_refused_for_every_manifest_path(self) -> None:
        bad_paths = (
            "../outside.bin.zst",
            "amdgpu/../../outside.bin.zst",
            "./WHENCE",
            "amdgpu/./file.bin.zst",
            "amdgpu//file.bin.zst",
            "/etc/passwd",
            "C:/firmware/file.bin.zst",
            "..\\outside.bin.zst",
            "%2e%2e/outside.bin.zst",
            "%252e%252e/outside.bin.zst",
            "amdgpu%2f..%2foutside.bin.zst",
            "bad\x00name.bin.zst",
        )
        for cat in FIXTURES:
            for bad in bad_paths:
                with self.subTest(category=cat, field="path", path=bad):
                    self.assert_refused(
                        lambda fw, rootfs, m, c=cat, b=bad:
                            m["categories"][c][0].__setitem__("path", b),
                        "firmware bundle" if "\x00" not in bad else "forbidden characters",
                    )
        for field in ("license_file", "whence_file"):
            for bad in bad_paths:
                def mutate(fw: Path, rootfs: Path, m: dict[str, Any], f: str = field, b: str = bad) -> None:
                    if f == "whence_file":
                        m[f] = b
                    else:
                        m["categories"]["bluetooth"][0][f] = b
                with self.subTest(field=field, path=bad):
                    self.assert_refused(mutate, "firmware bundle" if "\x00" not in bad else "forbidden characters")

        fw, rootfs, _ = self.fresh()
        (fw.parent / "outside.bin.zst").write_bytes(b"outside sentinel")
        before = _snapshot(rootfs)
        traversal = str(fw / ".." / "firmware")
        rc, _, err = self.cli("stage", "--firmware-dir", traversal, "--rootfs", str(rootfs))
        self.assertEqual(rc, 2)
        self.assertIn("path traversal in firmware dir refused", err)
        rc, _, err = self.cli("stage", "--firmware-dir", str(fw), "--rootfs", str(rootfs / ".." / "rootfs"))
        self.assertEqual(rc, 2)
        self.assertIn("path traversal in stage rootfs refused", err)
        self.assertEqual(_snapshot(rootfs), before)
        self.assertEqual((fw.parent / "outside.bin.zst").read_bytes(), b"outside sentinel")

    def test_offline_and_licence_headers(self) -> None:
        forbidden = {"socket", "urllib", "http", "requests", "ftplib", "smtplib", "aiohttp", "httpx"}
        for path in (STAGE_FIRMWARE, Path(__file__)):
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(src.splitlines()[:5]))
            for node in ast.walk(ast.parse(src)):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], forbidden)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], forbidden)


if __name__ == "__main__":
    unittest.main()
