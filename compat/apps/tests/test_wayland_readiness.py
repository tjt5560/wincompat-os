#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Unit tests for compat/apps/wayland_readiness.py and WINE_WAYLAND_READINESS.md."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "compat" / "apps"))

import wayland_readiness as wr  # noqa: E402


def touch(root: Path, rel_abs: str) -> None:
    p = root / rel_abs.lstrip("/")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("", encoding="utf-8")


def populate_complete_rootfs(root: Path) -> None:
    for paths in wr.WINE_DRIVERS.values():
        for p in paths:
            touch(root, p)
    for libdir, libs in wr.WAYLAND_LIBS.values():
        for lib in libs:
            touch(root, f"{libdir}/{lib}")
    for libdir, libs in wr.GRAPHICS_LIBS.values():
        for lib in libs:
            touch(root, f"{libdir}/{lib}")
    touch(root, "/usr/lib/x86_64-linux-gnu/dri/virtio_gpu_dri.so")
    touch(root, "/usr/lib/x86_64-linux-gnu/dri/swrast_dri.so")
    touch(root, "/usr/lib/i386-linux-gnu/dri/swrast_dri.so")
    touch(root, "/usr/share/glvnd/egl_vendor.d/50_mesa.json")
    touch(root, "/usr/share/vulkan/icd.d/lvp_icd.x86_64.json")
    touch(root, "/usr/bin/labwc")
    touch(root, "/usr/bin/Xwayland")
    touch(root, "/usr/bin/grim")
    touch(root, "/usr/lib/systemd/systemd-logind")


class WaylandReadinessTests(unittest.TestCase):
    def test_doc_and_corpus_gui_parity(self) -> None:
        doc = REPO_ROOT / "docs" / "compat" / "WINE_WAYLAND_READINESS.md"
        self.assertTrue(doc.is_file())
        doc_text = doc.read_text(encoding="utf-8")
        for needle in (
            "winewayland.drv",
            "libEGL.so.1",
            "Xwayland",
            "mac,x11,wayland",
            "virtio_gpu_dri.so",
            "wcos-wintext.exe",
        ):
            self.assertIn(needle, doc_text, f"WINE_WAYLAND_READINESS.md missing {needle}")

        with (REPO_ROOT / "compat" / "apps" / "corpus.toml").open("rb") as fh:
            corpus = tomllib.load(fh)
        total_pinned = len(corpus.get("app", [])) + len(corpus.get("bundle", []))
        self.assertEqual(total_pinned, 24)

        gui_apps = wr.load_corpus_gui_apps(REPO_ROOT)
        self.assertEqual(len(gui_apps), 10)
        for app in gui_apps:
            self.assertIn(
                f"`{app['id']}`",
                doc_text,
                f"WINE_WAYLAND_READINESS.md missing pinned GUI app {app['id']}",
            )

    def test_launcher_env_check(self) -> None:
        launcher = wr.check_launcher_env(REPO_ROOT)
        self.assertTrue(launcher["ok"])
        with tempfile.TemporaryDirectory(prefix="wcos-wl-old-") as td:
            old = Path(td) / "compat" / "launcher"
            old.mkdir(parents=True)
            (old / "wcos-run").write_text(
                'ALLOW = ("WINEPREFIX", "WAYLAND_DISPLAY", "DISPLAY", "XDG_RUNTIME_DIR")\n',
                encoding="utf-8",
            )
            (old / "wcos-run-helper").write_text(
                'ENV_RULES = {"DISPLAY": "", "WAYLAND_DISPLAY": "", "XDG_RUNTIME_DIR": ""}\n',
                encoding="utf-8",
            )
            self.assertFalse(wr.check_launcher_env(Path(td))["ok"])

    def test_rootfs_audit_empty_complete_and_p0_only(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-wl-test-") as td:
            empty_root = Path(td) / "empty"
            empty_root.mkdir()
            rep_empty = wr.audit_rootfs(empty_root, REPO_ROOT)
            self.assertEqual(rep_empty["schema"], "wcos-wayland-readiness-v1")
            self.assertFalse(rep_empty["ready_for_wayland_p0"])
            gap_items = {g["item"] for g in rep_empty["gaps"]}
            for expected in (
                "winewayland (amd64)",
                "winewayland (i386)",
                "EGL / libegl-mesa0 (amd64)",
                "Wayland compositor",
                "Xwayland",
                "seat manager",
                "32-bit Mesa/EGL/GL (i386)",
                "Vulkan ICDs (amd64 + i386)",
                "grim",
            ):
                self.assertIn(expected, gap_items)

            p_fail = subprocess.run(
                [sys.executable, str(REPO_ROOT / "compat/apps/wayland_readiness.py"), "--rootfs", str(empty_root), "--require-wayland-ready"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_fail.returncode, 1)

            full_root = Path(td) / "full"
            populate_complete_rootfs(full_root)
            rep_full = wr.audit_rootfs(full_root, REPO_ROOT)
            self.assertTrue(rep_full["ready_for_wayland_p0"])
            self.assertTrue(rep_full["ready_for_wayland_full"])
            self.assertEqual(rep_full["gaps"], [])

            p_ok = subprocess.run(
                [sys.executable, str(REPO_ROOT / "compat/apps/wayland_readiness.py"), "--rootfs", str(full_root), "--json", "--require-wayland-ready"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_ok.returncode, 0)
            parsed = json.loads(p_ok.stdout)
            self.assertTrue(parsed["ready_for_wayland_full"])

            p0_only = Path(td) / "p0_only"
            populate_complete_rootfs(p0_only)
            (p0_only / "usr/bin/grim").unlink()
            (p0_only / "usr/share/vulkan/icd.d/lvp_icd.x86_64.json").unlink()
            rep_p0 = wr.audit_rootfs(p0_only, REPO_ROOT)
            self.assertTrue(rep_p0["ready_for_wayland_p0"])
            self.assertFalse(rep_p0["ready_for_wayland_full"])

    def test_fail_closed_targets_and_traversal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-wl-fc-") as td:
            base = Path(td)
            real_dir = base / "real"
            real_dir.mkdir()

            # Missing target -> exit 2
            missing = base / "does-not-exist"
            self.assertEqual(wr.main(["--rootfs", str(missing)]), 2)

            # Symlinked target -> refused fail-closed
            link = base / "link"
            link.symlink_to(real_dir)
            with self.assertRaises(ValueError):
                wr.RootfsInspector(link)
            self.assertEqual(wr.main(["--rootfs", str(link)]), 2)

            # FIFO target -> refused non-blocking fail-closed
            fifo = base / "pipe"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                wr.RootfsInspector(fifo)
            self.assertEqual(wr.main(["--rootfs", str(fifo)]), 2)

            # Corrupt / non-ext4 regular file -> refused fail-closed
            corrupt = base / "not-ext4.img"
            corrupt.write_bytes(b"\x00" * 4096)
            with self.assertRaises(ValueError):
                wr.RootfsInspector(corrupt)
            self.assertEqual(wr.main(["--rootfs", str(corrupt)]), 2)

            # Valid ext4 superblock magic but missing debugfs binary -> RuntimeError / exit 2
            fake_ext4 = base / "fake.ext4"
            buf = bytearray(4096)
            buf[wr.EXT4_SUPERBLOCK_OFFSET + wr.EXT4_MAGIC_OFFSET : wr.EXT4_SUPERBLOCK_OFFSET + wr.EXT4_MAGIC_OFFSET + 2] = wr.EXT4_SUPER_MAGIC
            fake_ext4.write_bytes(bytes(buf))
            with self.assertRaises(RuntimeError):
                wr.RootfsInspector(fake_ext4, debugfs_bin="")

            # Path traversal guard inside RootfsInspector
            insp = wr.RootfsInspector(real_dir)
            with self.assertRaises(ValueError):
                insp.exists("/../etc/passwd")
            with self.assertRaises(ValueError):
                insp.list_dir("/usr/../../etc")


if __name__ == "__main__":
    unittest.main(verbosity=2)
