#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed parity contract for
build_manifest.py, gpu_timing_probe.py, host-watch.py, set_status_gids.py,
stage_firmware.py, and stall-watch.py."""

from __future__ import annotations

import json
import os
import pathlib
import py_compile
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
IMG_DIR = REPO / "kernel" / "systemd-image"
BUILD_MANIFEST = IMG_DIR / "build_manifest.py"
GPU_PROBE = IMG_DIR / "gpu_timing_probe.py"
HOST_WATCH = IMG_DIR / "host-watch.py"
SET_GIDS = IMG_DIR / "set_status_gids.py"
STAGE_FW = IMG_DIR / "stage_firmware.py"
STALL_WATCH = IMG_DIR / "stall-watch.py"

ALL_MODULES = (BUILD_MANIFEST, GPU_PROBE, HOST_WATCH, SET_GIDS, STAGE_FW, STALL_WATCH)
BAD_PII_PATHS = (
    r"C:\Users\SecretBob\..\target",
    "/Users/SecretAlice/..\\target",
    "/home/SecretCarol/..\\target",
)


def _run(cmd: list[str], cwd: pathlib.Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd is not None else None,
        capture_output=True,
        text=True,
        check=False,
    )


class TestStaticSpdxAndSyntax(unittest.TestCase):
    def test_spdx_headers_preserved_and_clean_syntax(self) -> None:
        for mod in ALL_MODULES:
            text = mod.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", text[:400], str(mod))
            py_compile.compile(str(mod), doraise=True)


class TestBuildManifestFailClosed(unittest.TestCase):
    def test_non_git_archive_readonly_unreadable_traversal_and_pii(self) -> None:
        import importlib.util
        spec = importlib.util.spec_from_file_location("wcos_bm_mod", BUILD_MANIFEST)
        assert spec and spec.loader
        bm = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(bm)

        with tempfile.TemporaryDirectory(prefix="wcos-manifest-parity-") as td:
            root = pathlib.Path(td)
            rootfs = root / "rootfs"
            rootfs.mkdir()
            # 0o555 read-only output directory refused with zero .tmp residue
            ro = root / "ro_out"
            ro.mkdir(mode=0o755)
            os.chmod(ro, 0o555)
            try:
                with self.assertRaises(bm.ManifestError):
                    bm.write_manifest_atomic(ro / "manifest.json", {"git_rev": "unknown"})
                self.assertEqual(list(ro.iterdir()), [], "must not leave .tmp residue under 0o555 dir")
            finally:
                os.chmod(ro, 0o755)

            # 0o000 unreadable manifest refused on --verify (also outside any .git dir)
            unr = root / "unreadable.json"
            unr.write_text("{}\n", encoding="utf-8")
            os.chmod(unr, 0o000)
            try:
                res_unr = _run([
                    sys.executable, str(BUILD_MANIFEST),
                    "--verify", str(unr),
                    "--rootfs", str(rootfs),
                ], cwd=root)
                self.assertNotEqual(res_unr.returncode, 0, res_unr.stdout + res_unr.stderr)
            finally:
                os.chmod(unr, 0o644)

            # Backslash traversal + PII scrubbing
            for bad in BAD_PII_PATHS:
                res_t = _run([
                    sys.executable, str(BUILD_MANIFEST),
                    "--rootfs", bad,
                    "--output", str(root / "m.json"),
                ], cwd=root)
                self.assertNotEqual(res_t.returncode, 0, res_t.stdout + res_t.stderr)
                combined = res_t.stdout + res_t.stderr
                for leak in ("SecretBob", "SecretAlice", "SecretCarol"):
                    self.assertNotIn(leak, combined)


class TestGpuTimingProbeFailClosed(unittest.TestCase):
    def test_backslash_traversal_and_pii(self) -> None:
        for bad in BAD_PII_PATHS:
            res_t = _run([
                sys.executable, str(GPU_PROBE),
                "--card", bad,
                "--json",
            ])
            self.assertNotEqual(res_t.returncode, 0, res_t.stdout + res_t.stderr)
            combined = res_t.stdout + res_t.stderr
            for leak in ("SecretBob", "SecretAlice", "SecretCarol"):
                self.assertNotIn(leak, combined)


class TestWatchersFailClosed(unittest.TestCase):
    def test_host_watch_and_stall_watch_readonly_traversal_and_pii(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-watch-parity-") as td:
            root = pathlib.Path(td)
            ro = root / "ro_watch"
            ro.mkdir(mode=0o755)
            log_file = root / "serial.log"
            log_file.write_text("boot\n", encoding="utf-8")
            os.chmod(ro, 0o555)
            try:
                res_hw = _run([
                    sys.executable, str(HOST_WATCH),
                    "marker-test", str(log_file), str(ro / "watch.out"),
                ])
                self.assertNotEqual(res_hw.returncode, 0, res_hw.stdout + res_hw.stderr)
                self.assertEqual(list(ro.iterdir()), [])

                res_sw = _run([
                    sys.executable, str(STALL_WATCH),
                    str(root / "no.sock"), str(log_file), "5", "1", str(ro / "stall.out"),
                ])
                self.assertNotEqual(res_sw.returncode, 0, res_sw.stdout + res_sw.stderr)
                self.assertEqual(list(ro.iterdir()), [])
            finally:
                os.chmod(ro, 0o755)

            for bad in BAD_PII_PATHS:
                res_hw = _run([sys.executable, str(HOST_WATCH), "m", str(log_file), bad])
                self.assertNotEqual(res_hw.returncode, 0)
                for leak in ("SecretBob", "SecretAlice", "SecretCarol"):
                    self.assertNotIn(leak, res_hw.stdout + res_hw.stderr)

                res_sw = _run([sys.executable, str(STALL_WATCH), str(root / "s"), str(log_file), "5", "1", bad])
                self.assertNotEqual(res_sw.returncode, 0)
                for leak in ("SecretBob", "SecretAlice", "SecretCarol"):
                    self.assertNotIn(leak, res_sw.stdout + res_sw.stderr)


class TestSetStatusGidsFailClosed(unittest.TestCase):
    def test_readonly_unreadable_group_traversal_and_pii(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-gids-parity-") as td:
            root = pathlib.Path(td)
            rootfs = root / "rootfs"
            (rootfs / "etc").mkdir(parents=True)
            (rootfs / "etc" / "wcos").mkdir(parents=True)
            grp = rootfs / "etc" / "group"
            grp.write_text("wcos-users:x:990:\n", encoding="utf-8")
            broker = rootfs / "etc" / "wcos" / "broker.json"
            broker.write_text('{"status_gids": []}\n', encoding="utf-8")

            # 0o000 unreadable /etc/group refused
            os.chmod(grp, 0o000)
            try:
                res_unr = _run([sys.executable, str(SET_GIDS), str(rootfs)])
                self.assertNotEqual(res_unr.returncode, 0, res_unr.stdout + res_unr.stderr)
            finally:
                os.chmod(grp, 0o644)

            # 0o555 read-only /etc/wcos refused with zero .tmp residue
            os.chmod(rootfs / "etc" / "wcos", 0o555)
            try:
                res_ro = _run([sys.executable, str(SET_GIDS), str(rootfs)])
                self.assertNotEqual(res_ro.returncode, 0, res_ro.stdout + res_ro.stderr)
                self.assertEqual(sorted(p.name for p in (rootfs / "etc" / "wcos").iterdir()), ["broker.json"])
            finally:
                os.chmod(rootfs / "etc" / "wcos", 0o755)

            for bad in BAD_PII_PATHS:
                res_t = _run([sys.executable, str(SET_GIDS), bad])
                self.assertNotEqual(res_t.returncode, 0)
                for leak in ("SecretBob", "SecretAlice", "SecretCarol"):
                    self.assertNotIn(leak, res_t.stdout + res_t.stderr)


class TestStageFirmwareFailClosed(unittest.TestCase):
    def test_readonly_unreadable_manifest_traversal_and_pii(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-fw-parity-") as td:
            root = pathlib.Path(td)
            manifest = root / "manifest.json"
            manifest.write_text("{}\n", encoding="utf-8")
            os.chmod(manifest, 0o000)
            try:
                res_unr = _run([
                    sys.executable, str(STAGE_FW),
                    "verify",
                    "--bundle", str(root),
                    "--manifest", str(manifest),
                ])
                self.assertNotEqual(res_unr.returncode, 0, res_unr.stdout + res_unr.stderr)
            finally:
                os.chmod(manifest, 0o644)

            for bad in BAD_PII_PATHS:
                res_t = _run([
                    sys.executable, str(STAGE_FW),
                    "verify",
                    "--bundle", bad,
                    "--manifest", str(manifest),
                ])
                self.assertNotEqual(res_t.returncode, 0)
                for leak in ("SecretBob", "SecretAlice", "SecretCarol"):
                    self.assertNotIn(leak, res_t.stdout + res_t.stderr)


if __name__ == "__main__":
    unittest.main()
