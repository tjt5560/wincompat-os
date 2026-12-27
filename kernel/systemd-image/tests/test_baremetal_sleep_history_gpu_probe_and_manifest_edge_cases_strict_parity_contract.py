# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB edge-case strict-parity contract tests for
wcos_sleep_check.py, wcos_file_history.py, gpu_timing_probe.py, and build_manifest.py.
"""

from __future__ import annotations

import ast
import errno
import gzip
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
IMG_DIR = REPO_ROOT / "kernel" / "systemd-image"

SLEEP_SCRIPT = IMG_DIR / "wcos_sleep_check.py"
HISTORY_SCRIPT = IMG_DIR / "wcos_file_history.py"
GPU_PROBE_SCRIPT = IMG_DIR / "gpu_timing_probe.py"
MANIFEST_SCRIPT = IMG_DIR / "build_manifest.py"


def _load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run_cli(script: pathlib.Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-W", "error::ResourceWarning", str(script), *args],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


def _make_minimal_rootfs(mod, rootfs: pathlib.Path) -> None:
    for _name, guest_path, _required in mod.COMPONENT_SPECS + mod.DESKTOP_SECURITY_SPECS:
        target = rootfs / guest_path.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        if _name == "wcos-open-gate-config":
            target.write_text('{"enabled": false}\n', encoding="utf-8")
        else:
            target.write_text("placeholder\n", encoding="utf-8")
    link = rootfs / mod.DESKTOP_SECURITY_LINK.lstrip("/")
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(mod.DESKTOP_SECURITY_LINK_TARGET)


class BaremetalSleepHistoryGpuProbeAndManifestEdgeCasesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sleep_mod = _load_module("wcos_sleep_check_bm", SLEEP_SCRIPT)
        cls.hist_mod = _load_module("wcos_file_history_bm", HISTORY_SCRIPT)
        cls.gpu_mod = _load_module("gpu_timing_probe_bm", GPU_PROBE_SCRIPT)
        cls.manifest_mod = _load_module("build_manifest_bm", MANIFEST_SCRIPT)

    # ── 1. wcos_sleep_check.py ──────────────────────────────────────────────

    def test_sleep_check_missing_and_unreadable_sys_power_degrades_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sysfs = pathlib.Path(td) / "sys"
            sysfs.mkdir(parents=True)
            # Missing /sys/power entirely
            res = _run_cli(SLEEP_SCRIPT, ["--sysfs-root", str(sysfs), "--json", "probe"])
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertNotIn("Traceback", res.stderr)
            doc = json.loads(res.stdout)
            self.assertEqual(doc["status"], "unsupported")

            # Unreadable /sys/power (EACCES)
            power = sysfs / "power"
            power.mkdir()
            (power / "state").write_text("mem\n", encoding="utf-8")
            with mock.patch.object(os, "open", side_effect=PermissionError(errno.EACCES, "denied")):
                out = self.sleep_mod.probe_sleep_readiness(sysfs)
            self.assertEqual(out["status"], "unsupported")

    def test_sleep_check_clamps_negative_stats_and_scrubs_last_failed_dev_pii(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sysfs = pathlib.Path(td) / "sys"
            power = sysfs / "power"
            stats = power / "suspend_stats"
            stats.mkdir(parents=True)
            (power / "state").write_text("freeze mem\n", encoding="utf-8")
            (power / "mem_sleep").write_text("[s2idle] deep\n", encoding="utf-8")
            (stats / "success").write_text("-5\n", encoding="utf-8")
            (stats / "fail").write_text("-2\n", encoding="utf-8")
            (stats / "failed_suspend").write_text("-1\n", encoding="utf-8")
            (stats / "failed_resume").write_text("3\n", encoding="utf-8")
            (stats / "last_failed_dev").write_text("/home/alice/usb\x07dev\n", encoding="utf-8")

            out = self.sleep_mod.probe_sleep_readiness(sysfs)
            self.assertEqual(out["suspend_stats"]["success"], 0)
            self.assertEqual(out["suspend_stats"]["fail"], 0)
            self.assertEqual(out["suspend_stats"]["failed_suspend"], 0)
            self.assertEqual(out["suspend_stats"]["failed_resume"], 3)
            self.assertNotIn("alice", out["suspend_stats"]["last_failed_dev"])
            self.assertIn("[REDACTED]", out["suspend_stats"]["last_failed_dev"])
            self.assertNotIn("\x07", out["suspend_stats"]["last_failed_dev"])

    def test_sleep_check_cli_redacts_user_path_pii_on_error(self) -> None:
        res = _run_cli(
            SLEEP_SCRIPT,
            ["--sysfs-root", "/home/alice/../etc", "--json", "probe"],
        )
        self.assertEqual(res.returncode, 2)
        self.assertNotIn("Traceback", res.stderr)
        doc = json.loads(res.stdout)
        self.assertFalse(doc["ok"])
        self.assertNotIn("alice", doc["error"])
        self.assertIn("[REDACTED]", doc["error"])

    # ── 2. wcos_file_history.py ─────────────────────────────────────────────

    def test_file_history_readonly_backup_root_fails_closed_zero_partial_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            data = root / "data"
            data.mkdir()
            (data / "note.txt").write_text("hello\n", encoding="utf-8")
            backup = root / "ro_backup"
            backup.mkdir()

            ro_vfs = mock.Mock(f_flag=getattr(os, "ST_RDONLY", 1))
            with mock.patch.object(os, "statvfs", return_value=ro_vfs):
                with self.assertRaisesRegex(ValueError, "read-only"):
                    self.hist_mod.create_snapshot(data, backup)
            self.assertEqual(list(backup.iterdir()), [])

    def test_file_history_failed_snapshot_leaves_zero_orphan_snapshot_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            data = root / "data"
            data.mkdir()
            (data / "ok.txt").write_text("ok\n", encoding="utf-8")
            backup = root / "backup"
            backup.mkdir()

            with mock.patch.object(
                self.hist_mod.shutil,
                "copyfile",
                side_effect=OSError(errno.ENOSPC, "No space left on device"),
            ):
                with self.assertRaises(OSError):
                    self.hist_mod.create_snapshot(data, backup)

            snaps = backup / "snapshots"
            self.assertEqual(list(snaps.iterdir()) if snaps.exists() else [], [])

    def test_file_history_fat32_exfat_eopnotsupp_and_0444_source_snapshot_and_restore(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            data = root / "data"
            data.mkdir()
            ro_src = data / "readonly.txt"
            ro_src.write_text("payload-444\n", encoding="utf-8")
            os.chmod(ro_src, 0o444)
            backup = root / "backup"
            restore_dest = root / "restore_dest"
            restore_dest.mkdir()

            orig_chmod = os.chmod

            def _fat32_chmod(*_a, **_kw):
                raise OSError(errno.EOPNOTSUPP, "FAT32 chmod unsupported")

            def _fat32_fchmod(*_a, **_kw):
                raise OSError(errno.EOPNOTSUPP, "FAT32 fchmod unsupported")

            def _fat32_copystat(*_a, **_kw):
                raise OSError(errno.EPERM, "FAT32 copystat unsupported")

            try:
                with (
                    mock.patch.object(os, "chmod", side_effect=_fat32_chmod),
                    mock.patch.object(os, "fchmod", side_effect=_fat32_fchmod),
                    mock.patch.object(self.hist_mod.shutil, "copystat", side_effect=_fat32_copystat),
                ):
                    snap = self.hist_mod.create_snapshot(data, backup, label="fat32")
                    self.assertTrue(snap["ok"])
                    rest = self.hist_mod.restore_path(
                        data,
                        backup,
                        snapshot_id=snap["snapshot_id"],
                        rel_path="readonly.txt",
                        dest_root=restore_dest,
                    )
                    self.assertTrue(rest["ok"])
                    self.assertEqual((restore_dest / "readonly.txt").read_text(encoding="utf-8"), "payload-444\n")
            finally:
                orig_chmod(ro_src, 0o600)

    def test_file_history_readonly_restore_dest_fails_closed_and_cli_redacts_pii(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            data = root / "data"
            data.mkdir()
            (data / "doc.txt").write_text("v1\n", encoding="utf-8")
            backup = root / "backup"
            snap = self.hist_mod.create_snapshot(data, backup)

            ro_dest = root / "ro_dest"
            ro_dest.mkdir()
            ro_vfs = mock.Mock(f_flag=getattr(os, "ST_RDONLY", 1))
            with mock.patch.object(os, "statvfs", return_value=ro_vfs):
                with self.assertRaisesRegex(ValueError, "read-only"):
                    self.hist_mod.restore_path(
                        data,
                        backup,
                        snapshot_id=snap["snapshot_id"],
                        rel_path="doc.txt",
                        dest_root=ro_dest,
                    )
            self.assertEqual(list(ro_dest.iterdir()), [])

            # CLI error path with /home/bob PII is scrubbed cleanly
            res = _run_cli(
                HISTORY_SCRIPT,
                [
                    "--data-root",
                    str(data),
                    "--backup-root",
                    str(backup),
                    "--json",
                    "restore",
                    "--snapshot",
                    snap["snapshot_id"],
                    "--path",
                    "doc.txt",
                    "--dest",
                    "/home/bob/../etc",
                ],
            )
            self.assertEqual(res.returncode, 1)
            self.assertNotIn("Traceback", res.stderr)
            doc = json.loads(res.stdout)
            self.assertFalse(doc["ok"])
            self.assertNotIn("bob", doc["error"])
            self.assertIn("[REDACTED]", doc["error"])

    # ── 3. gpu_timing_probe.py ──────────────────────────────────────────────

    def test_gpu_probe_missing_and_eacces_drm_nodes_degrade_cleanly(self) -> None:
        def _eacces(_path: str, _flags: int) -> int:
            raise PermissionError(errno.EACCES, "Permission denied")

        caps = self.gpu_mod.probe_drm_caps(card_path="/dev/dri/card99", open_fn=_eacces)
        self.assertFalse(caps["ok"])
        self.assertIn(f"errno={errno.EACCES}", caps["error"])

        vsync = self.gpu_mod.probe_vsync(card_path="/dev/dri/card99", driver="i915", open_fn=_eacces)
        self.assertFalse(vsync["ok"])
        self.assertIn(f"errno={errno.EACCES}", vsync["error"])

    def test_gpu_probe_corrupt_truncated_config_gz_degrades_without_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            cs = root / "current_clocksource"
            cs.write_text("tsc\n", encoding="utf-8")

            raw_gz = gzip.compress(b"CONFIG_HIGH_RES_TIMERS=y\n" * 20)
            trunc = root / "config.gz"
            trunc.write_bytes(raw_gz[: len(raw_gz) // 2])

            res = self.gpu_mod.probe_timer_readiness(
                clocksource_path=str(cs),
                config_gz_path=str(trunc),
                clock_getres_fn=lambda _cid: 1e-9,
            )
            self.assertFalse(res["ok"])
            self.assertEqual(res["hrtimer"], "unreadable")
            self.assertIn("hrtimer=unreadable", res["error"])

    def test_gpu_probe_cli_redacts_user_path_pii_on_error(self) -> None:
        res = _run_cli(GPU_PROBE_SCRIPT, ["--card", "/home/alice/../dri/card0"])
        self.assertEqual(res.returncode, 2)
        self.assertNotIn("Traceback", res.stderr)
        self.assertNotIn("alice", res.stderr)
        self.assertIn("[REDACTED]", res.stderr)

    # ── 4. build_manifest.py ────────────────────────────────────────────────

    def test_build_manifest_readonly_output_dir_fails_closed_zero_tmp_files_and_redacts_pii(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            rootfs = root / "rootfs"
            _make_minimal_rootfs(self.manifest_mod, rootfs)
            manifest = self.manifest_mod.build_manifest(rootfs)

            ro_out_dir = root / "home" / "carol" / "ro_out"
            ro_out_dir.mkdir(parents=True)
            with mock.patch.object(os, "open", side_effect=OSError(errno.EROFS, "Read-only file system")):
                with self.assertRaises(self.manifest_mod.ManifestError):
                    self.manifest_mod.write_manifest_atomic(ro_out_dir / "manifest.json", manifest)
            self.assertEqual(list(ro_out_dir.iterdir()), [])

            # CLI error path with /home/carol PII is scrubbed cleanly
            res = _run_cli(
                MANIFEST_SCRIPT,
                ["--rootfs", str(rootfs), "--output", str(root / "home" / "carol" / "missing_dir" / "manifest.json")],
            )
            self.assertEqual(res.returncode, 1)
            self.assertNotIn("Traceback", res.stderr)
            self.assertNotIn("carol", res.stderr)
            self.assertIn("[REDACTED]", res.stderr)

    def test_build_manifest_output_directory_collision_and_fat32_fchmod(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            rootfs = root / "rootfs"
            _make_minimal_rootfs(self.manifest_mod, rootfs)
            manifest = self.manifest_mod.build_manifest(rootfs)

            existing_dir = root / "already_a_dir"
            existing_dir.mkdir()
            with self.assertRaises(self.manifest_mod.ManifestError):
                self.manifest_mod.write_manifest_atomic(existing_dir, manifest)

            out_file = root / "manifest.json"
            with mock.patch.object(os, "fchmod", side_effect=OSError(errno.EOPNOTSUPP, "FAT32")):
                self.manifest_mod.write_manifest_atomic(out_file, manifest)
            self.assertTrue(out_file.is_file())
            parsed = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(parsed["schema_version"], self.manifest_mod.SCHEMA_VERSION)

    def test_build_manifest_corrupt_json_and_missing_rootfs_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            rootfs = root / "rootfs"
            rootfs.mkdir()
            corrupt = root / "corrupt.json"
            corrupt.write_text("{truncated", encoding="utf-8")

            res1 = _run_cli(MANIFEST_SCRIPT, ["--verify", str(corrupt), "--rootfs", str(rootfs)])
            self.assertEqual(res1.returncode, 1)
            self.assertNotIn("Traceback", res1.stderr)

            res2 = _run_cli(MANIFEST_SCRIPT, ["--rootfs", str(root / "missing_rootfs"), "--output", str(root / "m.json")])
            self.assertEqual(res2.returncode, 1)
            self.assertNotIn("Traceback", res2.stderr)

    # ── 5. Static hygiene (SPDX + zero network imports) ─────────────────────

    def test_spdx_headers_preserved_and_zero_network_imports(self) -> None:
        expected_spdx = {
            SLEEP_SCRIPT: "SPDX-License-Identifier: MPL-2.0",
            HISTORY_SCRIPT: "SPDX-License-Identifier: MPL-2.0",
            GPU_PROBE_SCRIPT: "SPDX-License-Identifier: MIT",
            MANIFEST_SCRIPT: "SPDX-License-Identifier: MIT",
            pathlib.Path(__file__).resolve(): "SPDX-License-Identifier: MPL-2.0",
        }
        forbidden_mods = {"urllib", "requests", "http", "socket", "ftplib", "smtplib", "httpx", "aiohttp"}
        for path, spdx in expected_spdx.items():
            text = path.read_text(encoding="utf-8")
            self.assertIn(spdx, text[:300], f"missing expected SPDX in {path.name}")
            tree = ast.parse(text, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        self.assertNotIn(top, forbidden_mods, f"forbidden import {alias.name!r} in {path.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".", 1)[0]
                    self.assertNotIn(top, forbidden_mods, f"forbidden import {node.module!r} in {path.name}")


if __name__ == "__main__":
    unittest.main()
