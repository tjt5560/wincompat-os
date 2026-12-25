#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only fail-closed boundary contract for wcos_ab_rollback.py,
wcos_hw_report.py, set_status_gids.py, and gpu_timing_probe.py.

Verifies symlink/ancestor/`..`/`/dev|/proc|/sys` refusal, atomic 0600/0644
writes with zero temp-file residue, IPv4/IPv6/PII scrubbing, strict JSON
(duplicate-key & NaN/Infinity rejection), numeric/path input bounds, SPDX
headers, and zero-network/zero-shell=True AST invariants.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import math
import os
import py_compile
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
IMG_DIR = REPO_ROOT / "kernel" / "systemd-image"

AB_PATH = IMG_DIR / "wcos_ab_rollback.py"
HW_PATH = IMG_DIR / "wcos_hw_report.py"
GIDS_PATH = IMG_DIR / "set_status_gids.py"
GPU_PATH = IMG_DIR / "gpu_timing_probe.py"

FORBIDDEN_NET_MODULES = frozenset({
    "socket",
    "urllib",
    "http",
    "requests",
    "ftplib",
    "smtplib",
    "ssl",
    "xmlrpc",
    "aiohttp",
    "httpx",
})


def _load_mod(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _make_valid_esp(esp: Path) -> None:
    (esp / "loader" / "entries").mkdir(parents=True)
    (esp / "EFI" / "wcos").mkdir(parents=True)
    (esp / "EFI" / "wcos" / "vmlinuz-a").write_bytes(b"kernel-a")
    (esp / "EFI" / "wcos" / "vmlinuz-b").write_bytes(b"kernel-b")
    (esp / "loader" / "loader.conf").write_text("default wcos-*\ntimeout 3\neditor no\n", encoding="utf-8")
    (esp / "loader" / "entries" / "wcos-a.conf").write_text(
        "title WCOS Slot A\nversion 2\nlinux /EFI/wcos/vmlinuz-a\n"
        "options root=PARTUUID=4f68bce3-0000-4000-8000-0000000000a1 ro\n",
        encoding="utf-8",
    )
    (esp / "loader" / "entries" / "wcos-b.conf").write_text(
        "title WCOS Slot B\nversion 1\nlinux /EFI/wcos/vmlinuz-b\n"
        "options root=PARTUUID=4f68bce3-0000-4000-8000-0000000000b2 ro\n",
        encoding="utf-8",
    )


def _make_valid_rootfs(root: Path) -> None:
    (root / "etc" / "wcos" / "security").mkdir(parents=True)
    (root / "etc" / "group").write_text(
        "root:x:0:\nwcos-users:x:991:tester\nwcos-app:x:992:\n",
        encoding="utf-8",
    )
    (root / "etc" / "passwd").write_text(
        "root:x:0:0:root:/root:/bin/sh\nwcos-app:x:992:992:app:/nonexistent:/sbin/nologin\n",
        encoding="utf-8",
    )
    (root / "etc" / "wcos" / "security" / "broker.json").write_text(
        json.dumps({"socket": "/run/wcos/broker.sock", "status_gids": []}) + "\n",
        encoding="utf-8",
    )


class TestAbRollbackHwReportGidsAndGpuProbeBoundaryContract(unittest.TestCase):
    def test_ab_rollback_boundary_guards_strict_json_and_atomic_0600(self) -> None:
        ab = _load_mod(AB_PATH, "wcos_ab_rollback_boundary_test")
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            esp = base / "esp"
            _make_valid_esp(esp)
            state = base / "state" / "rollback.json"
            state.parent.mkdir()

            # Traversal, symlink, symlinked ancestor, and /dev|/proc|/sys refused
            sym_dir = base / "sym_dir"
            sym_dir.symlink_to(state.parent)
            sym_state = base / "sym_state.json"
            sym_state.symlink_to(state)

            bad_states = [
                base / "state" / ".." / "escape.json",
                sym_dir / "rollback.json",
                sym_state,
                Path("/dev/null"),
                Path("/proc/self/environ"),
                Path("/sys/kernel/notes"),
            ]
            for bad in bad_states:
                with self.assertRaises(ValueError, msg=f"expected ValueError for state_file={bad}"):
                    ab.arm_rollback(esp, bad, explicit_slot="a", dry_run=True)

            # Strict JSON rejects duplicate keys and NaN
            dup_state = base / "dup.json"
            dup_state.write_text('{"previous_default": "a", "previous_default": "b"}\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                ab.build_status(esp, explicit_slot="a", state_file=dup_state)

            nan_state = base / "nan.json"
            nan_state.write_text('{"to_version": NaN}\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                ab.build_status(esp, explicit_slot="a", state_file=nan_state)

            # Valid arm_rollback writes atomic 0600 receipt with zero temp residue
            ok, payload = ab.arm_rollback(esp, state, explicit_slot="a", dry_run=False)
            self.assertTrue(ok, payload)
            self.assertEqual(stat.S_IMODE(state.stat().st_mode), 0o600)
            leftover = [p for p in state.parent.iterdir() if ".tmp" in p.name]
            self.assertEqual(leftover, [])

    def test_hw_report_boundary_guards_ipv6_pii_scrub_strict_manifest_and_0600(self) -> None:
        hw = _load_mod(HW_PATH, "wcos_hw_report_boundary_test")
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            real_dir = base / "real"
            real_dir.mkdir()
            sym_dir = base / "sym_dir"
            sym_dir.symlink_to(real_dir)
            sym_out = base / "sym_out.json"
            sym_out.symlink_to(real_dir / "target.json")

            # _check_safe_out_path refuses "..", symlink, symlinked ancestor, /dev|/proc|/sys
            for bad in (
                real_dir / ".." / "escape.json",
                sym_dir / "nested" / "out.json",
                sym_out,
                Path("/dev/null"),
                Path("/proc/self/fd/1"),
                Path("/sys/power/state"),
            ):
                with self.assertRaises(ValueError, msg=f"expected ValueError for out={bad}"):
                    hw._check_safe_out_path(bad)

            # CLI fails fast with exit 2 on traversal/symlinked --out
            proc = subprocess.run(
                [sys.executable, str(HW_PATH), "--out", str(real_dir / ".." / "escape.json")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 2)

            # IPv6 + IPv4 + MAC + UUID + email + serial + home path scrubbing
            dirty = (
                "host=my-workstation ip4=192.168.42.9 ip6=fe80::1a2b:3c4d:5e6f:7890 "
                "ip6b=2001:db8:85a3::8a2e:370:7334 mac=aa:bb:cc:dd:ee:ff "
                "uuid=12345678-1234-5678-1234-567812345678 mail=alice@example.org "
                "serial=SN99887766 path=/home/alice/docs"
            )
            clean = hw.scrub_text(dirty, extra_tokens=("my-workstation", "alice"))
            for leaked in (
                "my-workstation",
                "192.168.42.9",
                "fe80::1a2b:3c4d:5e6f:7890",
                "2001:db8:85a3::8a2e:370:7334",
                "aa:bb:cc:dd:ee:ff",
                "12345678-1234-5678-1234-567812345678",
                "alice@example.org",
                "SN99887766",
                "/home/alice",
            ):
                self.assertNotIn(leaked, clean)

            # Strict firmware manifest JSON rejects duplicate keys, NaN, and symlink
            dup_fw = base / "dup_fw.json"
            dup_fw.write_text('{"schema": "a", "schema": "b"}\n', encoding="utf-8")
            self.assertFalse(hw._read_firmware_manifest_summary(dup_fw)["present"])

            nan_fw = base / "nan_fw.json"
            nan_fw.write_text('{"blob_count": NaN}\n', encoding="utf-8")
            self.assertFalse(hw._read_firmware_manifest_summary(nan_fw)["present"])

            sym_fw = base / "sym_fw.json"
            sym_fw.symlink_to(dup_fw)
            self.assertFalse(hw._read_firmware_manifest_summary(sym_fw)["present"])

            # Atomic 0600 write leaves zero temp residue
            out_file = real_dir / "hw.json"
            hw._write_atomic_0600(out_file, '{"ok": true}\n')
            self.assertEqual(stat.S_IMODE(out_file.stat().st_mode), 0o600)
            self.assertEqual([p for p in real_dir.iterdir() if ".tmp" in p.name], [])

    def test_set_status_gids_boundary_guards_strict_json_and_atomic_write(self) -> None:
        gids = _load_mod(GIDS_PATH, "set_status_gids_boundary_test")
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            root = base / "rootfs"
            _make_valid_rootfs(root)

            # Traversal, symlinked root, and /dev|/proc|/sys refused (exit 1)
            sym_root = base / "sym_root"
            sym_root.symlink_to(root)
            for bad in (
                str(root / ".." / "rootfs"),
                str(sym_root),
                "/dev",
                "/proc",
                "/sys",
            ):
                rc = gids.main([bad])
                self.assertEqual(rc, 1, f"expected exit 1 for root={bad}")

            # Symlinked broker.json refused
            broker = root / "etc" / "wcos" / "security" / "broker.json"
            real_broker = base / "real_broker.json"
            real_broker.write_text('{"status_gids": []}\n', encoding="utf-8")
            broker.unlink()
            broker.symlink_to(real_broker)
            self.assertEqual(gids.main([str(root)]), 1)

            # Duplicate key & NaN broker.json refused
            broker.unlink()
            broker.write_text('{"status_gids": [], "status_gids": [1]}\n', encoding="utf-8")
            self.assertEqual(gids.main([str(root)]), 1)

            broker.write_text('{"status_gids": [NaN]}\n', encoding="utf-8")
            self.assertEqual(gids.main([str(root)]), 1)

            # Malformed wcos-app passwd line refused cleanly (ValueError, not IndexError)
            with self.assertRaises(ValueError):
                gids.group_id("wcos-users:x:991:\n", "wcos-app:x\n")

            # Valid run writes atomically with 0644 and zero temp residue
            broker.write_text('{"socket": "/run/wcos/broker.sock", "status_gids": []}\n', encoding="utf-8")
            self.assertEqual(gids.main([str(root)]), 0)
            self.assertEqual(json.loads(broker.read_text(encoding="utf-8"))["status_gids"], [991])
            self.assertEqual(stat.S_IMODE(broker.stat().st_mode), 0o644)
            self.assertEqual([p for p in broker.parent.iterdir() if ".tmp" in p.name], [])

    def test_gpu_timing_probe_boundary_guards_and_input_validation(self) -> None:
        gpu = _load_mod(GPU_PATH, "gpu_timing_probe_boundary_test")
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            real_file = base / "card0"
            real_file.write_bytes(b"")
            sym_card = base / "sym_card0"
            sym_card.symlink_to(real_file)

            # Traversal and symlink refused on card_path, clocksource_path, config_gz_path
            with self.assertRaises(ValueError):
                gpu.probe_drm_caps(card_path=str(base / ".." / "card0"))
            with self.assertRaises(ValueError):
                gpu.probe_drm_caps(card_path=str(sym_card))
            with self.assertRaises(ValueError):
                gpu.probe_vsync(card_path=str(sym_card))
            with self.assertRaises(ValueError):
                gpu.probe_timer_readiness(clocksource_path=str(base / ".." / "cs"))
            with self.assertRaises(ValueError):
                gpu.probe_timer_readiness(config_gz_path=str(sym_card))

            # Non-finite / out-of-bounds target_fps, frames, and clock_getres refused
            for bad_fps in (0.0, -60.0, math.nan, math.inf, -math.inf, 99999.0, True):
                with self.assertRaises(ValueError, msg=f"expected ValueError for target_fps={bad_fps}"):
                    gpu.probe_frame_pacing(frames=4, target_fps=bad_fps)

            for bad_frames in (-1, 100_000, True):
                with self.assertRaises(ValueError, msg=f"expected ValueError for frames={bad_frames}"):
                    gpu.probe_frame_pacing(frames=bad_frames, target_fps=60.0)

            with self.assertRaises(ValueError):
                gpu.probe_timer_readiness(
                    clocksource_path=str(real_file),
                    config_gz_path=str(base / "missing.gz"),
                    clock_getres_fn=lambda _c: math.nan,
                )

            # detect_drm_driver fails closed on traversal/slash/NUL
            self.assertEqual(gpu.detect_drm_driver("../etc"), "unknown")
            self.assertEqual(gpu.detect_drm_driver("card0/../../x"), "unknown")
            self.assertEqual(gpu.detect_drm_driver("card0\x00"), "unknown")

            # CLI exits 2 cleanly on invalid --card or --target-fps
            proc = subprocess.run(
                [sys.executable, str(GPU_PATH), "--card", str(base / ".." / "card0")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 2)
            proc2 = subprocess.run(
                [sys.executable, str(GPU_PATH), "--card", str(real_file), "--target-fps", "nan"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc2.returncode, 2)

    def test_spdx_py_compile_zero_network_and_zero_shell_true(self) -> None:
        self_path = Path(__file__).resolve()
        for path in (AB_PATH, HW_PATH, GIDS_PATH, GPU_PATH, self_path):
            py_compile.compile(str(path), doraise=True)
            src = path.read_text(encoding="utf-8")
            head = "\n".join(src.splitlines()[:5])
            if path == GPU_PATH:
                self.assertIn("SPDX-License-Identifier:", head)
            else:
                self.assertIn("SPDX-License-Identifier: MPL-2.0", head)
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES, str(path))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES, str(path))
                elif isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            self.fail(f"shell=True forbidden in {path}")


if __name__ == "__main__":
    unittest.main()
