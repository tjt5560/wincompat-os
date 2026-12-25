#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline TOCTOU, symlink/FIFO/size-cap,
read-only dir, and PII-scrubbing strict parity contract for:

- kernel/systemd-image/wcos-hwcheck.py
- kernel/systemd-image/set_status_gids.py
- kernel/systemd-image/wcos_hw_report.py
- kernel/systemd-image/wcos_system_check.py
"""

from __future__ import annotations

import ast
import errno
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[3]
IMG_DIR = REPO_ROOT / "kernel" / "systemd-image"

HWCHECK_PATH = IMG_DIR / "wcos-hwcheck.py"
STATUS_GIDS_PATH = IMG_DIR / "set_status_gids.py"
HW_REPORT_PATH = IMG_DIR / "wcos_hw_report.py"
SYSTEM_CHECK_PATH = IMG_DIR / "wcos_system_check.py"

FORBIDDEN_NET_MODULES = frozenset({
    "http",
    "urllib",
    "urllib3",
    "requests",
    "httpx",
    "aiohttp",
    "socket",
    "ssl",
    "ftplib",
    "smtplib",
    "xmlrpc",
})


def _load_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestBaremetalHwcheckStatusGidsHwReportAndSystemCheckToctouContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.hwcheck = _load_module(HWCHECK_PATH, "_wcos_hwcheck_toctou_mod")
        cls.status_gids = _load_module(STATUS_GIDS_PATH, "_wcos_status_gids_toctou_mod")
        cls.hw_report = _load_module(HW_REPORT_PATH, "_wcos_hw_report_toctou_mod")
        cls.system_check = _load_module(SYSTEM_CHECK_PATH, "_wcos_system_check_toctou_mod")

    # ── 1. wcos-hwcheck.py ────────────────────────────────────────────────────

    def test_hwcheck_efivar_symlink_fifo_oversized_and_missing_sys_proc_dmi(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            efi_vars = root / "sys" / "firmware" / "efi" / "efivars"
            efi_vars.mkdir(parents=True)
            sb_name = f"SecureBoot-{self.hwcheck.EFI_GLOBAL_GUID}"
            sb_path = efi_vars / sb_name

            # FIFO must not block (O_NONBLOCK + fstat(S_ISREG) rejects it)
            os.mkfifo(sb_path)
            fw_fifo = self.hwcheck.inspect_firmware(root / "sys")
            self.assertEqual(fw_fifo["secure_boot"], "unknown")
            sb_path.unlink()

            # Symlink must be refused by O_NOFOLLOW
            target = root / "real_sb"
            target.write_bytes(b"\x06\x00\x00\x00\x01")
            sb_path.symlink_to(target)
            fw_sym = self.hwcheck.inspect_firmware(root / "sys")
            self.assertEqual(fw_sym["secure_boot"], "unknown")
            sb_path.unlink()

            # Oversized (>4096 bytes) must be refused cleanly
            sb_path.write_bytes(b"\x06\x00\x00\x00\x01" + b"\x00" * 5000)
            fw_big = self.hwcheck.inspect_firmware(root / "sys")
            self.assertEqual(fw_big["secure_boot"], "unknown")

            # Missing /sys, /proc, DMI paths degrade cleanly without traceback
            rep = self.hwcheck.run_preflight(
                sysfs_dir=root / "no-sys",
                proc_dir=root / "no-proc",
                dev_dir=root / "no-dev",
                disk_path=root,
                min_ram_mib=1536,
                min_disk_gib=1.0,
            )
            self.assertIn("preflight_status", rep)
            self.assertIn("firmware", rep)

    def test_hwcheck_cli_scrubs_user_path_pii_on_error(self) -> None:
        # Traversal path under /home/alicefake must fail closed with exit 2 and scrubbed PII
        bad_path = "/home/alicefake/../etc"
        for extra in ([], ["--json"]):
            proc = subprocess.run(
                [sys.executable, str(HWCHECK_PATH), "--proc", bad_path, *extra],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(proc.returncode, 2)
            combined = proc.stdout + proc.stderr
            self.assertNotIn("Traceback", combined)
            self.assertNotIn("alicefake", combined)
            if "--json" in extra:
                payload = json.loads(proc.stdout)
                self.assertFalse(payload["ok"])
                self.assertNotIn("alicefake", payload["error"])

    # ── 2. set_status_gids.py ─────────────────────────────────────────────────

    def test_status_gids_symlink_fifo_readonly_0555_fat32_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sec_dir = root / "etc" / "wcos" / "security"
            sec_dir.mkdir(parents=True)
            (root / "etc" / "group").write_text("wcos-users:x:990:\n", encoding="utf-8")
            (root / "etc" / "passwd").write_text("wcos:x:1000:990::/home/wcos:/bin/sh\n", encoding="utf-8")
            broker_path = sec_dir / "broker.json"
            broker_path.write_text('{"status_gids": [1]}\n', encoding="utf-8")

            # Read-only 0o555 output dir must fail closed with zero .tmp residue
            os.chmod(sec_dir, 0o555)
            try:
                proc = subprocess.run(
                    [sys.executable, str(STATUS_GIDS_PATH), str(root)],
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertEqual(proc.returncode, 1)
                self.assertNotIn("Traceback", proc.stderr)
                tmps = list(sec_dir.glob(".*.tmp"))
                self.assertEqual(tmps, [])
                self.assertEqual(json.loads(broker_path.read_text(encoding="utf-8")), {"status_gids": [1]})
            finally:
                os.chmod(sec_dir, 0o755)

            # FIFO /etc/group must be refused without hanging
            fifo_root = root / "fifo_root"
            (fifo_root / "etc").mkdir(parents=True)
            os.mkfifo(fifo_root / "etc" / "group")
            with self.assertRaises(ValueError):
                self.status_gids._read_regular_text(fifo_root / "etc" / "group", "etc/group")

            # FAT32/exFAT EPERM on os.fchmod must be tolerated
            writable_broker = root / "writable_broker.json"
            writable_broker.write_text('{"status_gids": []}\n', encoding="utf-8")
            with mock.patch("os.fchmod", side_effect=OSError(errno.EPERM, "Operation not permitted")):
                self.status_gids._write_atomic_text(writable_broker, '{"status_gids": [990]}\n')
            self.assertEqual(json.loads(writable_broker.read_text(encoding="utf-8")), {"status_gids": [990]})

            # CLI stderr must scrub /home/<user> PII
            proc_pii = subprocess.run(
                [sys.executable, str(STATUS_GIDS_PATH), "/home/bobfake/nope"],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(proc_pii.returncode, 1)
            self.assertNotIn("Traceback", proc_pii.stderr)
            self.assertNotIn("bobfake", proc_pii.stderr)

    # ── 3. wcos_hw_report.py ──────────────────────────────────────────────────

    def test_hw_report_cmdline_fifo_symlink_readonly_0555_fat32_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proc_dir = root / "proc"
            proc_dir.mkdir()
            sys_dir = root / "sys"
            sys_dir.mkdir()

            # FIFO /proc/cmdline must not hang
            cmdline_path = proc_dir / "cmdline"
            os.mkfifo(cmdline_path)
            self.assertEqual(self.hw_report._read_cmdline_safe(cmdline_path), "")
            cmdline_path.unlink()

            # Symlink /proc/cmdline must be refused
            secret = root / "secret.txt"
            secret.write_text("root=UUID=secret\n", encoding="utf-8")
            cmdline_path.symlink_to(secret)
            self.assertEqual(self.hw_report._read_cmdline_safe(cmdline_path), "")
            cmdline_path.unlink()

            # Oversized /proc/cmdline must be refused
            cmdline_path.write_text("a" * 70000, encoding="utf-8")
            self.assertEqual(self.hw_report._read_cmdline_safe(cmdline_path), "")
            cmdline_path.unlink()

            # Missing /sys, /proc, DMI paths degrade cleanly
            report = self.hw_report.collect_hw_report(
                proc_dir=root / "missing-proc",
                sysfs_dir=root / "missing-sys",
                dev_dir=root / "missing-dev",
            )
            self.assertIn("schema", report)

            # 0o555 read-only --out dir fails closed with zero .tmp residue
            ro_dir = root / "ro_report"
            ro_dir.mkdir()
            os.chmod(ro_dir, 0o555)
            try:
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(HW_REPORT_PATH),
                        "--proc",
                        str(root / "missing-proc"),
                        "--sysfs",
                        str(root / "missing-sys"),
                        "--dev",
                        str(root / "missing-dev"),
                        "--out",
                        str(ro_dir / "hw.json"),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertEqual(proc.returncode, 2)
                self.assertNotIn("Traceback", proc.stderr)
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o755)

            # FAT32/exFAT EPERM on os.fchmod must be tolerated
            out_file = root / "fat32_hw.json"
            with mock.patch("os.fchmod", side_effect=OSError(errno.EPERM, "Operation not permitted")):
                self.hw_report._write_atomic_0600(out_file, '{"ok": true}\n')
            self.assertEqual(json.loads(out_file.read_text(encoding="utf-8")), {"ok": True})

            # CLI stderr must scrub /home/<user> PII
            proc_pii = subprocess.run(
                [
                    sys.executable,
                    str(HW_REPORT_PATH),
                    "--out",
                    "/home/carolfake/../bad.json",
                ],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(proc_pii.returncode, 2)
            self.assertNotIn("Traceback", proc_pii.stderr)
            self.assertNotIn("carolfake", proc_pii.stderr)

    # ── 4. wcos_system_check.py ───────────────────────────────────────────────

    def test_system_check_toctou_fifo_symlink_readonly_0555_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            # FIFO and symlink must be refused by _read_small_text without blocking
            fifo_p = root / "modules.fifo"
            os.mkfifo(fifo_p)
            self.assertEqual(self.system_check._read_small_text(fifo_p), "")

            real_p = root / "real.txt"
            real_p.write_text("hello", encoding="utf-8")
            sym_p = root / "sym.txt"
            sym_p.symlink_to(real_p)
            self.assertEqual(self.system_check._read_small_text(sym_p), "")

            big_p = root / "big.txt"
            big_p.write_text("x" * 1024, encoding="utf-8")
            self.assertEqual(self.system_check._read_small_text(big_p, max_bytes=64), "")

            # 0o555 read-only dir must be rejected by _is_writable_safe_dir and --out-dir
            ro_dir = root / "ro_out"
            ro_dir.mkdir()
            os.chmod(ro_dir, 0o555)
            try:
                self.assertFalse(self.system_check._is_writable_safe_dir(ro_dir))
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(SYSTEM_CHECK_PATH),
                        "--out-dir",
                        str(ro_dir),
                        "--sysfs-root",
                        str(root / "no-sys"),
                        "--proc-root",
                        str(root / "no-proc"),
                        "--dev-root",
                        str(root / "no-dev"),
                        "--no-hooks",
                        "--json",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertEqual(proc.returncode, 2)
                self.assertNotIn("Traceback", proc.stdout + proc.stderr)
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o755)

            # CLI stderr and JSON error must scrub /home/<user> PII
            for extra in ([], ["--json"]):
                proc_pii = subprocess.run(
                    [
                        sys.executable,
                        str(SYSTEM_CHECK_PATH),
                        "--out-dir",
                        "/home/davefake/../out",
                        *extra,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertEqual(proc_pii.returncode, 2)
                combined = proc_pii.stdout + proc_pii.stderr
                self.assertNotIn("Traceback", combined)
                self.assertNotIn("davefake", combined)

    # ── 5. SPDX + Zero Network Imports Parity ─────────────────────────────────

    def test_spdx_mpl20_and_zero_network_imports(self) -> None:
        targets = [
            HWCHECK_PATH,
            STATUS_GIDS_PATH,
            HW_REPORT_PATH,
            SYSTEM_CHECK_PATH,
            Path(__file__).resolve(),
        ]
        for path in targets:
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:512], f"Missing MPL-2.0 SPDX in {path}")
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"Forbidden import {alias.name} in {path}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"Forbidden import {node.module} in {path}")


if __name__ == "__main__":
    unittest.main()
