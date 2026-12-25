#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 WCOS contributors
"""Cross-script bare-metal Live USB & offline fail-closed audit contract for
kernel/systemd-image/ and kernel/preview/ (host-only, zero network, zero QEMU)."""

from __future__ import annotations

import ast
import importlib.util
import os
import sys
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SYSTEMD_IMG = REPO / "kernel" / "systemd-image"
PREVIEW = REPO / "kernel" / "preview"

NET_PY_IMPORTS = {
    "urllib",
    "urllib3",
    "requests",
    "httpx",
    "http",
    "ftplib",
    "smtplib",
    "aiohttp",
}
NET_SH_RE = re.compile(
    r"(?m)^[^#]*\b(curl|wget|nc|ncat|ssh|scp|rsync|ftp|telnet)\b"
)
ALLOWED_SPDX = {"MPL-2.0", "MIT"}


def _tracked_non_test_scripts() -> list[Path]:
    out = subprocess.check_output(
        ["git", "ls-files", "kernel/systemd-image/", "kernel/preview/"],
        cwd=str(REPO),
        text=True,
    )
    scripts: list[Path] = []
    for rel in out.splitlines():
        if "/tests/" in rel:
            continue
        p = REPO / rel
        if not p.is_file():
            continue
        head = p.read_bytes()[:64]
        if head.startswith(b"#!") or rel.endswith((".sh", ".py")):
            scripts.append(p)
    return scripts


def _load_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestCrossScriptStaticAudit(unittest.TestCase):
    def test_all_tracked_scripts_have_spdx_valid_syntax_and_zero_network(self) -> None:
        scripts = _tracked_non_test_scripts()
        self.assertGreaterEqual(len(scripts), 40)
        for p in scripts:
            rel = str(p.relative_to(REPO))
            with self.subTest(script=rel):
                text = p.read_text(encoding="utf-8")
                lines = text.splitlines()
                shebang = lines[0] if lines else ""
                m = re.search(r"SPDX-License-Identifier:\s*(\S+)", text[:400])
                self.assertIsNotNone(m, f"missing SPDX header in {rel}")
                assert m is not None
                self.assertIn(m.group(1), ALLOWED_SPDX, f"unexpected SPDX in {rel}")

                if p.suffix == ".py" or "python" in shebang:
                    tree = ast.parse(text, filename=rel)
                    for node in ast.walk(tree):
                        if isinstance(node, ast.Import):
                            for alias in node.names:
                                self.assertNotIn(
                                    alias.name.split(".")[0],
                                    NET_PY_IMPORTS,
                                    f"network import {alias.name} in {rel}",
                                )
                        elif isinstance(node, ast.ImportFrom) and node.module:
                            self.assertNotIn(
                                node.module.split(".")[0],
                                NET_PY_IMPORTS,
                                f"network import {node.module} in {rel}",
                            )
                elif p.suffix == ".sh" or "sh" in shebang:
                    self.assertIsNone(
                        NET_SH_RE.search(text),
                        f"network command in {rel}",
                    )
                    shell_cmd = "bash" if "bash" in shebang else "sh"
                    r = subprocess.run(
                        [shell_cmd, "-n", str(p)],
                        text=True,
                        capture_output=True,
                        timeout=15,
                        check=False,
                    )
                    self.assertEqual(r.returncode, 0, f"{rel}: {r.stderr}")

    def test_all_systemd_image_dot_sh_have_baremetal_helpers(self) -> None:
        out = subprocess.check_output(
            ["git", "ls-files", "kernel/systemd-image/*.sh", "kernel/systemd-image/*/*.sh"],
            cwd=str(REPO),
            text=True,
        )
        sh_files = [REPO / rel for rel in out.splitlines() if "/tests/" not in rel]
        self.assertGreaterEqual(len(sh_files), 12)
        for p in sh_files:
            rel = str(p.relative_to(REPO))
            with self.subTest(script=rel):
                text = p.read_text(encoding="utf-8")
                self.assertIn("set -euo pipefail", text[:2500])
                for helper in (
                    "_scrub_path()",
                    "_reject_readonly_dir()",
                    "_reject_unreadable_file()",
                    "_reject_unsafe_path()",
                ):
                    self.assertIn(helper, text, f"{rel} missing {helper}")


class TestLiveBareMetalReadOnlyAndPiiParity(unittest.TestCase):
    def test_readonly_0o555_refused_with_zero_residue_across_live_clis(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            ro_dir = tdp / "ro_out"
            ro_dir.mkdir()
            os.chmod(ro_dir, 0o555)

            data_dir = tdp / "data"
            (data_dir / "Documents").mkdir(parents=True)
            (data_dir / "Documents" / "note.txt").write_text("ok\n", encoding="utf-8")

            dummy_log = tdp / "serial.log"
            dummy_log.write_text("boot\n", encoding="utf-8")

            cases = [
                (
                    "wcos_live_persistence.py init",
                    ["python3", str(SYSTEMD_IMG / "wcos_live_persistence.py"), "--persist-root", str(ro_dir), "init"],
                ),
                (
                    "wcos_file_history.py snapshot",
                    ["python3", str(SYSTEMD_IMG / "wcos_file_history.py"), "--data-root", str(data_dir), "--backup-root", str(ro_dir), "snapshot"],
                ),
                (
                    "wcos_hw_report.py --out",
                    ["python3", str(SYSTEMD_IMG / "wcos_hw_report.py"), "--out", str(ro_dir / "hw.json")],
                ),
                (
                    "wcos_system_check.py --out-dir",
                    ["python3", str(SYSTEMD_IMG / "wcos_system_check.py"), "--out-dir", str(ro_dir)],
                ),
                (
                    "host-watch.py",
                    ["python3", str(SYSTEMD_IMG / "host-watch.py"), "MARKER", str(dummy_log), str(ro_dir / "out.txt")],
                ),
                (
                    "stall-watch.py",
                    ["python3", str(SYSTEMD_IMG / "stall-watch.py"), str(tdp / "s.sock"), str(dummy_log), "1", "2", str(ro_dir / "out.txt")],
                ),
            ]
            try:
                for label, cmd in cases:
                    with self.subTest(case=label):
                        r = subprocess.run(
                            cmd,
                            text=True,
                            capture_output=True,
                            timeout=20,
                            check=False,
                        )
                        self.assertNotEqual(r.returncode, 0, f"{label} unexpectedly succeeded on 0o555 dir")
                        self.assertNotIn("Traceback", r.stderr)
                        self.assertEqual(list(ro_dir.iterdir()), [], f"{label} left residue in 0o555 dir")

                # Verify _is_readonly_fs detects 0o555 in stage_firmware and wcos_ab_rollback
                for mod_file, mod_name in (
                    (SYSTEMD_IMG / "stage_firmware.py", "wcos_stage_fw_audit"),
                    (SYSTEMD_IMG / "wcos_ab_rollback.py", "wcos_ab_rb_audit"),
                ):
                    mod = _load_module(mod_file, mod_name)
                    self.assertTrue(mod._is_readonly_fs(ro_dir), f"{mod_file.name} missed 0o555 dir")
            finally:
                os.chmod(ro_dir, 0o755)

    def test_pii_scrubbed_and_zero_tracebacks_on_invalid_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            cases = [
                ["python3", str(SYSTEMD_IMG / "wcos_live_persistence.py"), "--persist-root", "/home/audit_secret_user/../p", "status"],
                ["python3", str(SYSTEMD_IMG / "wcos_ab_rollback.py"), "--esp-dir", "/home/audit_secret_user/../efi", "status"],
                ["python3", str(SYSTEMD_IMG / "wcos_hw_report.py"), "--out", "/home/audit_secret_user/../hw.json"],
                ["python3", str(SYSTEMD_IMG / "wcos_system_check.py"), "--out-dir", "/home/audit_secret_user/../out"],
                ["python3", str(SYSTEMD_IMG / "stage_firmware.py"), "verify", "--firmware-dir", "/home/audit_secret_user/../fw"],
                ["python3", str(SYSTEMD_IMG / "wcos-hwcheck.py"), "--sysfs", "/home/audit_secret_user/../sys"],
                ["python3", str(SYSTEMD_IMG / "gpu_timing_probe.py"), "--card", "/home/audit_secret_user/../card0"],
                ["python3", str(SYSTEMD_IMG / "set_status_gids.py"), "/home/audit_secret_user/../rootfs"],
                ["python3", str(SYSTEMD_IMG / "host-watch.py"), "MARKER", "/home/audit_secret_user/../serial.log", str(tdp / "o.txt")],
                ["python3", str(SYSTEMD_IMG / "stall-watch.py"), str(tdp / "s.sock"), "/home/audit_secret_user/../serial.log", "1", "2", str(tdp / "o.txt")],
                ["bash", str(SYSTEMD_IMG / "build-image.sh"), "--extra-units", "/home/audit_secret_user/../u"],
                ["bash", str(SYSTEMD_IMG / "virtio-gpu-test.sh"), "--check-logs", "/home/audit_secret_user/../s.log"],
            ]
            for cmd in cases:
                with self.subTest(cmd=Path(cmd[1]).name):
                    r = subprocess.run(
                        cmd,
                        text=True,
                        capture_output=True,
                        timeout=20,
                        check=False,
                    )
                    self.assertNotEqual(r.returncode, 0)
                    self.assertNotIn("Traceback", r.stderr)
                    self.assertNotIn("audit_secret_user", r.stderr)
                    self.assertNotIn("audit_secret_user", r.stdout)


if __name__ == "__main__":
    unittest.main()
