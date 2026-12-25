#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed strict parity contract for:

- kernel/preview/generate-release-notes.sh
- kernel/preview/package-vm-preview.sh
- kernel/preview/run-wcos-vm.sh
- kernel/preview/verify-preview-release.sh
"""

from __future__ import annotations

import ast
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
PREVIEW_DIR = REPO_ROOT / "kernel" / "preview"

GEN_NOTES = PREVIEW_DIR / "generate-release-notes.sh"
PKG_PREVIEW = PREVIEW_DIR / "package-vm-preview.sh"
RUN_VM = PREVIEW_DIR / "run-wcos-vm.sh"
VERIFY_REL = PREVIEW_DIR / "verify-preview-release.sh"

ALL_SCRIPTS = (GEN_NOTES, PKG_PREVIEW, RUN_VM, VERIFY_REL)

FORBIDDEN_NET_SHELL_RE = re.compile(r"(?:^|[;&|(\s])(curl|wget|nc|ncat|netcat|scp|rsync|ftp)\b")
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


class TestPreviewReleaseScriptsFailClosedContract(unittest.TestCase):
    # ── 1. Shell strict-mode, syntax, SPDX, and zero-network invariants ───────

    def test_scripts_strict_mode_syntax_spdx_and_zero_network(self) -> None:
        for script in ALL_SCRIPTS:
            src = script.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:512], f"Missing MPL-2.0 SPDX in {script.name}")
            self.assertIn("set -euo pipefail", src, f"Missing strict mode in {script.name}")
            self.assertIn("umask 077", src, f"Missing umask 077 in {script.name}")
            for lineno, line in enumerate(src.splitlines(), 1):
                stripped = line.lstrip()
                if stripped.startswith("#"):
                    continue
                self.assertIsNone(
                    FORBIDDEN_NET_SHELL_RE.search(line),
                    f"Forbidden network tool in {script.name}:{lineno}: {line}",
                )
            proc = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, timeout=15)
            self.assertEqual(proc.returncode, 0, f"bash -n failed for {script.name}: {proc.stderr}")

        # Self SPDX + zero network imports
        self_path = Path(__file__).resolve()
        self_src = self_path.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", self_src[:512])
        tree = ast.parse(self_src, filename=str(self_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES)

    # ── 2. generate-release-notes.sh ──────────────────────────────────────────

    def test_generate_release_notes_readonly_oversized_sidecar_fifo_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ro_dir = root / "ro_out"
            ro_dir.mkdir()
            fake_arc = root / "wcos-vm-preview-systemd-0.1.0.tar.gz"
            fake_arc.write_bytes(b"not-a-tar")
            sidecar = root / "wcos-vm-preview-systemd-0.1.0.tar.gz.sha256"

            # 0o555 read-only --output parent dir fails closed with exit 2 and zero temp files
            os.chmod(ro_dir, 0o555)
            try:
                proc = subprocess.run(
                    ["bash", str(GEN_NOTES), "--output", str(ro_dir / "NOTES.md"), str(fake_arc)],
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertEqual(proc.returncode, 2)
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o755)

            # FIFO sidecar must be refused without hanging
            os.mkfifo(sidecar)
            proc_fifo = subprocess.run(
                ["bash", str(GEN_NOTES), str(fake_arc)],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertNotEqual(proc_fifo.returncode, 0)
            sidecar.unlink()

            # Oversized (>64 KiB) sidecar must be refused cleanly
            sidecar.write_bytes(b"0" * 70000)
            proc_big = subprocess.run(
                ["bash", str(GEN_NOTES), str(fake_arc)],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(proc_big.returncode, 1)
            self.assertIn("64 KiB", proc_big.stderr)

            # Traversal path under /home/<user> scrubs user PII from stderr
            proc_pii = subprocess.run(
                ["bash", str(GEN_NOTES), "--output", "/home/alicefake/../notes.md", str(fake_arc)],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(proc_pii.returncode, 2)
            self.assertNotIn("alicefake", proc_pii.stderr)

    # ── 3. package-vm-preview.sh ──────────────────────────────────────────────

    def test_package_vm_preview_readonly_outdir_unsafe_version_fifo_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ro_out = root / "ro_out"
            ro_out.mkdir()
            fake_img = root / "fake.img"
            fake_img.write_bytes(b"\x00" * 4096)

            # 0o555 read-only --out-dir fails closed with exit 2 and zero partial dirs
            os.chmod(ro_out, 0o555)
            try:
                proc = subprocess.run(
                    [
                        "bash",
                        str(PKG_PREVIEW),
                        "--raw",
                        "--no-tar",
                        "--image",
                        str(fake_img),
                        "--out-dir",
                        str(ro_out),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertEqual(proc.returncode, 2)
                self.assertEqual(list(ro_out.iterdir()), [])
            finally:
                os.chmod(ro_out, 0o755)

            # Unsafe --version with '/' or '..' refused with exit 2
            for bad_ver in ("../evil", "1.0/bad", "1.0 bad"):
                proc_v = subprocess.run(
                    [
                        "bash",
                        str(PKG_PREVIEW),
                        "--dry-run",
                        "--raw",
                        "--no-tar",
                        "--version",
                        bad_ver,
                        "--image",
                        str(fake_img),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertEqual(proc_v.returncode, 2)

            # FIFO --image refused without hanging
            fifo_img = root / "fifo.img"
            os.mkfifo(fifo_img)
            proc_fifo = subprocess.run(
                ["bash", str(PKG_PREVIEW), "--raw", "--no-tar", "--image", str(fifo_img)],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(proc_fifo.returncode, 2)

            # PII scrubbed on stderr for traversal under /home/<user>
            proc_pii = subprocess.run(
                ["bash", str(PKG_PREVIEW), "--out-dir", "/home/bobfake/../out"],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(proc_pii.returncode, 2)
            self.assertNotIn("bobfake", proc_pii.stderr)

    # ── 4. run-wcos-vm.sh ─────────────────────────────────────────────────────

    def test_run_wcos_vm_readonly_persist_serial_sha256sums_fifo_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ro_dir = root / "ro_dir"
            ro_dir.mkdir()
            fake_img = root / "wcos-systemd.img"
            fake_img.write_bytes(b"\x00" * 1024)

            # 0o555 read-only --persist and --serial-log parent dir fail closed with exit 2
            os.chmod(ro_dir, 0o555)
            try:
                proc_p = subprocess.run(
                    ["bash", str(RUN_VM), "--check", "--persist", str(ro_dir), str(fake_img)],
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertEqual(proc_p.returncode, 2)
                self.assertEqual(list(ro_dir.iterdir()), [])

                proc_s = subprocess.run(
                    ["bash", str(RUN_VM), "--check", "--serial-log", str(ro_dir / "boot.log"), str(fake_img)],
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertEqual(proc_s.returncode, 2)
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o755)

            # Isolated copy next to a FIFO SHA256SUMS must refuse without hanging
            iso_dir = root / "bundle"
            iso_dir.mkdir()
            launcher = iso_dir / "run-wcos-vm.sh"
            shutil.copy2(RUN_VM, launcher)
            (iso_dir / "wcos-systemd.img").write_bytes(b"\x00" * 1024)
            os.mkfifo(iso_dir / "SHA256SUMS")
            proc_sum_fifo = subprocess.run(
                ["bash", str(launcher), "--check"],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(proc_sum_fifo.returncode, 2)
            (iso_dir / "SHA256SUMS").unlink()

            # Oversized (>1 MiB) SHA256SUMS must be refused with exit 2
            (iso_dir / "SHA256SUMS").write_bytes(b"0" * (1024 * 1024 + 32))
            proc_sum_big = subprocess.run(
                ["bash", str(launcher), "--check"],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(proc_sum_big.returncode, 2)

            # PII scrubbed on stderr for traversal under /home/<user>
            proc_pii = subprocess.run(
                ["bash", str(RUN_VM), "--persist", "/home/carolfake/../persist"],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(proc_pii.returncode, 2)
            self.assertNotIn("carolfake", proc_pii.stderr)

    # ── 5. verify-preview-release.sh ──────────────────────────────────────────

    def test_verify_preview_release_oversized_sidecar_fifo_safe_tar_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_arc = root / "wcos-vm-preview-systemd-0.1.0.tar.gz"
            fake_arc.write_bytes(b"not-a-tar")
            sidecar = root / "wcos-vm-preview-systemd-0.1.0.tar.gz.sha256"

            # FIFO sidecar refused without hanging
            os.mkfifo(sidecar)
            proc_fifo = subprocess.run(
                ["bash", str(VERIFY_REL), "--skip-launcher-check", str(fake_arc)],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertNotEqual(proc_fifo.returncode, 0)
            sidecar.unlink()

            # Oversized (>64 KiB) sidecar refused cleanly
            sidecar.write_bytes(b"0" * 70000)
            proc_big = subprocess.run(
                ["bash", str(VERIFY_REL), "--skip-launcher-check", str(fake_arc)],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertNotEqual(proc_big.returncode, 0)
            self.assertIn("64 KiB", proc_big.stderr)

            # PII scrubbed on stderr for traversal under /home/<user>
            proc_pii = subprocess.run(
                ["bash", str(VERIFY_REL), "/home/davefake/../bundle"],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(proc_pii.returncode, 2)
            self.assertNotIn("davefake", proc_pii.stderr)

        # Static guard check for safe tar extraction and bounded reads
        vsrc = VERIFY_REL.read_text(encoding="utf-8")
        self.assertIn("--no-same-owner --no-same-permissions", vsrc)
        self.assertIn("1048576", vsrc)
        self.assertNotIn("json.load(open(", vsrc)


if __name__ == "__main__":
    unittest.main()
