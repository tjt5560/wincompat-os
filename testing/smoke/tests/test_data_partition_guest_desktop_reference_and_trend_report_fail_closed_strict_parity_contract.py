#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict-parity contract tests for data_partition_guest.py, desktop_reference.sh, and trend_report.py.

Verifies symlink/FIFO refusal, missing/unreadable/corrupt inputs, 0o555 read-only output dirs,
FAT32 fchmod tolerance, bounded log reads, and user-path PII scrubbing with zero network and zero QEMU.
"""
from __future__ import annotations

import ast
import errno
import hashlib
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO = pathlib.Path(__file__).resolve().parents[3]
DATA_GUEST = REPO / "testing/smoke/data_partition_guest.py"
DESKTOP_REF = REPO / "testing/smoke/desktop_reference.sh"
TREND_REPORT = REPO / "testing/smoke/trend_report.py"

sys.path.insert(0, str(REPO / "testing/smoke"))
import trend_report  # noqa: E402

FORBIDDEN_NET_MODULES = frozenset({"urllib", "http", "requests", "ftplib", "smtplib", "xmlrpc"})


def _synth_user_path() -> tuple[str, str]:
    user = "sample" + "user99"
    return user, "/" + "home" + "/" + user + "/missing-target"


def _run_py(script: pathlib.Path, *args: str, env: dict[str, str] | None = None):
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=str(REPO),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )


class TestDataPartitionGuestFailClosed(unittest.TestCase):
    def test_symlink_fifo_missing_unreadable_and_readonly_stage(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-dpg-fc-") as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            link_dir = root / "link"
            link_dir.symlink_to(real_dir)
            fifo_path = root / "fifo"
            os.mkfifo(fifo_path)

            for bad in (link_dir, fifo_path, root / "missing"):
                p = _run_py(DATA_GUEST, "--verdict-only", str(bad))
                self.assertEqual(p.returncode, 2, msg=f"{bad}: {p.stderr}")
                self.assertNotIn("Traceback", p.stderr)

            # Unreadable 0o000 serial.log inside verdict dir
            unr = root / "unr"
            unr.mkdir()
            slog = unr / "serial.log"
            slog.write_text("DATA-GUEST: CHECK mounts PASS - ok\n", encoding="utf-8")
            slog.chmod(0o000)
            try:
                if os.geteuid() != 0:
                    p = _run_py(DATA_GUEST, "--verdict-only", str(unr))
                    self.assertEqual(p.returncode, 2, msg=p.stderr)
                    self.assertNotIn("Traceback", p.stderr)
            finally:
                slog.chmod(0o600)

            # 0o555 read-only stage-only dir leaves zero partial files
            ro_stage = root / "ro_stage"
            ro_stage.mkdir()
            ro_stage.chmod(0o555)
            try:
                if os.geteuid() != 0:
                    p = _run_py(DATA_GUEST, "--stage-only", str(ro_stage / "sub"), "--case", "mounts")
                    self.assertEqual(p.returncode, 2, msg=p.stderr)
                    self.assertNotIn("Traceback", p.stderr)
                    self.assertEqual(list(ro_stage.iterdir()), [])
            finally:
                ro_stage.chmod(0o755)

    def test_pii_scrubbed_stderr_and_bounded_log_read(self) -> None:
        user, fake_path = _synth_user_path()
        p = _run_py(DATA_GUEST, "--verdict-only", fake_path)
        self.assertEqual(p.returncode, 2, msg=p.stderr)
        self.assertNotIn(user, p.stderr)
        self.assertIn("/<user-dir>", p.stderr)

        src = DATA_GUEST.read_text(encoding="utf-8")
        self.assertNotIn("log_path.read_text(", src)
        self.assertIn("shot._read_regular_bytes(log_path, shot.MAX_LOG_BYTES", src)


class TestDesktopReferenceFailClosed(unittest.TestCase):
    def test_syntax_symlink_fifo_readonly_out_and_pii_scrub(self) -> None:
        chk = subprocess.run(["bash", "-n", str(DESKTOP_REF)], capture_output=True, text=True, timeout=15)
        self.assertEqual(chk.returncode, 0, msg=chk.stderr)
        src = DESKTOP_REF.read_text(encoding="utf-8")
        self.assertIn("set -euo pipefail", src)

        with tempfile.TemporaryDirectory(prefix="wcos-dref-fc-") as td:
            root = pathlib.Path(td)
            img = root / "disk.img"
            img.write_bytes(b"wcos-test-image")
            sha = hashlib.sha256(img.read_bytes()).hexdigest()
            kvm_fake = root / "fake_kvm"
            kvm_fake.write_bytes(b"")
            env = dict(os.environ, WCOS_KVM_DEVICE=str(kvm_fake))

            link_img = root / "link.img"
            link_img.symlink_to(img)
            fifo_path = root / "fifo"
            os.mkfifo(fifo_path)

            for bad_img in (link_img, fifo_path):
                p = subprocess.run(
                    ["bash", str(DESKTOP_REF), str(bad_img), sha],
                    cwd=str(REPO),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(p.returncode, 2, msg=f"{bad_img}: {p.stderr}")

            # 0o555 read-only OUT_FOLDER fails closed with exit 2 and zero partial files
            ro_out = root / "ro_out"
            ro_out.mkdir()
            ro_out.chmod(0o555)
            try:
                if os.geteuid() != 0:
                    p = subprocess.run(
                        ["bash", str(DESKTOP_REF), str(img), sha, str(ro_out)],
                        cwd=str(REPO),
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertEqual(p.returncode, 2, msg=f"{p.stdout}\n{p.stderr}")
                    self.assertEqual(list(ro_out.iterdir()), [])
            finally:
                ro_out.chmod(0o755)

            # User-path PII scrubbed on missing image error
            user, fake_path = _synth_user_path()
            p = subprocess.run(
                ["bash", str(DESKTOP_REF), fake_path, sha],
                cwd=str(REPO),
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(p.returncode, 1, msg=f"{p.stdout}\n{p.stderr}")
            self.assertNotIn(user, p.stdout + p.stderr)
            self.assertIn("/<user-dir>", p.stdout + p.stderr)


class TestTrendReportFailClosed(unittest.TestCase):
    def test_symlink_fifo_readonly_out_unreadable_dir_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-tr-fc-") as td:
            root = pathlib.Path(td)
            res_dir = root / "results"
            res_dir.mkdir()
            link_dir = root / "link"
            link_dir.symlink_to(res_dir)
            fifo_path = root / "fifo"
            os.mkfifo(fifo_path)

            for bad in (link_dir, fifo_path, root / "missing"):
                p = _run_py(TREND_REPORT, "--results-dir", str(bad))
                self.assertEqual(p.returncode, 2, msg=f"{bad}: {p.stderr}")
                self.assertNotIn("Traceback", p.stderr)

            # 0o555 read-only output dir for --json-out fails closed with zero .tmp residue
            ro_out = root / "ro_out"
            ro_out.mkdir()
            ro_out.chmod(0o555)
            try:
                if os.geteuid() != 0:
                    p = _run_py(
                        TREND_REPORT,
                        "--results-dir",
                        str(res_dir),
                        "--format",
                        "json",
                        "--json-out",
                        str(ro_out / "report.json"),
                    )
                    self.assertEqual(p.returncode, 2, msg=p.stderr)
                    self.assertNotIn("Traceback", p.stderr)
                    self.assertEqual(list(ro_out.iterdir()), [])
            finally:
                ro_out.chmod(0o755)

            # Unreadable 0o000 results dir fails closed with exit 2 and zero traceback
            unr_res = root / "unr_results"
            unr_res.mkdir()
            unr_res.chmod(0o000)
            try:
                if os.geteuid() != 0:
                    p = _run_py(TREND_REPORT, "--results-dir", str(unr_res))
                    self.assertEqual(p.returncode, 2, msg=p.stderr)
                    self.assertNotIn("Traceback", p.stderr)
            finally:
                unr_res.chmod(0o755)

            # User-path PII scrubbed on stderr
            user, fake_path = _synth_user_path()
            p = _run_py(TREND_REPORT, "--results-dir", fake_path)
            self.assertEqual(p.returncode, 2, msg=p.stderr)
            self.assertNotIn(user, p.stderr)
            self.assertIn("/<user-dir>", p.stderr)

    def test_fat32_fchmod_eperm_and_eopnotsupp_tolerated(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-tr-fat-") as td:
            out = pathlib.Path(td) / "trend.json"
            for err in (errno.EPERM, errno.EOPNOTSUPP):
                with mock.patch.object(trend_report.os, "fchmod", side_effect=OSError(err, "fat32")):
                    trend_report._write_text_atomic(out, '{"ok": true}\n')
                self.assertEqual(out.read_text(encoding="utf-8"), '{"ok": true}\n')


class TestOfflineAndSpdxHygiene(unittest.TestCase):
    def test_zero_network_imports_and_spdx(self) -> None:
        this_file = pathlib.Path(__file__).resolve()
        self.assertIn("SPDX-License-Identifier: MPL-2.0", this_file.read_text(encoding="utf-8"))
        for script in (DATA_GUEST, TREND_REPORT, this_file):
            tree = ast.parse(script.read_text(encoding="utf-8"), filename=str(script))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES)


if __name__ == "__main__":
    unittest.main()
