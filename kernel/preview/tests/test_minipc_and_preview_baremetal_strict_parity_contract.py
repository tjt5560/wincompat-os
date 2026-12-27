#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 WCOS contributors
"""Bare-metal Live USB / clean git-archive / offline fail-closed strict-parity
contract across kernel/minipc/{make-bundle.sh,run-wcos.sh} and
kernel/preview/{check_test_only.py,generate-release-notes.sh,
package-vm-preview.sh,run-wcos-vm.sh,verify-preview-release.sh}
(host-only, zero network, zero QEMU)."""

from __future__ import annotations

import errno
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[3]

BASH_TARGETS = (
    "kernel/minipc/make-bundle.sh",
    "kernel/minipc/run-wcos.sh",
    "kernel/preview/generate-release-notes.sh",
    "kernel/preview/package-vm-preview.sh",
    "kernel/preview/run-wcos-vm.sh",
    "kernel/preview/verify-preview-release.sh",
)
PY_TARGET = "kernel/preview/check_test_only.py"


def _run(
    cmd: list[str],
    *,
    cwd: Path,
    env_extra: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["HOME"] = "/nonexistent"
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        cmd,
        text=True,
        capture_output=True,
        env=env,
        cwd=str(cwd),
        timeout=30,
        check=False,
    )


def _load_check_test_only():
    path = REPO / PY_TARGET
    spec = importlib.util.spec_from_file_location("wcos_check_test_only_parity", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestMinipcAndPreviewStaticParity(unittest.TestCase):
    def test_spdx_executable_syntax_and_unified_helpers(self) -> None:
        for rel in (*BASH_TARGETS, PY_TARGET):
            with self.subTest(script=rel):
                p = REPO / rel
                self.assertTrue(p.is_file())
                self.assertTrue(bool(p.stat().st_mode & 0o111), f"{rel} not +x")
                text = p.read_text(encoding="utf-8")
                m = re.search(r"SPDX-License-Identifier:\s*(\S+)", text[:400])
                self.assertIsNotNone(m)
                assert m is not None
                self.assertEqual(m.group(1), "MPL-2.0")
                self.assertIn('home|Users|run[/\\\\]media|media|mnt', text)
                self.assertIn("[A-Za-z]:[/\\\\]+Users", text)
                if rel.endswith(".sh"):
                    self.assertIn("set -euo pipefail", text[:3000])
                    self.assertIn("ST_RDONLY", text)
                    self.assertIn("8#444", text)
                    self.assertIn("8#222", text)
                    self.assertIn("[ ! -L", text)
                    res = subprocess.run(
                        ["bash", "-n", str(p)],
                        text=True,
                        capture_output=True,
                        timeout=15,
                        check=False,
                    )
                    self.assertEqual(res.returncode, 0, res.stderr)
                    # Every chmod call in these bash scripts must be FAT32-tolerant
                    for ln in text.splitlines():
                        stripped = ln.strip()
                        if stripped.startswith("chmod ") or "; chmod " in stripped:
                            self.assertIn(
                                "|| true",
                                stripped,
                                f"{rel} has non-FAT32-tolerant chmod: {stripped}",
                            )
                else:
                    self.assertIn("0o444", text)
                    self.assertIn("EOPNOTSUPP", text)

    def test_check_test_only_pii_scrubbing_and_fat32_chmod(self) -> None:
        mod = _load_check_test_only()
        samples = [
            ("/home/alice_p/a", "alice_p"),
            ("/Users/bob_p/b", "bob_p"),
            ("/run/media/carol_p/usb/c", "carol_p"),
            ("/media/dave_p/d", "dave_p"),
            ("/mnt/eve_p/e", "eve_p"),
            (r"C:\Users\frank_p\f", "frank_p"),
            (r"C:\\Users\\grace_p\\g", "grace_p"),
            ("D:/Users/heidi_p/h", "heidi_p"),
        ]
        for raw, secret in samples:
            scrubbed = mod._scrub_path(raw)
            self.assertNotIn(secret, scrubbed)
            self.assertIn("/<user-dir>", scrubbed)

        for code in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL):
            with mock.patch("os.chmod", side_effect=OSError(code, "fat32")):
                mod._best_effort_chmod(Path("/tmp/nonexistent"), 0o700)
        with mock.patch("os.chmod", side_effect=OSError(errno.EIO, "io")):
            with self.assertRaises(OSError):
                mod._best_effort_chmod(Path("/tmp/nonexistent"), 0o700)


class TestMinipcAndPreviewCleanArchiveFailClosed(unittest.TestCase):
    def _make_clean_export(self, root: Path) -> Path:
        export = root / "wcos-export"
        for rel in (*BASH_TARGETS, PY_TARGET):
            dst = export / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO / rel, dst)
        self.assertFalse((export / ".git").exists())
        return export

    def test_check_test_only_and_minipc_clean_archive_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tpath = Path(td)
            export = self._make_clean_export(tpath)

            unr = tpath / "unr.img"
            unr.write_bytes(b"fake")
            unr.chmod(0o000)

            fifo = tpath / "p.fifo"
            os.mkfifo(fifo)

            ro_parent = tpath / "ro_minipc"
            ro_parent.mkdir()

            try:
                # 1. check_test_only.py
                cto = export / PY_TARGET
                res = _run([sys.executable, str(cto), r"/mnt/alice\..\rootfs.ext4"], cwd=export)
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertNotIn("alice", res.stderr)
                self.assertIn("/<user-dir>", res.stderr)

                res = _run([sys.executable, str(cto), "D:/Users/bob/../rootfs.ext4"], cwd=export)
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertNotIn("bob", res.stderr)
                self.assertIn("/<user-dir>", res.stderr)

                res = _run([sys.executable, str(cto), str(unr)], cwd=export)
                self.assertEqual(res.returncode, 2, res.stderr)

                res = _run([sys.executable, str(cto), str(fifo)], cwd=export)
                self.assertEqual(res.returncode, 2, res.stderr)

                # 2. make-bundle.sh
                bwork = export / "kernel/boot/work"
                bwork.mkdir(parents=True, exist_ok=True)
                (bwork / "bzImage-wcos").write_bytes(b"fake-kernel")
                (bwork / "initramfs.cpio.gz").write_bytes(b"fake-initramfs")
                (bwork / "rootfs-wine.ext4").write_bytes(b"fake-rootfs")
                (export / "kernel/minipc/README.md").write_text("dummy\n", encoding="utf-8")
                mb = export / "kernel/minipc/make-bundle.sh"
                res = _run(["bash", str(mb), r"/mnt/carol\..\bundle"], cwd=export)
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertNotIn("carol", res.stderr)
                self.assertIn("make-bundle: unexpected argument: /<user-dir>", res.stderr)

                mb_work = export / "kernel/minipc/work"
                mb_work.mkdir(parents=True, exist_ok=True)
                os.mkfifo(mb_work / "bundle")
                res = _run(["bash", str(mb)], cwd=export)
                self.assertEqual(res.returncode, 2, res.stderr)
                (mb_work / "bundle").unlink()

                mb_work.chmod(0o555)
                try:
                    res = _run(["bash", str(mb)], cwd=export)
                    self.assertEqual(res.returncode, 2, res.stderr)
                    self.assertEqual(list(mb_work.iterdir()), [])
                finally:
                    mb_work.chmod(0o755)

                (bwork / "bzImage-wcos").chmod(0o000)
                try:
                    res = _run(["bash", str(mb)], cwd=export)
                    self.assertEqual(res.returncode, 2, res.stderr)
                finally:
                    (bwork / "bzImage-wcos").chmod(0o644)

                # 3. run-wcos.sh
                rw = export / "kernel/minipc/run-wcos.sh"
                res = _run(
                    ["bash", str(rw), "--test", "boot", "--results", "D:/Users/dave/../results"],
                    cwd=export,
                )
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertNotIn("dave", res.stderr)
                self.assertIn("[REDACTED]", res.stderr)

                res = _run(
                    ["bash", str(rw), "--test", "boot", "--results", str(fifo)],
                    cwd=export,
                )
                self.assertEqual(res.returncode, 2, res.stderr)

                ro_parent.chmod(0o555)
                try:
                    res = _run(
                        ["bash", str(rw), "--test", "boot", "--results", str(ro_parent / "sub" / "res")],
                        cwd=export,
                    )
                    self.assertEqual(res.returncode, 2, res.stderr)
                    self.assertEqual(list(ro_parent.iterdir()), [])
                finally:
                    ro_parent.chmod(0o755)
            finally:
                unr.chmod(0o644)

    def test_preview_bash_scripts_clean_archive_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tpath = Path(td)
            export = self._make_clean_export(tpath)

            unr = tpath / "unr.tar.zst"
            unr.write_bytes(b"fake")
            unr.chmod(0o000)

            fifo = tpath / "prev.fifo"
            os.mkfifo(fifo)

            ro_parent = tpath / "ro_prev"
            ro_parent.mkdir()

            try:
                # 4. generate-release-notes.sh
                grn = export / "kernel/preview/generate-release-notes.sh"
                res = _run(
                    ["bash", str(grn), "--output", r"/mnt/eve\..\NOTES.md", str(tpath / "dummy.tar.zst")],
                    cwd=export,
                )
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertNotIn("eve", res.stderr)
                self.assertIn("[REDACTED]", res.stderr)

                ro_parent.chmod(0o555)
                try:
                    res = _run(
                        ["bash", str(grn), "--output", str(ro_parent / "sub" / "NOTES.md"), str(tpath / "dummy.tar.zst")],
                        cwd=export,
                    )
                    self.assertEqual(res.returncode, 2, res.stderr)
                    self.assertEqual(list(ro_parent.iterdir()), [])
                finally:
                    ro_parent.chmod(0o755)

                # 5. package-vm-preview.sh
                swork = export / "kernel/systemd-image/work"
                swork.mkdir(parents=True, exist_ok=True)
                (swork / "wcos-systemd.img").write_bytes(b"fake-img")
                pvp = export / "kernel/preview/package-vm-preview.sh"
                res = _run(
                    ["bash", str(pvp), "--out-dir", "C:/Users/frank/../out"],
                    cwd=export,
                )
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertNotIn("frank", res.stderr)
                self.assertIn("[REDACTED]", res.stderr)

                ro_parent.chmod(0o555)
                try:
                    res = _run(
                        ["bash", str(pvp), "--out-dir", str(ro_parent / "sub" / "out")],
                        cwd=export,
                    )
                    self.assertEqual(res.returncode, 2, res.stderr)
                    self.assertEqual(list(ro_parent.iterdir()), [])
                finally:
                    ro_parent.chmod(0o755)

                # 6. run-wcos-vm.sh
                rwv = export / "kernel/preview/run-wcos-vm.sh"
                res = _run(
                    ["bash", str(rwv), "--serial-log", r"/mnt/grace\..\serial.log"],
                    cwd=export,
                )
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertNotIn("grace", res.stderr)
                self.assertIn("[REDACTED]", res.stderr)

                res = _run(["bash", str(rwv), "--serial-log", str(fifo)], cwd=export)
                self.assertEqual(res.returncode, 2, res.stderr)

                # 7. verify-preview-release.sh
                vpr = export / "kernel/preview/verify-preview-release.sh"
                res = _run(["bash", str(vpr), r"D:\Users\heidi\..\wcos.tar.zst"], cwd=export)
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertNotIn("heidi", res.stderr)
                self.assertIn("[REDACTED]", res.stderr)

                res = _run(["bash", str(vpr), str(unr)], cwd=export)
                self.assertEqual(res.returncode, 2, res.stderr)

                res = _run(["bash", str(vpr), str(fifo)], cwd=export)
                self.assertEqual(res.returncode, 2, res.stderr)
            finally:
                unr.chmod(0o644)


if __name__ == "__main__":
    unittest.main()
