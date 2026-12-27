#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 WCOS contributors
"""Bare-metal Live USB / clean git-archive / offline fail-closed strict-parity
contract across all 11 kernel/systemd-image/ shell scripts (host-only, zero
network, zero QEMU)."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]

SCRIPTS = (
    "kernel/systemd-image/ab-rollback-test.sh",
    "kernel/systemd-image/build-image.sh",
    "kernel/systemd-image/desktop/install-desktop.sh",
    "kernel/systemd-image/hwcheck-test.sh",
    "kernel/systemd-image/late-efi-test.sh",
    "kernel/systemd-image/power-loss-test.sh",
    "kernel/systemd-image/pstore-test.sh",
    "kernel/systemd-image/run-uefi-qemu.sh",
    "kernel/systemd-image/service-supervision-test.sh",
    "kernel/systemd-image/systemd-boot-test.sh",
    "kernel/systemd-image/virtio-gpu-test.sh",
)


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


class TestSystemdImageShellStaticParity(unittest.TestCase):
    def test_spdx_executable_syntax_and_unified_helpers(self) -> None:
        for rel in SCRIPTS:
            with self.subTest(script=rel):
                p = REPO / rel
                self.assertTrue(p.is_file())
                self.assertTrue(bool(p.stat().st_mode & 0o111), f"{rel} not +x")
                text = p.read_text(encoding="utf-8")
                m = re.search(r"SPDX-License-Identifier:\s*(\S+)", text[:400])
                self.assertIsNotNone(m)
                assert m is not None
                self.assertEqual(m.group(1), "MPL-2.0")
                self.assertIn("set -euo pipefail", text[:3000])
                self.assertIn('home|Users|run[/\\\\]media|media|mnt', text)
                self.assertIn("[A-Za-z]:[/\\\\]+Users", text)
                self.assertIn("ST_RDONLY", text)
                self.assertIn("0o444", text)
                self.assertIn("8#222", text)
                self.assertIn("[ ! -L", text)
                self.assertIn("${p//\\\\/\\/}", text)

                res = subprocess.run(
                    ["bash", "-n", str(p)],
                    text=True,
                    capture_output=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, res.stderr)

                for ln in text.splitlines():
                    s = ln.strip()
                    if (
                        "chmod " in s
                        and not s.startswith("#")
                        and "sudo chmod" not in s
                    ):
                        self.assertIn(
                            "|| true",
                            s,
                            f"{rel} has non-FAT32-tolerant host chmod: {s}",
                        )


class TestSystemdImageShellCleanArchiveFailClosed(unittest.TestCase):
    def _make_clean_export(self, root: Path) -> Path:
        export = root / "wcos-export"
        for rel in SCRIPTS:
            dst = export / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO / rel, dst)
        self.assertFalse((export / ".git").exists())
        return export

    def test_all_eleven_scripts_backslash_traversal_and_pii_scrubbing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tpath = Path(td)
            export = self._make_clean_export(tpath)

            cases = [
                (
                    "kernel/systemd-image/ab-rollback-test.sh",
                    [],
                    {"KERNEL": r"/mnt/alice_ab\..\bzImage"},
                    "alice_ab",
                ),
                (
                    "kernel/systemd-image/build-image.sh",
                    [],
                    {"KERNEL": "D:/Users/bob_bi/../bzImage"},
                    "bob_bi",
                ),
                (
                    "kernel/systemd-image/desktop/install-desktop.sh",
                    [str(tpath / "root")],
                    {"WCOS_SHELL_BIN": r"C:\Users\carol_id\..\wcos-shell"},
                    "carol_id",
                ),
                (
                    "kernel/systemd-image/hwcheck-test.sh",
                    ["--image", r"/mnt/dave_hw\..\wcos.img"],
                    {},
                    "dave_hw",
                ),
                (
                    "kernel/systemd-image/late-efi-test.sh",
                    [r"C:\Users\eve_le\..\wcos.img"],
                    {},
                    "eve_le",
                ),
                (
                    "kernel/systemd-image/power-loss-test.sh",
                    ["--image", "D:/Users/frank_pl/../wcos.img"],
                    {},
                    "frank_pl",
                ),
                (
                    "kernel/systemd-image/pstore-test.sh",
                    [],
                    {"QEMU_LOG": r"/mnt/grace_ps\..\pstore.log"},
                    "grace_ps",
                ),
                (
                    "kernel/systemd-image/run-uefi-qemu.sh",
                    ["--extra-units", r"C:\Users\heidi_rq\..\units"],
                    {},
                    "heidi_rq",
                ),
                (
                    "kernel/systemd-image/service-supervision-test.sh",
                    ["--image", r"/mnt/ivan_ss\..\wcos.img"],
                    {},
                    "ivan_ss",
                ),
                (
                    "kernel/systemd-image/systemd-boot-test.sh",
                    ["--extra-units", "D:/Users/judy_sb/../units"],
                    {},
                    "judy_sb",
                ),
                (
                    "kernel/systemd-image/virtio-gpu-test.sh",
                    ["--image", r"/mnt/karl_vg\..\wcos.img"],
                    {},
                    "karl_vg",
                ),
            ]

            for rel, args, env_extra, secret in cases:
                with self.subTest(script=rel):
                    res = _run(
                        ["bash", str(export / rel), *args],
                        cwd=export,
                        env_extra=env_extra,
                    )
                    self.assertEqual(res.returncode, 2, res.stderr)
                    self.assertNotIn(secret, res.stderr)
                    self.assertIn("/<user-dir>", res.stderr)

    def test_unreadable_0000_fifo_and_readonly_0555_zero_residue(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tpath = Path(td)
            export = self._make_clean_export(tpath)

            unr = tpath / "unreadable.img"
            unr.write_bytes(b"fake")
            unr.chmod(0o000)

            fifo = tpath / "test.fifo"
            os.mkfifo(fifo)

            ro_dir = tpath / "ro_out"
            ro_dir.mkdir()

            try:
                # 0o000 unreadable checks across representative scripts
                for rel, args, env_extra in (
                    ("kernel/systemd-image/ab-rollback-test.sh", [], {"KERNEL": str(unr)}),
                    ("kernel/systemd-image/desktop/install-desktop.sh", [str(tpath / "r")], {"WCOS_SHELL_BIN": str(unr)}),
                    ("kernel/systemd-image/late-efi-test.sh", [str(unr)], {}),
                    ("kernel/systemd-image/hwcheck-test.sh", ["--check-logs", str(unr)], {}),
                    ("kernel/systemd-image/service-supervision-test.sh", ["--check-logs", str(unr)], {}),
                    ("kernel/systemd-image/virtio-gpu-test.sh", ["--check-logs", str(unr)], {}),
                ):
                    with self.subTest(unreadable=rel):
                        res = _run(["bash", str(export / rel), *args], cwd=export, env_extra=env_extra)
                        self.assertEqual(res.returncode, 2, res.stderr)

                # FIFO refusal across representative scripts
                for rel, args, env_extra in (
                    ("kernel/systemd-image/ab-rollback-test.sh", [], {"KERNEL": str(fifo)}),
                    ("kernel/systemd-image/build-image.sh", [], {"KERNEL": str(fifo)}),
                    ("kernel/systemd-image/power-loss-test.sh", ["--image", str(fifo)], {}),
                    ("kernel/systemd-image/pstore-test.sh", [], {"QEMU_LOG": str(fifo)}),
                    ("kernel/systemd-image/run-uefi-qemu.sh", [str(fifo)], {}),
                    ("kernel/systemd-image/systemd-boot-test.sh", [], {"QEMU_LOG": str(fifo)}),
                ):
                    with self.subTest(fifo=rel):
                        res = _run(["bash", str(export / rel), *args], cwd=export, env_extra=env_extra)
                        self.assertEqual(res.returncode, 2, res.stderr)

                # 0o555 deepest-existing-ancestor pre-mkdir zero-residue refusal
                ro_dir.chmod(0o555)
                try:
                    for rel, args, env_extra in (
                        ("kernel/systemd-image/hwcheck-test.sh", ["--log-dir", str(ro_dir / "nested" / "logs")], {}),
                        ("kernel/systemd-image/power-loss-test.sh", ["--log-dir", str(ro_dir / "nested" / "logs")], {}),
                        ("kernel/systemd-image/service-supervision-test.sh", ["--log-dir", str(ro_dir / "nested" / "logs")], {}),
                        ("kernel/systemd-image/virtio-gpu-test.sh", ["--log-dir", str(ro_dir / "nested" / "logs")], {}),
                        ("kernel/systemd-image/pstore-test.sh", [], {"QEMU_LOG": str(ro_dir / "nested" / "pstore.log")}),
                        ("kernel/systemd-image/systemd-boot-test.sh", [], {"QEMU_LOG": str(ro_dir / "nested" / "boot.log")}),
                    ):
                        with self.subTest(readonly=rel):
                            res = _run(["bash", str(export / rel), *args], cwd=export, env_extra=env_extra)
                            self.assertEqual(res.returncode, 2, res.stderr)
                            self.assertEqual(list(ro_dir.iterdir()), [])
                finally:
                    ro_dir.chmod(0o755)
            finally:
                unr.chmod(0o644)


if __name__ == "__main__":
    unittest.main()
