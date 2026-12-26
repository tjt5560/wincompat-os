#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict v2 bare-metal Live USB / clean-archive parity contract for
kernel/systemd-image/{open-hook-compare/open-hook-guest-test,pstore-test,run-uefi-qemu,service-supervision-test,systemd-boot-test,virtio-gpu-test}.sh.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
IMG_DIR = REPO / "kernel" / "systemd-image"
TARGETS = (
    ("open-hook-compare/open-hook-guest-test.sh", "MIT"),
    ("pstore-test.sh", "MPL-2.0"),
    ("run-uefi-qemu.sh", "MPL-2.0"),
    ("service-supervision-test.sh", "MPL-2.0"),
    ("systemd-boot-test.sh", "MPL-2.0"),
    ("virtio-gpu-test.sh", "MPL-2.0"),
)


def _clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C",
    }
    if extra:
        env.update(extra)
    return env


class TestSystemdImageRemainingSixScriptsStrictV2Parity(unittest.TestCase):
    def test_spdx_executable_syntax_and_static_v2_guards(self) -> None:
        for rel, expected_spdx in TARGETS:
            p = IMG_DIR / rel
            self.assertTrue(p.is_file(), rel)
            self.assertTrue(os.access(p, os.X_OK), f"{rel} not executable")
            text = p.read_text(encoding="utf-8")
            self.assertIn(f"SPDX-License-Identifier: {expected_spdx}", text[:300], rel)
            self.assertIn('if [ -L "$probe" ]', text, rel)
            self.assertIn("os.lstat(p)", text, rel)
            self.assertIn("isinstance(fl, int)", text, rel)
            self.assertIn('while [[ "$p_slash" == //* ]]; do', text, rel)
            r = subprocess.run(["bash", "-n", str(p)], capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 0, f"bash -n failed for {rel}: {r.stderr}")

    def test_scrub_path_stripped_path_and_rootfs_boundary(self) -> None:
        samples = [
            ("/home/alice_sr2/x", "alice_sr2"),
            ("/Users/bob_sr2/x", "bob_sr2"),
            ("/run/media/carol_sr2/usb", "carol_sr2"),
            ("/media/dave_sr2/usb", "dave_sr2"),
            ("/mnt/erin_sr2\\..\\x", "erin_sr2"),
            ("C:\\Users\\frank_sr2\\x", "frank_sr2"),
            ("C:\\\\Users\\\\grace_sr2\\\\x", "grace_sr2"),
            ("D:/Users/heidi_sr2/x", "heidi_sr2"),
        ]
        stripped_env = {"PATH": "", "HOME": "/nonexistent", "LC_ALL": "C"}
        text = (IMG_DIR / "pstore-test.sh").read_text(encoding="utf-8")
        start = text.index("_scrub_path() {")
        end = text.index("\n}\n", start) + 3
        fn_def = text[start:end]
        for raw, tok in samples:
            r = subprocess.run(
                ["/bin/bash", "-c", fn_def + '\n_scrub_path "$1"', "_", raw],
                capture_output=True, text=True, env=stripped_env, timeout=10,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertNotIn(tok, r.stdout, f"leaked {tok!r} in {r.stdout!r}")
        r_rf = subprocess.run(
            ["/bin/bash", "-c", fn_def + '\n_scrub_path "$1"', "_", "/tmp/rootfs-wine/etc"],
            capture_output=True, text=True, env=stripped_env, timeout=10,
        )
        self.assertEqual(r_rf.returncode, 0)
        self.assertEqual(r_rf.stdout, "/tmp/rootfs-wine/etc")

    def test_clean_non_git_archive_fail_closed_runtime(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            arch = root / "archive" / "kernel" / "systemd-image"
            (arch / "open-hook-compare").mkdir(parents=True)
            for rel, _ in TARGETS:
                shutil.copy2(IMG_DIR / rel, arch / rel)
            self.assertFalse((root / "archive" / ".git").exists())

            dummy_img = root / "dummy.img"
            dummy_img.write_bytes(b"\x00" * 4096)

            # 1. Repeated leading-slash virtual-fs refusal
            vfs_cases = [
                ("open-hook-compare/open-hook-guest-test.sh", ["///proc/self", str(root / "out1")]),
                ("pstore-test.sh", ["//dev/null"]),
                ("run-uefi-qemu.sh", ["--image", "///sys/power"]),
                ("service-supervision-test.sh", ["///proc/self"]),
                ("systemd-boot-test.sh", ["//dev/null"]),
                ("virtio-gpu-test.sh", ["--image", "///sys/power"]),
            ]
            for rel, args in vfs_cases:
                r = subprocess.run(
                    ["/bin/bash", str(arch / rel), *args],
                    capture_output=True, text=True, env=_clean_env(), timeout=15,
                )
                self.assertEqual(r.returncode, 2, f"{rel} should refuse repeated-slash virtual-fs: {r.stderr}")

            # 2. Backslash traversal refusal with PII scrubbed
            trav_cases = [
                ("open-hook-compare/open-hook-guest-test.sh", ["/mnt/zara_oh\\..\\disk.img", str(root / "out2")]),
                ("pstore-test.sh", ["D:/Users/zara_ps\\..\\disk.img"]),
                ("run-uefi-qemu.sh", ["--image", "/mnt/zara_rq\\..\\disk.img"]),
                ("service-supervision-test.sh", ["D:/Users/zara_ss\\..\\disk.img"]),
                ("systemd-boot-test.sh", ["/mnt/zara_sb\\..\\disk.img"]),
                ("virtio-gpu-test.sh", ["--image", "D:/Users/zara_vg\\..\\disk.img"]),
            ]
            for rel, args in trav_cases:
                r = subprocess.run(
                    ["/bin/bash", str(arch / rel), *args],
                    capture_output=True, text=True, env=_clean_env(), timeout=15,
                )
                self.assertEqual(r.returncode, 2, f"{rel} should refuse backslash traversal: {r.stderr}")
                self.assertNotIn("zara_", r.stdout + r.stderr, f"{rel} leaked PII")

            # 3. 0o000 unreadable-file refusal
            unreadable = root / "disk-000.img"
            unreadable.write_bytes(b"\x00" * 4096)
            os.chmod(unreadable, 0o000)
            try:
                for rel, args in (
                    ("open-hook-compare/open-hook-guest-test.sh", [str(unreadable), str(root / "out3")]),
                    ("pstore-test.sh", [str(unreadable)]),
                    ("service-supervision-test.sh", [str(unreadable)]),
                    ("systemd-boot-test.sh", [str(unreadable)]),
                ):
                    r_ur = subprocess.run(
                        ["/bin/bash", str(arch / rel), *args],
                        capture_output=True, text=True, env=_clean_env(), timeout=15,
                    )
                    self.assertEqual(r_ur.returncode, 2, f"{rel} should refuse 0o000 image: {r_ur.stderr}")
            finally:
                os.chmod(unreadable, 0o600)

            # 4. 0o555 deepest-existing-ancestor pre-mkdir zero-residue refusal
            ro_dir = root / "ro_out"
            ro_dir.mkdir()
            os.chmod(ro_dir, 0o555)
            try:
                r_oh = subprocess.run(
                    ["/bin/bash", str(arch / "open-hook-compare/open-hook-guest-test.sh"),
                     str(dummy_img), str(ro_dir / "nested" / "out")],
                    capture_output=True, text=True, env=_clean_env(), timeout=15,
                )
                self.assertEqual(r_oh.returncode, 2, r_oh.stderr)
                self.assertFalse((ro_dir / "nested").exists())

                r_vg = subprocess.run(
                    ["/bin/bash", str(arch / "virtio-gpu-test.sh"),
                     "--image", str(dummy_img), "--log-dir", str(ro_dir / "nested_vg" / "logs")],
                    capture_output=True, text=True, env=_clean_env(), timeout=15,
                )
                self.assertEqual(r_vg.returncode, 2, r_vg.stderr)
                self.assertFalse((ro_dir / "nested_vg").exists())
            finally:
                os.chmod(ro_dir, 0o700)


if __name__ == "__main__":
    unittest.main()
