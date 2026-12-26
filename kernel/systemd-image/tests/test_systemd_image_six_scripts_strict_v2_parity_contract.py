#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict v2 bare-metal Live USB / clean-archive parity contract for
kernel/systemd-image/{ab-rollback-test,build-image,desktop/install-desktop,hwcheck-test,late-efi-test,power-loss-test}.sh.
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
    "ab-rollback-test.sh",
    "build-image.sh",
    "desktop/install-desktop.sh",
    "hwcheck-test.sh",
    "late-efi-test.sh",
    "power-loss-test.sh",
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


class TestSystemdImageSixScriptsStrictV2Parity(unittest.TestCase):
    def test_spdx_executable_syntax_and_static_v2_guards(self) -> None:
        for rel in TARGETS:
            p = IMG_DIR / rel
            self.assertTrue(p.is_file(), rel)
            self.assertTrue(os.access(p, os.X_OK), f"{rel} not executable")
            text = p.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:300], rel)
            self.assertIn("if [ -L \"$probe\" ]", text, rel)
            self.assertIn("os.lstat(p)", text, rel)
            self.assertIn("isinstance(fl, int)", text, rel)
            self.assertIn('while [[ "$p_slash" == //* ]]; do', text, rel)
            r = subprocess.run(["bash", "-n", str(p)], capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 0, f"bash -n failed for {rel}: {r.stderr}")

    def test_scrub_path_stripped_path_and_rootfs_boundary(self) -> None:
        samples = [
            ("/home/alice_si2/x", "alice_si2"),
            ("/Users/bob_si2/x", "bob_si2"),
            ("/run/media/carol_si2/usb", "carol_si2"),
            ("/media/dave_si2/usb", "dave_si2"),
            ("/mnt/erin_si2\\..\\x", "erin_si2"),
            ("C:\\Users\\frank_si2\\x", "frank_si2"),
            ("C:\\\\Users\\\\grace_si2\\\\x", "grace_si2"),
            ("D:/Users/heidi_si2/x", "heidi_si2"),
        ]
        stripped_env = {"PATH": "", "HOME": "/nonexistent", "LC_ALL": "C"}
        text = (IMG_DIR / "ab-rollback-test.sh").read_text(encoding="utf-8")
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
            (arch / "desktop").mkdir(parents=True)
            for rel in TARGETS:
                shutil.copy2(IMG_DIR / rel, arch / rel)
            self.assertFalse((root / "archive" / ".git").exists())

            # 1. Repeated leading-slash virtual-fs refusal
            vfs_cases = [
                ("ab-rollback-test.sh", ["///proc/self"], {}),
                ("desktop/install-desktop.sh", ["//dev/null"], {}),
                ("hwcheck-test.sh", ["///sys/power"], {}),
                ("late-efi-test.sh", ["///proc/self"], {}),
                ("power-loss-test.sh", ["//dev/null"], {}),
                ("build-image.sh", ["--with-gpu-sysext", "///proc/self"], {}),
            ]
            for rel, args, extra in vfs_cases:
                r = subprocess.run(
                    ["/bin/bash", str(arch / rel), *args],
                    capture_output=True, text=True, env=_clean_env(extra), timeout=15,
                )
                self.assertEqual(r.returncode, 2, f"{rel} should refuse repeated-slash virtual-fs: {r.stderr}")

            # 2. Backslash traversal refusal with PII scrubbed
            trav_cases = [
                ("ab-rollback-test.sh", ["/mnt/zara_ab\\..\\disk.img"]),
                ("desktop/install-desktop.sh", ["D:/Users/zara_id\\..\\rootfs"]),
                ("hwcheck-test.sh", ["/mnt/zara_hw\\..\\disk.img"]),
                ("late-efi-test.sh", ["D:/Users/zara_le\\..\\disk.img"]),
                ("power-loss-test.sh", ["/mnt/zara_pl\\..\\disk.img"]),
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
                for rel in ("ab-rollback-test.sh", "hwcheck-test.sh", "late-efi-test.sh", "power-loss-test.sh"):
                    r_ur = subprocess.run(
                        ["/bin/bash", str(arch / rel), str(unreadable)],
                        capture_output=True, text=True, env=_clean_env(), timeout=15,
                    )
                    self.assertEqual(r_ur.returncode, 2, f"{rel} should refuse 0o000 image: {r_ur.stderr}")
            finally:
                os.chmod(unreadable, 0o600)

            # 4. 0o555 deepest-existing-ancestor pre-mkdir zero-residue refusal
            ro_dir = root / "ro_out"
            ro_dir.mkdir()
            (ro_dir / "etc").mkdir()
            os.chmod(ro_dir, 0o555)
            try:
                r_id = subprocess.run(
                    ["/bin/bash", str(arch / "desktop/install-desktop.sh"), str(ro_dir)],
                    capture_output=True, text=True, env=_clean_env(), timeout=15,
                )
                self.assertEqual(r_id.returncode, 2, r_id.stderr)

                r_bi = subprocess.run(
                    ["/bin/bash", str(arch / "build-image.sh"), "--with-gpu-sysext", "/mnt/zara_bi\\..\\gpu.raw"],
                    capture_output=True, text=True,
                    env=_clean_env(),
                    timeout=15,
                )
                self.assertEqual(r_bi.returncode, 2, r_bi.stderr)
                self.assertFalse((ro_dir / "nested").exists())
            finally:
                os.chmod(ro_dir, 0o700)


if __name__ == "__main__":
    unittest.main()
