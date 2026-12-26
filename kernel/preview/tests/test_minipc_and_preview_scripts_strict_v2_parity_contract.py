#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict v2 bare-metal Live USB / clean-archive parity contract for
kernel/minipc/{make-bundle,run-wcos}.sh and
kernel/preview/{check_test_only.py,generate-release-notes.sh,package-vm-preview.sh,run-wcos-vm.sh,verify-preview-release.sh}.
"""
from __future__ import annotations

import errno
import importlib.util
import os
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


def _clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C",
    }
    if extra:
        env.update(extra)
    return env


class TestMinipcAndPreviewScriptsStrictV2Parity(unittest.TestCase):
    def test_spdx_executable_syntax_and_static_v2_guards(self) -> None:
        for rel in BASH_TARGETS:
            p = REPO / rel
            self.assertTrue(p.is_file(), rel)
            self.assertTrue(os.access(p, os.X_OK), f"{rel} not executable")
            text = p.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:300], rel)
            self.assertIn("isinstance(fl, int)", text, rel)
            self.assertIn("[ ! -L ", text, rel)
            self.assertIn('while [[ "$p_slash" == //* ]]; do', text, rel)
            r = subprocess.run(["bash", "-n", str(p)], capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 0, f"bash -n failed for {rel}: {r.stderr}")

        py_p = REPO / PY_TARGET
        self.assertIn("SPDX-License-Identifier: MPL-2.0", py_p.read_text(encoding="utf-8")[:300])

    def test_scrub_path_stripped_path_and_rootfs_boundary(self) -> None:
        samples = [
            ("/home/alice_mp2/x", "alice_mp2"),
            ("/Users/bob_mp2/x", "bob_mp2"),
            ("/run/media/carol_mp2/usb", "carol_mp2"),
            ("/media/dave_mp2/usb", "dave_mp2"),
            ("/mnt/erin_mp2\\..\\x", "erin_mp2"),
            ("C:\\Users\\frank_mp2\\x", "frank_mp2"),
            ("C:\\\\Users\\\\grace_mp2\\\\x", "grace_mp2"),
            ("D:/Users/heidi_mp2/x", "heidi_mp2"),
        ]
        stripped_env = {"PATH": "", "HOME": "/nonexistent", "LC_ALL": "C"}
        for rel in ("kernel/minipc/make-bundle.sh", "kernel/preview/generate-release-notes.sh"):
            text = (REPO / rel).read_text(encoding="utf-8")
            start = text.index("_scrub_path() {")
            end = text.index("\n}\n", start) + 3
            fn_def = text[start:end]
            for raw, tok in samples:
                r = subprocess.run(
                    ["/bin/bash", "-c", fn_def + '\n_scrub_path "$1"', "_", raw],
                    capture_output=True, text=True, env=stripped_env, timeout=10,
                )
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertNotIn(tok, r.stdout, f"{rel} leaked {tok!r} in {r.stdout!r}")
            r_rf = subprocess.run(
                ["/bin/bash", "-c", fn_def + '\n_scrub_path "$1"', "_", "/tmp/rootfs-wine/etc"],
                capture_output=True, text=True, env=stripped_env, timeout=10,
            )
            self.assertEqual(r_rf.returncode, 0)
            self.assertEqual(r_rf.stdout, "/tmp/rootfs-wine/etc")

        spec = importlib.util.spec_from_file_location("_wcos_check_test_only_v2", str(REPO / PY_TARGET))
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        for raw, tok in samples:
            self.assertNotIn(tok, mod._scrub_path(raw))
        self.assertEqual(mod._scrub_path("/tmp/rootfs-wine/etc"), "/tmp/rootfs-wine/etc")
        for err_no in (errno.EPERM, errno.EOPNOTSUPP):
            with mock.patch("os.chmod", side_effect=OSError(err_no, "fat32")):
                mod._best_effort_chmod("/tmp/fake", 0o600)

    def test_clean_non_git_archive_fail_closed_runtime(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            arch = root / "archive"
            for rel in (*BASH_TARGETS, PY_TARGET):
                dst = arch / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(REPO / rel, dst)
            self.assertFalse((arch / ".git").exists())

            # 1. Repeated leading-slash virtual-fs refusal
            vfs_cases = [
                (["/bin/bash", str(arch / "kernel/minipc/make-bundle.sh"), "--out", "///proc/self"], {}),
                (["/bin/bash", str(arch / "kernel/minipc/run-wcos.sh"), "--bundle", "//dev/null"], {}),
                ([sys.executable, str(arch / PY_TARGET), "///sys/power"], {}),
                (["/bin/bash", str(arch / "kernel/preview/generate-release-notes.sh"), "--out", "///proc/self/notes.md", str(root)], {}),
                (["/bin/bash", str(arch / "kernel/preview/package-vm-preview.sh"), "--image", "//dev/null"], {}),
                (["/bin/bash", str(arch / "kernel/preview/run-wcos-vm.sh"), "--bundle", "///sys/power"], {}),
                (["/bin/bash", str(arch / "kernel/preview/verify-preview-release.sh"), "///proc/self"], {}),
            ]
            for cmd, extra in vfs_cases:
                r = subprocess.run(cmd, capture_output=True, text=True, env=_clean_env(extra), timeout=15)
                self.assertNotEqual(r.returncode, 0, f"{cmd[1]} accepted repeated-slash virtual-fs")

            # 2. Backslash traversal refusal with PII scrubbed
            trav_cases = [
                ["/bin/bash", str(arch / "kernel/minipc/make-bundle.sh"), "--out", "/mnt/zara_mb\\..\\out"],
                ["/bin/bash", str(arch / "kernel/minipc/run-wcos.sh"), "--bundle", "D:/Users/zara_rw\\..\\b"],
                [sys.executable, str(arch / PY_TARGET), "/mnt/zara_ct\\..\\img"],
                ["/bin/bash", str(arch / "kernel/preview/verify-preview-release.sh"), "D:/Users/zara_vr\\..\\rel"],
            ]
            for cmd in trav_cases:
                r = subprocess.run(cmd, capture_output=True, text=True, env=_clean_env(), timeout=15)
                self.assertNotEqual(r.returncode, 0, f"{cmd[1]} accepted backslash traversal")
                self.assertNotIn("zara_", r.stdout + r.stderr, f"{cmd[1]} leaked PII")

            # 3. 0o000 unreadable-file refusal on check_test_only.py
            unreadable = root / "img-000.raw"
            unreadable.write_bytes(b"\x00" * 4096)
            os.chmod(unreadable, 0o000)
            try:
                r_ur = subprocess.run(
                    [sys.executable, str(arch / PY_TARGET), str(unreadable)],
                    capture_output=True, text=True, env=_clean_env(), timeout=15,
                )
                self.assertNotEqual(r_ur.returncode, 0, "check_test_only.py must refuse 0o000 image")
            finally:
                os.chmod(unreadable, 0o600)

            # 4. 0o555 deepest-existing-ancestor pre-mkdir zero-residue refusal
            ro_dir = root / "ro_out"
            ro_dir.mkdir()
            os.chmod(ro_dir, 0o555)
            try:
                r_mb = subprocess.run(
                    ["/bin/bash", str(arch / "kernel/minipc/make-bundle.sh"), "--out", str(ro_dir / "nested" / "b")],
                    capture_output=True, text=True, env=_clean_env(), timeout=15,
                )
                self.assertEqual(r_mb.returncode, 2, r_mb.stderr)
                self.assertFalse((ro_dir / "nested").exists())

                r_gn = subprocess.run(
                    ["/bin/bash", str(arch / "kernel/preview/generate-release-notes.sh"), "--out", str(ro_dir / "nested2" / "notes.md"), str(root)],
                    capture_output=True, text=True, env=_clean_env(), timeout=15,
                )
                self.assertEqual(r_gn.returncode, 2, r_gn.stderr)
                self.assertFalse((ro_dir / "nested2").exists())
            finally:
                os.chmod(ro_dir, 0o700)


if __name__ == "__main__":
    unittest.main()
