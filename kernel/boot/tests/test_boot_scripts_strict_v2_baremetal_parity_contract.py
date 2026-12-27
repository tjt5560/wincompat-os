#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict v2 bare-metal Live USB / clean-archive parity contract for
kernel/boot/{boot-test,build-kernel,build-rootfs,install-guest,install-security,run-qemu,verify-config}.sh.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
BOOT_DIR = REPO / "kernel" / "boot"
ALL_SCRIPTS = (
    "boot-test.sh",
    "build-kernel.sh",
    "build-rootfs.sh",
    "install-guest.sh",
    "install-security.sh",
    "run-qemu.sh",
    "verify-config.sh",
)
WRITE_SCRIPTS = (
    "boot-test.sh",
    "build-kernel.sh",
    "build-rootfs.sh",
    "install-guest.sh",
    "install-security.sh",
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


class TestBootScriptsStrictV2Parity(unittest.TestCase):
    def test_spdx_executable_syntax_and_static_v2_guards(self) -> None:
        for fname in ALL_SCRIPTS:
            p = BOOT_DIR / fname
            self.assertTrue(p.is_file(), fname)
            self.assertTrue(os.access(p, os.X_OK), f"{fname} not executable")
            text = p.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:300], fname)
            start = text.index("_scrub_path() {")
            fn_def = text[start:text.index("\n}\n", start) + 3]
            for raw in ("/root", "/root/private-file", "file://localhost/root/private-file",
                        "\\root\\private-file", "%2Froot%2Fprivate-file", "/ROOT/private-file"):
                scrub = subprocess.run(
                    ["/bin/bash", "-c", fn_def + '\n_scrub_path "$1"', "_", raw],
                    capture_output=True, text=True, env=_clean_env(), timeout=10,
                )
                self.assertEqual(scrub.returncode, 0, scrub.stderr)
                self.assertIn("/<user-dir>", scrub.stdout, (fname, raw, scrub.stdout))
                self.assertNotIn("private-file", scrub.stdout, (fname, raw, scrub.stdout))
                self.assertNotRegex(scrub.stdout.lower(), r"[/\\]root(?:$|[/\\])")
            for raw in ("/tmp/rootfs-wine/etc", "/usr/rootfs"):
                scrub = subprocess.run(
                    ["/bin/bash", "-c", fn_def + '\n_scrub_path "$1"', "_", raw],
                    capture_output=True, text=True, env=_clean_env(), timeout=10,
                )
                self.assertEqual(scrub.returncode, 0, scrub.stderr)
                self.assertEqual(scrub.stdout, raw, fname)
            self.assertIn('while [[ "$p_slash" == //* ]]', text, fname)
            self.assertIn("8#444", text, fname)
            r = subprocess.run(["bash", "-n", str(p)], capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 0, f"bash -n failed for {fname}: {r.stderr}")

        for fname in WRITE_SCRIPTS:
            text = (BOOT_DIR / fname).read_text(encoding="utf-8")
            self.assertIn('if [ ! -L "$cur" ] && [ -e "$cur" ]; then', text, fname)
            self.assertIn("isinstance(fl, int)", text, fname)
            self.assertIn("8#222", text, fname)

        bt = (BOOT_DIR / "boot-test.sh").read_text(encoding="utf-8")
        self.assertIn('chmod 600 "$CLEAN" 2>/dev/null || true', bt)

    def test_scrub_path_stripped_path_and_rootfs_boundary(self) -> None:
        p = BOOT_DIR / "boot-test.sh"
        text = p.read_text(encoding="utf-8")
        start = text.index("_scrub_path() {")
        end = text.index("\n}\n", start) + 3
        fn_def = text[start:end]

        samples = [
            ("/home/alice_b2/img", "alice_b2"),
            ("/Users/bob_b2/img", "bob_b2"),
            ("/run/media/carol_b2/usb", "carol_b2"),
            ("/media/dave_b2/usb", "dave_b2"),
            ("/mnt/erin_b2\\..\\x", "erin_b2"),
            ("C:\\Users\\frank_b2\\img", "frank_b2"),
            ("C:\\\\Users\\\\grace_b2\\\\img", "grace_b2"),
            ("D:/Users/heidi_b2/img", "heidi_b2"),
        ]
        stripped_env = {"PATH": "", "HOME": "/nonexistent", "LC_ALL": "C"}
        for raw, tok in samples:
            r = subprocess.run(
                ["/bin/bash", "-c", fn_def + '\n_scrub_path "$1"', "_", raw],
                capture_output=True, text=True, env=stripped_env, timeout=10,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertNotIn(tok, r.stdout, f"leaked {tok!r} in {r.stdout!r}")

        # Boundary check: /rootfs-wine must never be clobbered by /root scrub
        r_rootfs = subprocess.run(
            ["/bin/bash", "-c", fn_def + '\n_scrub_path "$1"', "_", "/tmp/rootfs-wine/etc"],
            capture_output=True, text=True, env=stripped_env, timeout=10,
        )
        self.assertEqual(r_rootfs.returncode, 0)
        self.assertEqual(r_rootfs.stdout, "/tmp/rootfs-wine/etc")

    def test_clean_non_git_archive_repeated_slash_traversal_0000_and_0555(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            arch = root / "archive" / "kernel" / "boot"
            arch.mkdir(parents=True)
            for fname in ALL_SCRIPTS:
                shutil.copy2(BOOT_DIR / fname, arch / fname)
            self.assertFalse((root / "archive" / ".git").exists())

            # 1. Repeated-slash virtual-fs refusal across all 7 scripts
            cases = [
                ("boot-test.sh", ["///proc/self/exe"], {}),
                ("build-kernel.sh", ["--modules-out", "///dev/null"], {}),
                ("build-rootfs.sh", ["extra-arg"], {}),
                ("install-guest.sh", ["///proc/self"], {}),
                ("install-security.sh", ["//dev/null"], {}),
                ("run-qemu.sh", ["///proc/self/exe"], {}),
                ("verify-config.sh", ["///proc/self/cmdline"], {}),
            ]
            for fname, args, extra_env in cases:
                r = subprocess.run(
                    ["/bin/bash", str(arch / fname), *args],
                    capture_output=True, text=True, env=_clean_env(extra_env), timeout=15,
                )
                self.assertEqual(r.returncode, 2, f"{fname} should refuse repeated-slash virtual-fs: {r.stderr}")

            # 2. Backslash traversal with /mnt/ PII scrubbed
            trav_cases = [
                ("boot-test.sh", ["/mnt/zara_bt\\..\\bzImage"], {}),
                ("build-kernel.sh", ["--modules-out", "D:/Users/zara_bk\\..\\mods"], {}),
                ("build-rootfs.sh", [], {"ROOTFS_HEADROOM_MB": "/mnt/zara_br\\..\\work"}),
                ("install-guest.sh", ["/mnt/zara_ig\\..\\rootfs"], {}),
                ("install-security.sh", ["/mnt/zara_is\\..\\rootfs"], {}),
                ("run-qemu.sh", ["/mnt/zara_rq\\..\\bzImage"], {}),
                ("verify-config.sh", ["/mnt/zara_vc\\..\\cfg"], {}),
            ]
            for fname, args, extra_env in trav_cases:
                r = subprocess.run(
                    ["/bin/bash", str(arch / fname), *args],
                    capture_output=True, text=True, env=_clean_env(extra_env), timeout=15,
                )
                self.assertEqual(r.returncode, 2, f"{fname} should refuse backslash traversal: {r.stderr}")
                self.assertNotIn("zara_", r.stdout + r.stderr, f"{fname} leaked PII")

            # 3. 0o000 unreadable-file refusal
            unreadable = root / "secret.cfg"
            unreadable.write_text("CONFIG_FOO=y\n", encoding="utf-8")
            os.chmod(unreadable, 0o000)
            try:
                for fname in ("boot-test.sh", "run-qemu.sh", "verify-config.sh"):
                    r = subprocess.run(
                        ["/bin/bash", str(arch / fname), str(unreadable)],
                        capture_output=True, text=True, env=_clean_env(), timeout=15,
                    )
                    self.assertEqual(r.returncode, 2, f"{fname} should refuse 0o000 file: {r.stderr}")
            finally:
                os.chmod(unreadable, 0o600)

            # 4. 0o555 deepest-existing-ancestor pre-mkdir zero-residue refusal
            ro_parent = root / "ro_parent"
            ro_parent.mkdir()
            os.chmod(ro_parent, 0o555)
            try:
                sub = str(ro_parent / "nested" / "work")
                for fname, args, extra_env in (
                    
                    ("install-guest.sh", [str(ro_parent)], {}),
                    ("install-security.sh", [str(ro_parent)], {}),
                ):
                    r = subprocess.run(
                        ["/bin/bash", str(arch / fname), *args],
                        capture_output=True, text=True, env=_clean_env(extra_env), timeout=15,
                    )
                    self.assertEqual(r.returncode, 2, f"{fname} should refuse 0o555 parent: {r.stderr}")
                ro_br = ro_parent / "br_only"
                os.chmod(ro_parent, 0o700)
                ro_br.mkdir()
                shutil.copy2(BOOT_DIR / "build-rootfs.sh", ro_br / "build-rootfs.sh")
                shutil.copy2(BOOT_DIR / "boot-test.sh", ro_br / "boot-test.sh")
                os.chmod(ro_br, 0o555)
                try:
                    for rf in ("build-rootfs.sh", "boot-test.sh"):
                        r_br = subprocess.run(
                            ["/bin/bash", str(ro_br / rf)],
                            capture_output=True, text=True, env=_clean_env(), timeout=15,
                        )
                        self.assertEqual(r_br.returncode, 2, f"{rf} should refuse 0o555 work parent: {r_br.stderr}")
                    self.assertFalse((ro_br / "work").exists())
                finally:
                    os.chmod(ro_br, 0o700)
                    shutil.rmtree(ro_br)
                os.chmod(ro_parent, 0o555)
                self.assertEqual(list(ro_parent.iterdir()), [])
            finally:
                os.chmod(ro_parent, 0o700)


if __name__ == "__main__":
    unittest.main()
