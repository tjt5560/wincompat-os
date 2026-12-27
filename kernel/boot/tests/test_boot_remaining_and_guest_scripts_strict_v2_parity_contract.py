#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict v2 bare-metal Live USB / clean-archive parity contract for
kernel/boot/{build-initramfs,build-wine-prefix-template,ensure-pkgs,fetch-distro-kernel,wine-boot-test}.sh
and kernel/boot/guest/{wcos-diag,wcos-wine-tests}.sh.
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
BASH_SCRIPTS = (
    "build-initramfs.sh",
    "build-wine-prefix-template.sh",
    "ensure-pkgs.sh",
    "fetch-distro-kernel.sh",
    "wine-boot-test.sh",
)
SH_SCRIPTS = (
    "guest/wcos-diag.sh",
    "guest/wcos-wine-tests.sh",
)
ALL_SCRIPTS = BASH_SCRIPTS + SH_SCRIPTS


def _clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C",
    }
    if extra:
        env.update(extra)
    return env


class TestBootRemainingAndGuestScriptsStrictV2Parity(unittest.TestCase):
    def test_spdx_executable_syntax_and_static_v2_guards(self) -> None:
        for rel in ALL_SCRIPTS:
            p = BOOT_DIR / rel
            self.assertTrue(p.is_file(), rel)
            self.assertTrue(os.access(p, os.X_OK), f"{rel} not executable")
            text = p.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:300], rel)
            start = text.index("_scrub_path() {")
            fn_def = text[start:text.index("\n}\n", start) + 3]
            for raw in ("/root", "/root/private-file", "file://localhost/root/private-file",
                        "\\root\\private-file", "%2Froot%2Fprivate-file", "/ROOT/private-file"):
                scrub = subprocess.run(
                    [("/bin/bash" if rel in BASH_SCRIPTS else "/bin/sh"), "-c", fn_def + '\n_scrub_path "$1"', "_", raw],
                    capture_output=True, text=True, env=_clean_env(), timeout=10,
                )
                self.assertEqual(scrub.returncode, 0, scrub.stderr)
                self.assertIn("/<user-dir>", scrub.stdout, (rel, raw, scrub.stdout))
                self.assertNotIn("private-file", scrub.stdout, (rel, raw, scrub.stdout))
                self.assertNotRegex(scrub.stdout.lower(), r"[/\\]root(?:$|[/\\])")
            for raw in ("/tmp/rootfs-wine/etc", "/usr/rootfs"):
                scrub = subprocess.run(
                    [("/bin/bash" if rel in BASH_SCRIPTS else "/bin/sh"), "-c", fn_def + '\n_scrub_path "$1"', "_", raw],
                    capture_output=True, text=True, env=_clean_env(), timeout=10,
                )
                self.assertEqual(scrub.returncode, 0, scrub.stderr)
                self.assertEqual(scrub.stdout, raw, rel)
            self.assertIn("isinstance(fl, int)", text, rel)
            self.assertIn("[ ! -L ", text, rel)
            shell_bin = "bash" if rel in BASH_SCRIPTS else "sh"
            r = subprocess.run([shell_bin, "-n", str(p)], capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 0, f"{shell_bin} -n failed for {rel}: {r.stderr}")

        self.assertIn('chmod 700 "$ROOT_TMP" 2>/dev/null || true', (BOOT_DIR / "fetch-distro-kernel.sh").read_text(encoding="utf-8"))
        self.assertIn('chmod +x "$STAGE/init" 2>/dev/null || true', (BOOT_DIR / "build-initramfs.sh").read_text(encoding="utf-8"))
        self.assertIn('chmod 0700 "$WT_TMP" 2>/dev/null || true', (BOOT_DIR / "guest/wcos-wine-tests.sh").read_text(encoding="utf-8"))

    def test_scrub_path_stripped_path_and_rootfs_boundary_bash_and_sh(self) -> None:
        samples = [
            ("/home/alice_g2/x", "alice_g2"),
            ("/Users/bob_g2/x", "bob_g2"),
            ("/run/media/carol_g2/usb", "carol_g2"),
            ("/media/dave_g2/usb", "dave_g2"),
            ("/mnt/erin_g2\\..\\x", "erin_g2"),
            ("C:\\Users\\frank_g2\\x", "frank_g2"),
            ("C:\\\\Users\\\\grace_g2\\\\x", "grace_g2"),
            ("D:/Users/heidi_g2/x", "heidi_g2"),
        ]
        stripped_env = {"PATH": "", "HOME": "/nonexistent", "LC_ALL": "C"}
        for rel, sh_bin in (("build-initramfs.sh", "/bin/bash"), ("guest/wcos-diag.sh", "/bin/sh")):
            text = (BOOT_DIR / rel).read_text(encoding="utf-8")
            start = text.index("_scrub_path() {")
            end = text.index("\n}\n", start) + 3
            fn_def = text[start:end]
            for raw, tok in samples:
                r = subprocess.run(
                    [sh_bin, "-c", fn_def + '\n_scrub_path "$1"', "_", raw],
                    capture_output=True, text=True, env=stripped_env, timeout=10,
                )
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertNotIn(tok, r.stdout, f"{rel} leaked {tok!r} in {r.stdout!r}")

            r_rf = subprocess.run(
                [sh_bin, "-c", fn_def + '\n_scrub_path "$1"', "_", "/tmp/rootfs-wine/etc"],
                capture_output=True, text=True, env=stripped_env, timeout=10,
            )
            self.assertEqual(r_rf.returncode, 0)
            self.assertEqual(r_rf.stdout, "/tmp/rootfs-wine/etc")

    def test_clean_non_git_archive_fail_closed_runtime(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            arch = root / "archive" / "kernel" / "boot"
            (arch / "guest").mkdir(parents=True)
            for rel in ALL_SCRIPTS:
                shutil.copy2(BOOT_DIR / rel, arch / rel)
            self.assertFalse((root / "archive" / ".git").exists())

            # 1. Repeated-slash virtual-fs refusal
            vfs_cases = [
                ("/bin/bash", "build-wine-prefix-template.sh", ["///proc/self"], {}),
                ("/bin/bash", "ensure-pkgs.sh", ["//dev/null", "bash"], {}),
                ("/bin/bash", "fetch-distro-kernel.sh", ["///sys/power"], {}),
                ("/bin/bash", "wine-boot-test.sh", ["///proc/self/exe"], {}),
                ("/bin/sh", "guest/wcos-wine-tests.sh", [], {"WCOS_WINE_TEMPLATE": "///proc/self", "HOME": str(root), "WINEPREFIX": str(root / "wp")}),
            ]
            for sh_bin, rel, args, extra_env in vfs_cases:
                r = subprocess.run(
                    [sh_bin, str(arch / rel), *args],
                    capture_output=True, text=True, env=_clean_env(extra_env), timeout=15,
                )
                self.assertEqual(r.returncode, 2, f"{rel} should refuse repeated-slash virtual-fs: {r.stderr}")

            # Direct POSIX _reject_unsafe_path check on guest/wcos-diag.sh
            diag_text = (arch / "guest/wcos-diag.sh").read_text(encoding="utf-8")
            fn_end = diag_text.index('if [ "${HOME+set}" != "set" ]; then HOME=/root; fi')
            r_diag = subprocess.run(
                ["/bin/sh", "-c", diag_text[:fn_end] + '\n_reject_unsafe_path "OUT" "///proc/self"'],
                capture_output=True, text=True, env=_clean_env(), timeout=10,
            )
            self.assertEqual(r_diag.returncode, 2, r_diag.stderr)

            # 2. Backslash traversal with /mnt/ & forward-slash Windows PII scrubbed
            trav_cases = [
                ("/bin/bash", "build-wine-prefix-template.sh", ["/mnt/zara_tpl\\..\\rootfs"], {}),
                ("/bin/bash", "ensure-pkgs.sh", ["D:/Users/zara_ep\\..\\rootfs", "bash"], {}),
                ("/bin/bash", "fetch-distro-kernel.sh", ["/mnt/zara_fk\\..\\out"], {}),
                ("/bin/bash", "wine-boot-test.sh", ["/mnt/zara_wb\\..\\bzImage"], {}),
                ("/bin/sh", "guest/wcos-wine-tests.sh", [], {"WCOS_WINE_TEMPLATE": "/mnt/zara_wt\\..\\tpl", "HOME": str(root), "WINEPREFIX": str(root / "wp")}),
            ]
            for sh_bin, rel, args, extra_env in trav_cases:
                r = subprocess.run(
                    [sh_bin, str(arch / rel), *args],
                    capture_output=True, text=True, env=_clean_env(extra_env), timeout=15,
                )
                self.assertEqual(r.returncode, 2, f"{rel} should refuse backslash traversal: {r.stderr}")
                self.assertNotIn("zara_", r.stdout + r.stderr, f"{rel} leaked PII")

            # 3. 0o000 unreadable-file refusal on wine-boot-test.sh
            unreadable = root / "bzImage-000"
            unreadable.write_bytes(b"fake")
            os.chmod(unreadable, 0o000)
            try:
                r_ur = subprocess.run(
                    ["/bin/bash", str(arch / "wine-boot-test.sh"), str(unreadable)],
                    capture_output=True, text=True, env=_clean_env(), timeout=15,
                )
                self.assertEqual(r_ur.returncode, 2, r_ur.stderr)
            finally:
                os.chmod(unreadable, 0o600)

            # 4. 0o555 deepest-existing-ancestor pre-mkdir zero-residue refusal
            ro_parent = root / "ro_parent"
            ro_parent.mkdir()
            shutil.copy2(BOOT_DIR / "build-initramfs.sh", ro_parent / "build-initramfs.sh")
            os.chmod(ro_parent, 0o555)
            try:
                r_bi = subprocess.run(
                    ["/bin/bash", str(ro_parent / "build-initramfs.sh")],
                    capture_output=True, text=True, env=_clean_env(), timeout=15,
                )
                self.assertEqual(r_bi.returncode, 2, r_bi.stderr)
                self.assertFalse((ro_parent / "work").exists())

                r_fk = subprocess.run(
                    ["/bin/bash", str(arch / "fetch-distro-kernel.sh"), str(ro_parent / "nested" / "out")],
                    capture_output=True, text=True, env=_clean_env(), timeout=15,
                )
                self.assertEqual(r_fk.returncode, 2, r_fk.stderr)
                self.assertFalse((ro_parent / "nested").exists())

                r_ep = subprocess.run(
                    ["/bin/bash", str(arch / "ensure-pkgs.sh"), str(ro_parent), "bash"],
                    capture_output=True, text=True, env=_clean_env(), timeout=15,
                )
                self.assertEqual(r_ep.returncode, 2, r_ep.stderr)

                r_wt = subprocess.run(
                    ["/bin/sh", str(arch / "guest/wcos-wine-tests.sh")],
                    capture_output=True, text=True,
                    env=_clean_env({"HOME": str(ro_parent / "nested_home"), "WINEPREFIX": str(ro_parent / "nested_wp")}),
                    timeout=15,
                )
                self.assertEqual(r_wt.returncode, 2, r_wt.stderr)
                self.assertFalse((ro_parent / "nested_home").exists())
            finally:
                os.chmod(ro_parent, 0o700)


if __name__ == "__main__":
    unittest.main()
