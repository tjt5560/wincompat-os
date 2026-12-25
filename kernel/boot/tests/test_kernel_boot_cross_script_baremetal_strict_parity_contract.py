#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 WCOS contributors
"""Cross-script bare-metal Live USB / offline fail-closed strict-parity contract
for kernel/boot/ (host-only, zero network, zero QEMU)."""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
BOOT = REPO / "kernel" / "boot"
BUILD_WINE_TPL = BOOT / "build-wine-prefix-template.sh"
ENSURE_PKGS = BOOT / "ensure-pkgs.sh"
FETCH_DISTRO = BOOT / "fetch-distro-kernel.sh"
WINE_BOOT_TEST = BOOT / "wine-boot-test.sh"


def _run(
    script: Path,
    args: list[str],
    *,
    env_extra: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        ["bash", str(script), *args],
        text=True,
        capture_output=True,
        env=env,
        timeout=30,
        check=False,
    )


def _tracked_boot_scripts() -> list[Path]:
    out = subprocess.check_output(
        ["git", "ls-files", "kernel/boot/"],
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


class TestKernelBootStaticParity(unittest.TestCase):
    def test_all_tracked_boot_scripts_have_spdx_and_valid_syntax(self) -> None:
        scripts = _tracked_boot_scripts()
        self.assertGreaterEqual(len(scripts), 16)
        for p in scripts:
            rel = str(p.relative_to(REPO))
            with self.subTest(script=rel):
                text = p.read_text(encoding="utf-8")
                shebang = text.splitlines()[0] if text else ""
                m = re.search(r"SPDX-License-Identifier:\s*(\S+)", text[:400])
                self.assertIsNotNone(m, f"missing SPDX in {rel}")
                assert m is not None
                self.assertEqual(m.group(1), "MPL-2.0", f"unexpected SPDX in {rel}")
                shell_cmd = "bash" if "bash" in shebang else "sh"
                res = subprocess.run(
                    [shell_cmd, "-n", str(p)],
                    text=True,
                    capture_output=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, f"{rel}: {res.stderr}")

    def test_all_host_boot_sh_scripts_have_strict_mode_and_helpers(self) -> None:
        host_sh = sorted(p for p in BOOT.glob("*.sh") if p.is_file())
        self.assertGreaterEqual(len(host_sh), 12)
        for p in host_sh:
            with self.subTest(script=p.name):
                text = p.read_text(encoding="utf-8")
                self.assertIn("set -euo pipefail", text[:2500])
                for helper in (
                    "_scrub_path()",
                    "_reject_unreadable_file()",
                    "_reject_unsafe_path()",
                ):
                    self.assertIn(helper, text, f"{p.name} missing {helper}")
                if p.name not in ("run-qemu.sh", "verify-config.sh"):
                    self.assertIn(
                        "_reject_readonly_dir()",
                        text,
                        f"{p.name} missing _reject_readonly_dir()",
                    )


class TestBuildWinePrefixTemplateFailClosed(unittest.TestCase):
    def test_readonly_symlink_fifo_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ro_root = Path(td) / "rootfs_ro"
            (ro_root / "etc").mkdir(parents=True)
            os.chmod(ro_root, 0o555)
            try:
                res = _run(BUILD_WINE_TPL, [str(ro_root)])
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn("read-only", res.stderr.lower())
                self.assertEqual([p.name for p in ro_root.iterdir()], ["etc"])
            finally:
                os.chmod(ro_root, 0o755)

            link = Path(td) / "link"
            link.symlink_to(ro_root)
            fifo = Path(td) / "fifo"
            os.mkfifo(fifo)
            for bad in (link, fifo):
                r = _run(BUILD_WINE_TPL, [str(bad)])
                self.assertEqual(r.returncode, 2, r.stderr)

            r_pii = _run(BUILD_WINE_TPL, ["/home/alice_boot_secret/../rootfs"])
            self.assertEqual(r_pii.returncode, 2, r_pii.stderr)
            self.assertNotIn("alice_boot_secret", r_pii.stderr)
            self.assertIn("/<user-dir>", r_pii.stderr)


class TestEnsurePkgsFailClosed(unittest.TestCase):
    def test_readonly_symlink_fifo_bad_pkg_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ro_root = Path(td) / "rootfs_ro"
            ro_root.mkdir()
            os.chmod(ro_root, 0o555)
            try:
                res = _run(ENSURE_PKGS, [str(ro_root), "busybox-static"])
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn("read-only", res.stderr.lower())
                self.assertEqual(list(ro_root.iterdir()), [])
            finally:
                os.chmod(ro_root, 0o755)

            link = Path(td) / "link"
            link.symlink_to(ro_root)
            fifo = Path(td) / "fifo"
            os.mkfifo(fifo)
            for bad in (link, fifo):
                r = _run(ENSURE_PKGS, [str(bad), "busybox-static"])
                self.assertEqual(r.returncode, 2, r.stderr)

            r_pkg = _run(ENSURE_PKGS, [str(ro_root), "bad;pkg"])
            self.assertEqual(r_pkg.returncode, 2, r_pkg.stderr)

            r_pii = _run(ENSURE_PKGS, ["/home/bob_boot_secret/../rootfs", "busybox-static"])
            self.assertEqual(r_pii.returncode, 2, r_pii.stderr)
            self.assertNotIn("bob_boot_secret", r_pii.stderr)
            self.assertIn("/<user-dir>", r_pii.stderr)


class TestFetchDistroKernelFailClosed(unittest.TestCase):
    def test_readonly_out_and_work_symlink_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ro_out = Path(td) / "out_ro"
            ro_out.mkdir()
            os.chmod(ro_out, 0o555)
            try:
                res = _run(
                    FETCH_DISTRO,
                    [],
                    env_extra={"OUT_DIR": str(ro_out)},
                )
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn("read-only", res.stderr.lower())
                self.assertEqual(list(ro_out.iterdir()), [])
            finally:
                os.chmod(ro_out, 0o755)

            r_args = _run(FETCH_DISTRO, ["--unexpected"])
            self.assertEqual(r_args.returncode, 2, r_args.stderr)

            r_pii = _run(
                FETCH_DISTRO,
                [],
                env_extra={"OUT_DIR": "/home/carol_boot_secret/../work"},
            )
            self.assertEqual(r_pii.returncode, 2, r_pii.stderr)
            self.assertNotIn("carol_boot_secret", r_pii.stderr)
            self.assertIn("/<user-dir>", r_pii.stderr)


class TestWineBootTestFailClosed(unittest.TestCase):
    def test_readonly_work_unreadable_inputs_symlink_fifo_timeout_and_pii(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            ro_work = tdp / "work_ro"
            ro_work.mkdir()
            k = tdp / "bzImage"
            k.write_bytes(b"fake-kernel")
            img = tdp / "rootfs.ext4"
            img.write_bytes(b"fake-img")

            os.chmod(ro_work, 0o555)
            try:
                res = _run(
                    WINE_BOOT_TEST,
                    [str(k)],
                    env_extra={"WORK": str(ro_work), "WINE_IMG": str(img)},
                )
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn("read-only", res.stderr.lower())
                self.assertEqual(list(ro_work.iterdir()), [])
            finally:
                os.chmod(ro_work, 0o755)

            os.chmod(k, 0o000)
            try:
                r_uk = _run(
                    WINE_BOOT_TEST,
                    [str(k)],
                    env_extra={"WORK": str(ro_work), "WINE_IMG": str(img)},
                )
                self.assertEqual(r_uk.returncode, 2, r_uk.stderr)
                self.assertIn("unreadable", r_uk.stderr.lower())
            finally:
                os.chmod(k, 0o600)

            os.chmod(img, 0o000)
            try:
                r_ui = _run(
                    WINE_BOOT_TEST,
                    [str(k)],
                    env_extra={"WORK": str(ro_work), "WINE_IMG": str(img)},
                )
                self.assertEqual(r_ui.returncode, 2, r_ui.stderr)
                self.assertIn("unreadable", r_ui.stderr.lower())
            finally:
                os.chmod(img, 0o600)

            link_k = tdp / "link_k"
            link_k.symlink_to(k)
            fifo_k = tdp / "fifo_k"
            os.mkfifo(fifo_k)
            for bad in (link_k, fifo_k):
                r = _run(WINE_BOOT_TEST, [str(bad)], env_extra={"WORK": str(ro_work)})
                self.assertEqual(r.returncode, 2, r.stderr)

            r_to = _run(
                WINE_BOOT_TEST,
                [str(k)],
                env_extra={
                    "WORK": str(ro_work),
                    "WINE_IMG": str(img),
                    "QEMU_TIMEOUT": "99999",
                },
            )
            self.assertEqual(r_to.returncode, 2, r_to.stderr)
            self.assertIn("86400", r_to.stderr)

            r_pii = _run(
                WINE_BOOT_TEST,
                ["/home/dave_boot_secret/../bzImage"],
                env_extra={"WORK": str(ro_work)},
            )
            self.assertEqual(r_pii.returncode, 2, r_pii.stderr)
            self.assertNotIn("dave_boot_secret", r_pii.stderr)
            self.assertIn("/<user-dir>", r_pii.stderr)


if __name__ == "__main__":
    unittest.main()
