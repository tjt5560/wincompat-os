#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only boundary contract for kernel/boot install and fetch scripts.

Covers fail-closed path/symlink/ancestor/traversal/FIFO/virtual-FS guards,
strict option/arg/env validation (exit 2), bounded reads, safe 0700 temp paths,
and EXIT INT TERM cleanup traps across:
  - kernel/boot/build-wine-prefix-template.sh
  - kernel/boot/fetch-distro-kernel.sh
  - kernel/boot/install-guest.sh
  - kernel/boot/install-security.sh
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
BUILD_TPL = REPO / "kernel" / "boot" / "build-wine-prefix-template.sh"
FETCH_DISTRO = REPO / "kernel" / "boot" / "fetch-distro-kernel.sh"
INSTALL_GUEST = REPO / "kernel" / "boot" / "install-guest.sh"
INSTALL_SEC = REPO / "kernel" / "boot" / "install-security.sh"
ALL_SCRIPTS = (BUILD_TPL, FETCH_DISTRO, INSTALL_GUEST, INSTALL_SEC)


def _run(cmd: list[str], env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        cmd,
        cwd=str(REPO),
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )


class TestBootInstallAndFetchScriptsBoundaryContract(unittest.TestCase):
    def test_bash_syntax_and_hardening_invariants(self) -> None:
        for script in ALL_SCRIPTS:
            with self.subTest(script=script.name):
                res = _run(["bash", "-n", str(script)])
                self.assertEqual(res.returncode, 0, res.stderr)
                src = script.read_text(encoding="utf-8")
                self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
                self.assertIn("_reject_unsafe_path()", src)
                self.assertIn("realpath -m", src)
                self.assertIn("EXIT INT TERM", src)

        tpl_src = BUILD_TPL.read_text(encoding="utf-8")
        self.assertIn('head -c 256 "$STAMP"', tpl_src)
        self.assertIn('sudo mktemp -d "$D/tmp/wcos-prefix-build.XXXXXX"', tpl_src)
        self.assertIn('sudo chmod 0700 "$BUILD_HOST"', tpl_src)

        fd_src = FETCH_DISTRO.read_text(encoding="utf-8")
        self.assertIn('mktemp -d "$WORK/root.XXXXXX"', fd_src)
        self.assertIn('chmod 700 "$ROOT_TMP"', fd_src)

        ig_src = INSTALL_GUEST.read_text(encoding="utf-8")
        self.assertIn('SCANC="$ROOT/compat/launcher/wcos_scan.py"', ig_src)

    def test_build_wine_prefix_template_rejects_bad_args_env_and_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real_dir = root / "rootfs"
            (real_dir / "etc").mkdir(parents=True)
            sym_dir = root / "sym-rootfs"
            sym_dir.symlink_to(real_dir)
            fifo_p = root / "rootfs.fifo"
            os.mkfifo(fifo_p)
            empty_dir = root / "empty"
            empty_dir.mkdir()

            cases: list[tuple[list[str], dict[str, str]]] = [
                ([], {}),
                ([str(real_dir), "extra"], {}),
                ([str(real_dir)], {"FORCE_WINE_TEMPLATE": "2"}),
                (["/"], {}),
                (["/dev"], {}),
                (["/proc"], {}),
                (["/sys"], {}),
                ([str(sym_dir)], {}),
                ([str(sym_dir / "sub")], {}),
                ([str(fifo_p)], {}),
                ([str(empty_dir)], {}),
                ([str(root / ".." / "escape")], {}),
            ]
            for args, env_extra in cases:
                with self.subTest(args=args, env=env_extra):
                    res = _run(["bash", str(BUILD_TPL), *args], env_extra=env_extra)
                    self.assertEqual(res.returncode, 2, f"stdout={res.stdout!r} stderr={res.stderr!r}")

    def test_fetch_distro_kernel_rejects_unexpected_args(self) -> None:
        res = _run(["bash", str(FETCH_DISTRO), "--unexpected"])
        self.assertEqual(res.returncode, 2, f"stdout={res.stdout!r} stderr={res.stderr!r}")

    def test_install_guest_rejects_bad_args_paths_and_work_env(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real_dir = root / "rootfs"
            (real_dir / "etc").mkdir(parents=True)
            sym_dir = root / "sym-rootfs"
            sym_dir.symlink_to(real_dir)
            fifo_p = root / "work.fifo"
            os.mkfifo(fifo_p)
            empty_dir = root / "empty"
            empty_dir.mkdir()

            cases: list[tuple[list[str], dict[str, str]]] = [
                ([], {}),
                ([str(real_dir), "extra"], {}),
                (["/"], {}),
                (["/dev"], {}),
                (["/proc"], {}),
                ([str(sym_dir)], {}),
                ([str(fifo_p)], {}),
                ([str(empty_dir)], {}),
                ([str(root / ".." / "escape")], {}),
                ([str(real_dir)], {"WORK": "/dev/shm"}),
                ([str(real_dir)], {"WORK": str(sym_dir)}),
                ([str(real_dir)], {"WORK": str(fifo_p)}),
                ([str(real_dir)], {"WORK": str(root / ".." / "work")}),
            ]
            for args, env_extra in cases:
                with self.subTest(args=args, env=env_extra):
                    res = _run(["bash", str(INSTALL_GUEST), *args], env_extra=env_extra)
                    self.assertEqual(res.returncode, 2, f"stdout={res.stdout!r} stderr={res.stderr!r}")

    def test_install_security_rejects_bad_args_and_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real_dir = root / "rootfs"
            real_dir.mkdir()
            sym_dir = root / "sym-rootfs"
            sym_dir.symlink_to(real_dir)
            fifo_p = root / "rootfs.fifo"
            os.mkfifo(fifo_p)
            missing_dir = root / "does-not-exist"

            cases: list[list[str]] = [
                [],
                [str(real_dir), "extra"],
                ["/"],
                ["/dev"],
                ["/proc"],
                ["/sys"],
                [str(sym_dir)],
                [str(sym_dir / "sub")],
                [str(fifo_p)],
                [str(missing_dir)],
                [str(root / ".." / "escape")],
            ]
            for args in cases:
                with self.subTest(args=args):
                    res = _run(["bash", str(INSTALL_SEC), *args])
                    self.assertEqual(res.returncode, 2, f"stdout={res.stdout!r} stderr={res.stderr!r}")


if __name__ == "__main__":
    unittest.main()
