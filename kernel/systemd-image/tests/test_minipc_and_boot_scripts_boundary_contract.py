# SPDX-License-Identifier: MPL-2.0
"""Host-only fail-closed boundary contract tests for minipc and boot shell scripts.

Verifies path/arg/symlink/ancestor/FIFO/traversal/virtual-FS guards, bounded reads,
safe temp staging/traps, and strict numeric/flag validation across:
  - kernel/minipc/make-bundle.sh
  - kernel/minipc/run-wcos.sh
  - kernel/boot/verify-config.sh
  - kernel/boot/run-qemu.sh
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
MAKE_BUNDLE = REPO_ROOT / "kernel" / "minipc" / "make-bundle.sh"
RUN_WCOS = REPO_ROOT / "kernel" / "minipc" / "run-wcos.sh"
VERIFY_CFG = REPO_ROOT / "kernel" / "boot" / "verify-config.sh"
RUN_QEMU = REPO_ROOT / "kernel" / "boot" / "run-qemu.sh"
ALL_SCRIPTS = (MAKE_BUNDLE, RUN_WCOS, VERIFY_CFG, RUN_QEMU)


def _run(script: pathlib.Path, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    merged = dict(os.environ)
    if env:
        merged.update(env)
    return subprocess.run(
        ["bash", str(script), *args],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
        env=merged,
    )


class TestMinipcAndBootScriptsBoundaryContract(unittest.TestCase):
    def test_spdx_bash_syntax_and_guard_presence(self) -> None:
        for script in ALL_SCRIPTS:
            text = script.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:240], str(script))
            self.assertIn("_reject_unsafe_path", text, str(script))
            res = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, timeout=10, check=False)
            self.assertEqual(res.returncode, 0, f"bash -n failed for {script}: {res.stderr}")
        mb_text = MAKE_BUNDLE.read_text(encoding="utf-8")
        self.assertIn("chmod 700", mb_text)
        self.assertIn("EXIT INT TERM", mb_text)

    def test_make_bundle_refuses_bad_compress_level(self) -> None:
        for bad in ("0", "20", "-1", "abc", "10;id"):
            r = _run(MAKE_BUNDLE, env={"BUNDLE_COMPRESS_LEVEL": bad})
            self.assertEqual(r.returncode, 2, f"expected rc=2 for {bad!r}, got {r.returncode}: {r.stderr}")

    def test_run_wcos_refuses_bad_args_symlinks_fifos_and_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real_dir = root / "bundle"
            real_dir.mkdir()
            sym_dir = root / "sym_bundle"
            sym_dir.symlink_to(real_dir)
            file_not_dir = root / "notadir"
            file_not_dir.write_text("x", encoding="utf-8")
            fifo_log = root / "live.fifo"
            os.mkfifo(fifo_log)
            sym_log = root / "live.sym"
            sym_log.symlink_to(file_not_dir)

            # Bad numeric / format args
            for args in (
                ("--test", "boot", "--smp", "0"),
                ("--test", "boot", "--smp", "256"),
                ("--test", "boot", "--timeout", "0"),
                ("--test", "boot", "--wait-idle", "999999"),
                ("--test", "boot", "--mem", "2G;id"),
                ("--test", "boot", "--cpu", "host;rm"),
            ):
                r = _run(RUN_WCOS, *args)
                self.assertEqual(r.returncode, 2, f"expected rc=2 for {args}: {r.stderr}")

            # Unsafe --bundle, --results, --live-log
            for args in (
                ("--test", "boot", "--bundle", str(sym_dir)),
                ("--test", "boot", "--bundle", str(root / "a" / ".." / "b")),
                ("--test", "boot", "--bundle", "/proc/self"),
                ("--test", "boot", "--results", str(file_not_dir)),
                ("--test", "boot", "--results", str(sym_dir / "res")),
                ("--test", "boot", "--live-log", str(fifo_log)),
                ("--test", "boot", "--live-log", str(sym_log)),
                ("--test", "boot", "--live-log", "/dev/null"),
                ("--test", "boot", "--live-log", str(root / "a" / ".." / "log")),
            ):
                r = _run(RUN_WCOS, *args)
                self.assertEqual(r.returncode, 2, f"expected rc=2 for {args}: {r.stderr}")

    def test_verify_config_refuses_symlinks_fifos_traversal_virtual_and_oversize(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real_cfg = root / "dot.config"
            real_cfg.write_text("CONFIG_FOO=y\n", encoding="utf-8")
            sym_cfg = root / "sym.config"
            sym_cfg.symlink_to(real_cfg)
            fifo_cfg = root / "fifo.config"
            os.mkfifo(fifo_cfg)
            real_sub = root / "sub"
            real_sub.mkdir()
            sym_sub = root / "sym_sub"
            sym_sub.symlink_to(real_sub)
            big_cfg = root / "big.config"
            with open(big_cfg, "wb") as fh:
                fh.truncate(9 * 1024 * 1024)

            # Wrong arg count
            r = _run(VERIFY_CFG)
            self.assertEqual(r.returncode, 2)
            r = _run(VERIFY_CFG, str(real_cfg), str(real_cfg), str(real_cfg))
            self.assertEqual(r.returncode, 2)
            self.assertIn("usage: verify-config.sh", r.stderr)

            # The optional second argument selects a fragment, which is still verified.
            r = _run(VERIFY_CFG, str(real_cfg), str(real_cfg))
            self.assertEqual(r.returncode, 1, r.stderr)
            self.assertIn("LSM-CHECK: no CONFIG_LSM", r.stdout)
            valid_cfg = root / "valid.config"
            valid_cfg.write_text('CONFIG_FOO=y\nCONFIG_LSM="capability"\n', encoding="utf-8")
            r = _run(VERIFY_CFG, str(valid_cfg), str(valid_cfg))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

            # Symlink, symlinked ancestor, FIFO, traversal, virtual FS, oversize
            for bad in (
                str(sym_cfg),
                str(sym_sub / "dot.config"),
                str(fifo_cfg),
                str(root / "sub" / ".." / "dot.config"),
                "/proc/config.gz",
                str(big_cfg),
            ):
                r = _run(VERIFY_CFG, bad)
                self.assertEqual(r.returncode, 2, f"expected rc=2 for {bad}: {r.stderr}")
                r = _run(VERIFY_CFG, str(real_cfg), bad)
                self.assertEqual(r.returncode, 2, f"expected rc=2 for fragment {bad}: {r.stderr}")

    def test_run_qemu_refuses_bad_env_symlinks_fifos_traversal_and_virtual(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real_k = root / "bzImage"
            real_k.write_bytes(b"\x00" * 32)
            sym_k = root / "sym_k"
            sym_k.symlink_to(real_k)
            fifo_k = root / "fifo_k"
            os.mkfifo(fifo_k)
            real_i = root / "initrd.cpio.gz"
            real_i.write_bytes(b"\x00" * 32)
            sym_i = root / "sym_i"
            sym_i.symlink_to(real_i)
            fifo_i = root / "fifo_i"
            os.mkfifo(fifo_i)

            # Too many positional args
            r = _run(RUN_QEMU, str(real_k), str(real_k))
            self.assertEqual(r.returncode, 2)

            # Bad kernel paths
            for bad_k in (str(sym_k), str(fifo_k), "/dev/zero", str(root / "a" / ".." / "bzImage")):
                r = _run(RUN_QEMU, bad_k)
                self.assertEqual(r.returncode, 2, f"expected rc=2 for kernel {bad_k}: {r.stderr}")

            # Bad env vars
            for env in (
                {"QEMU_ACCEL": "hvf"},
                {"QEMU_SMP": "0"},
                {"QEMU_SMP": "999"},
                {"QEMU_TIMEOUT": "0"},
                {"QEMU_MEM": "512M;id"},
                {"INITRD": str(sym_i)},
                {"INITRD": str(fifo_i)},
                {"INITRD": "/proc/self/exe"},
                {"INITRD": str(root / "a" / ".." / "initrd")},
            ):
                r = _run(RUN_QEMU, str(real_k), env=env)
                self.assertEqual(r.returncode, 2, f"expected rc=2 for env {env}: {r.stderr}")


if __name__ == "__main__":
    unittest.main()
