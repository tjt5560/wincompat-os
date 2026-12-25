# SPDX-License-Identifier: MPL-2.0
"""Host-only fail-closed boundary contract tests for kernel/preview shell scripts.

Verifies path/arg/symlink/FIFO/traversal/virtual-FS guards, bounded reads,
strict JSON rejection, and safe temp/trap handling across:
  - kernel/preview/package-vm-preview.sh
  - kernel/preview/verify-preview-release.sh
  - kernel/preview/generate-release-notes.sh
  - kernel/preview/run-wcos-vm.sh
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
PREVIEW_DIR = REPO_ROOT / "kernel" / "preview"

PKG_SH = PREVIEW_DIR / "package-vm-preview.sh"
VERIFY_SH = PREVIEW_DIR / "verify-preview-release.sh"
RELNOTES_SH = PREVIEW_DIR / "generate-release-notes.sh"
RUN_SH = PREVIEW_DIR / "run-wcos-vm.sh"
ALL_SCRIPTS = (PKG_SH, VERIFY_SH, RELNOTES_SH, RUN_SH)


def _run(script: pathlib.Path, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    merged_env = dict(os.environ)
    if env:
        merged_env.update(env)
    return subprocess.run(
        ["bash", str(script), *args],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
        env=merged_env,
    )


class TestPreviewScriptsBoundaryContract(unittest.TestCase):
    def test_spdx_bash_syntax_and_safe_temp_traps(self) -> None:
        for script in ALL_SCRIPTS:
            text = script.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:240], str(script))
            self.assertIn("set -euo pipefail", text, str(script))
            self.assertIn("_reject_unsafe_path", text, str(script))
            self.assertIn("EXIT INT TERM", text, str(script))
            self.assertNotIn("extract-$RANDOM", text, str(script))
            res = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, timeout=10, check=False)
            self.assertEqual(res.returncode, 0, f"bash -n failed for {script}: {res.stderr}")

    def test_package_vm_preview_refuses_bad_paths_symlinks_fifos_and_args(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real_img = root / "real.img"
            real_img.write_bytes(b"\x00" * 64)
            sym_img = root / "sym.img"
            sym_img.symlink_to(real_img)
            fifo_img = root / "fifo.img"
            os.mkfifo(fifo_img)
            real_dir = root / "realdir"
            real_dir.mkdir()
            sym_dir = root / "symdir"
            sym_dir.symlink_to(real_dir)

            # Unsafe --version
            r = _run(PKG_SH, "--dry-run", "--version", "../evil", "--image", str(real_img))
            self.assertEqual(r.returncode, 2, r.stderr)

            # Traversal in --out-dir and --image
            r = _run(PKG_SH, "--dry-run", "--out-dir", str(root / "a" / ".." / "b"), "--image", str(real_img))
            self.assertEqual(r.returncode, 2, r.stderr)
            r = _run(PKG_SH, "--dry-run", "--image", "/proc/self/cmdline")
            self.assertEqual(r.returncode, 2, r.stderr)

            # Symlinked image / symlinked ancestor / FIFO image
            r = _run(PKG_SH, "--dry-run", "--image", str(sym_img))
            self.assertEqual(r.returncode, 2, r.stderr)
            r = _run(PKG_SH, "--dry-run", "--out-dir", str(sym_dir / "out"), "--image", str(real_img))
            self.assertEqual(r.returncode, 2, r.stderr)
            r = _run(PKG_SH, "--raw", "--no-tar", "--out-dir", str(real_dir), "--image", str(fifo_img))
            self.assertNotEqual(r.returncode, 0)

            # Bad --gpu-sysext-abi-sha256 and bad SOURCE_DATE_EPOCH
            r = _run(PKG_SH, "--dry-run", "--gpu-sysext-abi-sha256", "not-hex", "--image", str(real_img))
            self.assertEqual(r.returncode, 2, r.stderr)
            r = _run(PKG_SH, "--dry-run", "--image", str(real_img), env={"SOURCE_DATE_EPOCH": "abc"})
            self.assertEqual(r.returncode, 2, r.stderr)

            # --verify refuses symlinked bundle dir and duplicate-key MANIFEST.json
            r = _run(PKG_SH, "--verify", str(sym_dir))
            self.assertEqual(r.returncode, 2, r.stderr)
            bad_bundle = root / "bad_bundle"
            bad_bundle.mkdir()
            for req in ("README.md", "run-wcos-vm.sh", "run-wcos-vm.ps1"):
                (bad_bundle / req).write_text("#!/usr/bin/env bash\n", encoding="utf-8")
            (bad_bundle / "MANIFEST.json").write_text('{"variant":"systemd","variant":"wine"}\n', encoding="utf-8")
            (bad_bundle / "SHA256SUMS").write_text("", encoding="utf-8")
            r = _run(PKG_SH, "--verify", str(bad_bundle))
            self.assertNotEqual(r.returncode, 0)

    def test_verify_preview_release_refuses_bad_paths_symlinks_fifos_and_bad_abi(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real_dir = root / "bundle"
            real_dir.mkdir()
            sym_dir = root / "sym_bundle"
            sym_dir.symlink_to(real_dir)
            fifo = root / "fake.tar.gz"
            os.mkfifo(fifo)

            # Bad 64-hex ABI sha
            r = _run(VERIFY_SH, "--expected-kernel-abi-sha256", "short", str(real_dir))
            self.assertEqual(r.returncode, 2, r.stderr)

            # Virtual path / traversal / symlink target / FIFO archive
            r = _run(VERIFY_SH, "/dev/null")
            self.assertEqual(r.returncode, 2, r.stderr)
            r = _run(VERIFY_SH, str(root / "bundle" / ".." / "bundle"))
            self.assertEqual(r.returncode, 2, r.stderr)
            r = _run(VERIFY_SH, str(sym_dir))
            self.assertEqual(r.returncode, 2, r.stderr)
            r = _run(VERIFY_SH, "--allow-missing-sidecar", str(fifo))
            self.assertNotEqual(r.returncode, 0)

            # Symlinked ABI file
            abi_real = root / "abi.txt"
            abi_real.write_text("a" * 64 + "\n", encoding="utf-8")
            abi_sym = root / "abi.sym"
            abi_sym.symlink_to(abi_real)
            r = _run(VERIFY_SH, "--expected-kernel-abi-file", str(abi_sym), str(real_dir))
            self.assertEqual(r.returncode, 2, r.stderr)

    def test_generate_release_notes_refuses_bad_output_symlink_fifo_and_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            out_dir = root / "dir_out"
            out_dir.mkdir()
            sym_out = root / "sym_out.md"
            sym_out.symlink_to(root / "target.md")
            fifo_arch = root / "a.tar.gz"
            os.mkfifo(fifo_arch)

            # Directory, symlink, traversal, virtual path for --output
            r = _run(RELNOTES_SH, "--output", str(out_dir), str(root / "x.tar.gz"))
            self.assertEqual(r.returncode, 2, r.stderr)
            r = _run(RELNOTES_SH, "--output", str(sym_out), str(root / "x.tar.gz"))
            self.assertEqual(r.returncode, 2, r.stderr)
            r = _run(RELNOTES_SH, "--output", "/dev/null", str(root / "x.tar.gz"))
            self.assertEqual(r.returncode, 2, r.stderr)
            r = _run(RELNOTES_SH, "--output", str(root / "a" / ".." / "out.md"), str(root / "x.tar.gz"))
            self.assertEqual(r.returncode, 2, r.stderr)

            # FIFO archive and traversal archive
            r = _run(RELNOTES_SH, str(fifo_arch))
            self.assertNotEqual(r.returncode, 0)
            r = _run(RELNOTES_SH, str(root / "a" / ".." / "x.tar.gz"))
            self.assertEqual(r.returncode, 2, r.stderr)

    def test_run_wcos_vm_refuses_bad_args_symlinks_fifos_and_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            real_img = root / "wcos-systemd.img"
            real_img.write_bytes(b"\x00" * 64)
            sym_img = root / "sym.img"
            sym_img.symlink_to(real_img)
            fifo_img = root / "fifo.img"
            os.mkfifo(fifo_img)
            log_dir = root / "logdir"
            log_dir.mkdir()
            not_a_dir = root / "file.txt"
            not_a_dir.write_text("x", encoding="utf-8")

            # Bad --smp, --timeout, --mem
            r = _run(RUN_SH, "--check", "--smp", "0", str(real_img))
            self.assertEqual(r.returncode, 2, r.stderr)
            r = _run(RUN_SH, "--check", "--smp", "999", str(real_img))
            self.assertEqual(r.returncode, 2, r.stderr)
            r = _run(RUN_SH, "--check", "--timeout", "-5", str(real_img))
            self.assertEqual(r.returncode, 2, r.stderr)
            r = _run(RUN_SH, "--check", "--mem", "2G;rm", str(real_img))
            self.assertEqual(r.returncode, 2, r.stderr)

            # Symlink/FIFO/virtual/traversal image, directory --serial-log, file --persist
            r = _run(RUN_SH, "--check", str(sym_img))
            self.assertEqual(r.returncode, 2, r.stderr)
            r = _run(RUN_SH, "--check", str(fifo_img))
            self.assertEqual(r.returncode, 2, r.stderr)
            r = _run(RUN_SH, "--check", "/proc/self/mem")
            self.assertEqual(r.returncode, 2, r.stderr)
            r = _run(RUN_SH, "--check", "--serial-log", str(log_dir), str(real_img))
            self.assertEqual(r.returncode, 2, r.stderr)
            r = _run(RUN_SH, "--check", "--persist", str(not_a_dir), str(real_img))
            self.assertEqual(r.returncode, 2, r.stderr)
            r = _run(RUN_SH, "--check", "--persist", str(root / "a" / ".." / "p"), str(real_img))
            self.assertEqual(r.returncode, 2, r.stderr)


if __name__ == "__main__":
    unittest.main()
