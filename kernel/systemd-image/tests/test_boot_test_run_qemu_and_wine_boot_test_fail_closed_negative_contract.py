#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract test for:
  - kernel/boot/boot-test.sh
  - kernel/boot/run-qemu.sh
  - kernel/boot/wine-boot-test.sh

Runs strictly offline under HOME=/nonexistent with zero QEMU, zero root, zero
network calls, and zero host/repo mutation (isolated temp directories only).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
BOOT_TEST = REPO_ROOT / "kernel" / "boot" / "boot-test.sh"
RUN_QEMU = REPO_ROOT / "kernel" / "boot" / "run-qemu.sh"
WINE_BOOT_TEST = REPO_ROOT / "kernel" / "boot" / "wine-boot-test.sh"
JSON_RS_SEC = REPO_ROOT / "security" / "rust-verifier" / "src" / "json.rs"
JSON_RS_SHELL = REPO_ROOT / "shell" / "native" / "src" / "json.rs"


def _clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C.UTF-8",
        "LANG": "C.UTF-8",
    }
    if extra:
        env.update(extra)
    return env


def _run_bash(
    script: Path,
    args: list[str],
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [shutil.which("bash") or "/usr/bin/bash", str(script), *args],
        capture_output=True,
        text=True,
        env=_clean_env(extra_env),
        timeout=15,
        check=False,
    )


class TestBootTestRunQemuAndWineBootTestFailClosedNegativeContract(unittest.TestCase):
    def test_bash_syntax_spdx_strict_shell_safety_and_zero_network_calls(self) -> None:
        self.assertEqual(
            JSON_RS_SEC.read_bytes(),
            JSON_RS_SHELL.read_bytes(),
            "security/rust-verifier/src/json.rs and shell/native/src/json.rs must stay byte-identical",
        )
        for script in (BOOT_TEST, RUN_QEMU, WINE_BOOT_TEST):
            with self.subTest(script=script.name):
                self.assertTrue(script.is_file(), f"missing {script}")
                syn = subprocess.run(
                    ["bash", "-n", str(script)],
                    capture_output=True,
                    text=True,
                    env=_clean_env(),
                    timeout=10,
                    check=False,
                )
                self.assertEqual(syn.returncode, 0, f"bash -n failed for {script.name}: {syn.stderr}")
                src = script.read_text(encoding="utf-8")
                self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
                self.assertIn("set -euo pipefail", src)
                self.assertIn("IFS=$'\\n\\t'", src)
                self.assertIn("umask 077", src)
                for net_tok in ("curl ", "wget ", "nc ", "ncat ", "ssh ", "scp ", "http://", "https://"):
                    self.assertNotIn(net_tok, src, f"{script.name} must not contain network token {net_tok!r}")
                if script in (RUN_QEMU, WINE_BOOT_TEST):
                    self.assertIn("-nic none", src)

    def test_boot_test_fail_closed_negative_and_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-boottest-neg-") as td_s:
            td = Path(td_s)
            script = td / "boot-test.sh"
            shutil.copy2(BOOT_TEST, script)

            # Extra positional args -> exit 2.
            self.assertEqual(_run_bash(script, ["a", "b"]).returncode, 2)

            # Invalid QEMU_SMP -> exit 2, scrubs user path.
            for bad_smp in ("0", "-1", "129", "abc", "4;id"):
                with self.subTest(smp=bad_smp):
                    self.assertEqual(_run_bash(script, [], {"QEMU_SMP": bad_smp}).returncode, 2)
            res_smp_pii = _run_bash(script, [], {"QEMU_SMP": "/home/" + "alice/bad"})
            self.assertEqual(res_smp_pii.returncode, 2)
            self.assertNotIn("alice", res_smp_pii.stderr)
            self.assertIn("/<user-dir>", res_smp_pii.stderr)

            # Unsafe work dir: regular file, symlink, read-only.
            work = td / "work"
            work.write_text("KEEP\n", encoding="utf-8")
            self.assertEqual(_run_bash(script, []).returncode, 2)
            self.assertEqual(work.read_text(encoding="utf-8"), "KEEP\n")
            work.unlink()

            sentinel_dir = td / "sentinel_dir"
            sentinel_dir.mkdir()
            sentinel_f = sentinel_dir / "keep.txt"
            sentinel_f.write_text("KEEP\n", encoding="utf-8")
            work.symlink_to(sentinel_dir)
            self.assertEqual(_run_bash(script, []).returncode, 2)
            self.assertEqual(sentinel_f.read_text(encoding="utf-8"), "KEEP\n")
            work.unlink()

            work.mkdir()
            os.chmod(work, 0o555)
            try:
                self.assertEqual(_run_bash(script, []).returncode, 2)
            finally:
                os.chmod(work, 0o700)

            # Unsafe explicit kernel paths -> exit 2.
            dummy_k = td / "dummy.k"
            dummy_k.write_bytes(b"kernel")
            sym_k = td / "sym.k"
            sym_k.symlink_to(dummy_k)
            real_dir = td / "real_dir"
            real_dir.mkdir()
            sym_dir = td / "sym_dir"
            sym_dir.symlink_to(real_dir)
            fifo_p = td / "pipe.fifo"
            os.mkfifo(fifo_p)
            unr_k = td / "unreadable.k"
            unr_k.write_bytes(b"kernel")
            os.chmod(unr_k, 0o000)
            self.addCleanup(lambda f=unr_k: os.chmod(f, 0o600) if f.exists() else None)

            bad_kernels = [
                ("empty", ""),
                ("whitespace", "   "),
                ("ctrl", str(td / "bad\nk")),
                ("traversal", str(td / ".." / "escape.k")),
                ("symlink", str(sym_k)),
                ("symlink-parent", str(sym_dir / "k")),
                ("proc", "/proc/version"),
                ("dev", "/dev/null"),
                ("sys", "/sys/kernel"),
                ("missing", str(td / "missing.k")),
                ("dir", str(real_dir)),
                ("fifo", str(fifo_p)),
                ("unreadable", str(unr_k)),
            ]
            for name, kp in bad_kernels:
                with self.subTest(kernel_case=name):
                    res = _run_bash(script, [kp])
                    self.assertEqual(res.returncode, 2, f"{name}: err={res.stderr!r}")

            res_pii = _run_bash(script, ["/home/" + "alice/missing.k"])
            self.assertEqual(res_pii.returncode, 2)
            self.assertNotIn("alice", res_pii.stderr)
            self.assertIn("/<user-dir>", res_pii.stderr)

    def test_run_qemu_fail_closed_negative_and_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-runqemu-neg-") as td_s:
            td = Path(td_s)
            script = td / "run-qemu.sh"
            shutil.copy2(RUN_QEMU, script)
            dummy_k = td / "dummy.k"
            dummy_k.write_bytes(b"kernel")

            # Extra positional args -> exit 2.
            self.assertEqual(_run_bash(script, ["a", "b"]).returncode, 2)

            # Invalid env vars -> exit 2.
            for env_case in (
                {"QEMU_ACCEL": "bogus"},
                {"QEMU_SMP": "0"},
                {"QEMU_SMP": "129"},
                {"QEMU_SMP": "abc"},
                {"QEMU_TIMEOUT": "0"},
                {"QEMU_TIMEOUT": "86401"},
                {"QEMU_TIMEOUT": "abc"},
                {"QEMU_MEM": "0"},
                {"QEMU_MEM": "-512M"},
                {"QEMU_MEM": "512K"},
                {"QEMU_MEM": "abc"},
            ):
                with self.subTest(env=env_case):
                    self.assertEqual(_run_bash(script, [str(dummy_k)], env_case).returncode, 2)

            res_env_pii = _run_bash(script, [str(dummy_k)], {"QEMU_ACCEL": "/home/" + "alice/bad"})
            self.assertEqual(res_env_pii.returncode, 2)
            self.assertNotIn("alice", res_env_pii.stderr)
            self.assertIn("/<user-dir>", res_env_pii.stderr)

            # Unsafe explicit kernel paths -> exit 2; missing -> exit 1.
            sym_k = td / "sym.k"
            sym_k.symlink_to(dummy_k)
            real_dir = td / "real_dir"
            real_dir.mkdir()
            sym_dir = td / "sym_dir"
            sym_dir.symlink_to(real_dir)
            fifo_p = td / "pipe.fifo"
            os.mkfifo(fifo_p)
            unr_k = td / "unreadable.k"
            unr_k.write_bytes(b"kernel")
            os.chmod(unr_k, 0o000)
            self.addCleanup(lambda f=unr_k: os.chmod(f, 0o600) if f.exists() else None)

            for name, kp in (
                ("empty", ""),
                ("whitespace", "   "),
                ("ctrl", str(td / "bad\nk")),
                ("traversal", str(td / ".." / "escape.k")),
                ("symlink", str(sym_k)),
                ("symlink-parent", str(sym_dir / "k")),
                ("proc", "/proc/version"),
                ("dev", "/dev/null"),
                ("sys", "/sys/kernel"),
                ("dir", str(real_dir)),
                ("fifo", str(fifo_p)),
                ("unreadable", str(unr_k)),
            ):
                with self.subTest(kernel_case=name):
                    self.assertEqual(_run_bash(script, [kp]).returncode, 2)

            self.assertEqual(_run_bash(script, [str(td / "missing.k")]).returncode, 1)

            # Unsafe INITRD env var -> exit 2 (including explicit empty string); missing -> exit 1.
            for name, initrd_p in (
                ("empty", ""),
                ("whitespace", "   "),
                ("ctrl", str(td / "bad\ninitrd")),
                ("traversal", str(td / ".." / "escape.cpio.gz")),
                ("symlink", str(sym_k)),
                ("symlink-parent", str(sym_dir / "initrd.cpio.gz")),
                ("proc", "/proc/version"),
                ("dev", "/dev/null"),
                ("sys", "/sys/kernel"),
                ("dir", str(real_dir)),
                ("fifo", str(fifo_p)),
                ("unreadable", str(unr_k)),
            ):
                with self.subTest(initrd_case=name):
                    res = _run_bash(script, [str(dummy_k)], {"INITRD": initrd_p})
                    self.assertEqual(res.returncode, 2, f"initrd/{name}: err={res.stderr!r}")

            res_miss_initrd = _run_bash(script, [str(dummy_k)], {"INITRD": "/home/" + "alice/missing.cpio.gz"})
            self.assertEqual(res_miss_initrd.returncode, 1)
            self.assertNotIn("alice", res_miss_initrd.stderr)
            self.assertIn("/<user-dir>", res_miss_initrd.stderr)

    def test_wine_boot_test_fail_closed_negative_and_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-wineboot-neg-") as td_s:
            td = Path(td_s)
            script = td / "wine-boot-test.sh"
            shutil.copy2(WINE_BOOT_TEST, script)
            work = td / "work"
            work.mkdir()
            dummy_k = td / "dummy.k"
            dummy_k.write_bytes(b"kernel")
            dummy_img = td / "rootfs.ext4"
            dummy_img.write_bytes(b"ext4")

            # Extra positional args -> exit 2.
            self.assertEqual(_run_bash(script, ["a", "b"], {"WORK": str(work)}).returncode, 2)

            # Invalid env vars -> exit 2.
            for env_case in (
                {"QEMU_TIMEOUT": "0"},
                {"QEMU_TIMEOUT": "86401"},
                {"QEMU_TIMEOUT": "abc"},
                {"QEMU_SMP": "0"},
                {"QEMU_SMP": "129"},
                {"QEMU_SMP": "abc"},
                {"QEMU_MEM": "0"},
                {"QEMU_MEM": "-1G"},
                {"QEMU_MEM": "512m"},
                {"QEMU_MEM": "abc"},
                {"QEMU_ACCEL": "bogus"},
            ):
                with self.subTest(env=env_case):
                    env = {"WORK": str(work), "WINE_IMG": str(dummy_img), **env_case}
                    self.assertEqual(_run_bash(script, [str(dummy_k)], env).returncode, 2)

            # Unsafe WORK paths -> exit 2, sentinel untouched.
            sym_work = td / "sym_work"
            sentinel_dir = td / "sentinel_dir"
            sentinel_dir.mkdir()
            sentinel_f = sentinel_dir / "keep.txt"
            sentinel_f.write_text("KEEP\n", encoding="utf-8")
            sym_work.symlink_to(sentinel_dir)
            ro_work = td / "ro_work"
            ro_work.mkdir()
            os.chmod(ro_work, 0o555)
            self.addCleanup(lambda d=ro_work: os.chmod(d, 0o700) if d.exists() else None)

            for name, wp in (
                ("empty", ""),
                ("whitespace", "   "),
                ("ctrl", str(td / "bad\nwork")),
                ("traversal", str(td / ".." / "escape_work")),
                ("symlink", str(sym_work)),
                ("proc", "/proc/work"),
                ("dev", "/dev/null"),
                ("sys", "/sys/kernel"),
                ("file", str(dummy_k)),
                ("readonly", str(ro_work)),
            ):
                with self.subTest(work_case=name):
                    res = _run_bash(script, [str(dummy_k)], {"WORK": wp, "WINE_IMG": str(dummy_img)})
                    self.assertEqual(res.returncode, 2, f"work/{name}: err={res.stderr!r}")
            self.assertEqual(sentinel_f.read_text(encoding="utf-8"), "KEEP\n")

            # Auto-selected symlinked WORK/bzImage-wcos -> exit 2.
            (work / "bzImage-wcos").symlink_to(dummy_k)
            self.assertEqual(
                _run_bash(script, [], {"WORK": str(work), "WINE_IMG": str(dummy_img)}).returncode,
                2,
            )
            (work / "bzImage-wcos").unlink()

            # Unsafe WINE_IMG -> exit 2.
            sym_img = td / "sym.ext4"
            sym_img.symlink_to(dummy_img)
            fifo_p = td / "pipe.fifo"
            os.mkfifo(fifo_p)
            unr_img = td / "unreadable.ext4"
            unr_img.write_bytes(b"ext4")
            os.chmod(unr_img, 0o000)
            self.addCleanup(lambda f=unr_img: os.chmod(f, 0o600) if f.exists() else None)

            for name, ip in (
                ("empty", ""),
                ("whitespace", "   "),
                ("ctrl", str(td / "bad\nimg")),
                ("traversal", str(td / ".." / "escape.ext4")),
                ("symlink", str(sym_img)),
                ("proc", "/proc/version"),
                ("dev", "/dev/null"),
                ("sys", "/sys/kernel"),
                ("dir", str(sentinel_dir)),
                ("fifo", str(fifo_p)),
                ("unreadable", str(unr_img)),
            ):
                with self.subTest(img_case=name):
                    res = _run_bash(script, [str(dummy_k)], {"WORK": str(work), "WINE_IMG": ip})
                    self.assertEqual(res.returncode, 2, f"img/{name}: err={res.stderr!r}")

            # Missing kernel -> exit 1 with user path scrubbed.
            res_mk = _run_bash(
                script,
                ["/home/" + "alice/missing.k"],
                {"WORK": str(work), "WINE_IMG": str(dummy_img)},
            )
            self.assertEqual(res_mk.returncode, 1)
            self.assertNotIn("alice", res_mk.stderr)
            self.assertIn("/<user-dir>", res_mk.stderr)

            # Missing qemu-system-x86_64 -> exit 77 (SKIP, zero QEMU, zero work mutation).
            empty_bin = td / "empty_bin"
            empty_bin.mkdir()
            for tool in ("dirname", "stat", "sed", "tr", "realpath", "python3"):
                tp = shutil.which(tool)
                if tp:
                    (empty_bin / tool).symlink_to(tp)
            res_skip = _run_bash(
                script,
                [str(dummy_k)],
                {"PATH": str(empty_bin), "WORK": str(work), "WINE_IMG": str(dummy_img)},
            )
            self.assertEqual(res_skip.returncode, 77, res_skip.stdout + res_skip.stderr)
            self.assertEqual(list(work.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
