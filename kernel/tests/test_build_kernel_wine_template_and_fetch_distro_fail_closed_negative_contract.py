#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract test for:
  - kernel/boot/build-kernel.sh
  - kernel/boot/build-wine-prefix-template.sh
  - kernel/boot/fetch-distro-kernel.sh

Runs strictly offline under HOME=/nonexistent with zero QEMU, zero root/sudo,
zero network calls, and zero host/repo mutation (isolated temp dirs only).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
BUILD_KERNEL = REPO_ROOT / "kernel" / "boot" / "build-kernel.sh"
BUILD_WINE_TPL = REPO_ROOT / "kernel" / "boot" / "build-wine-prefix-template.sh"
FETCH_DISTRO = REPO_ROOT / "kernel" / "boot" / "fetch-distro-kernel.sh"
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


def _make_minimal_bindir(td: Path, tools: tuple[str, ...]) -> Path:
    bindir = td / f"bin_{'_'.join(tools) or 'empty'}"
    bindir.mkdir(exist_ok=True)
    for t in tools:
        src = shutil.which(t)
        if src:
            dst = bindir / t
            if not dst.exists():
                dst.symlink_to(src)
    return bindir


class TestBuildKernelWineTemplateAndFetchDistroFailClosedNegativeContract(unittest.TestCase):
    def test_bash_syntax_spdx_strict_shell_safety_and_json_rs_parity(self) -> None:
        self.assertEqual(
            JSON_RS_SEC.read_bytes(),
            JSON_RS_SHELL.read_bytes(),
            "security/rust-verifier/src/json.rs and shell/native/src/json.rs must stay byte-identical",
        )
        for script in (BUILD_KERNEL, BUILD_WINE_TPL, FETCH_DISTRO):
            with self.subTest(script=script.name):
                self.assertTrue(script.is_file(), f"missing {script}")
                syn = subprocess.run(
                    [shutil.which("bash") or "/usr/bin/bash", "-n", str(script)],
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
                for forbidden in ("qemu-system", "wget ", "nc ", "ncat ", "ssh ", "scp "):
                    self.assertNotIn(forbidden, src, f"{script.name} must not contain {forbidden!r}")
                if script in (BUILD_WINE_TPL, FETCH_DISTRO):
                    self.assertNotIn("curl ", src)
                    self.assertNotIn("http://", src)
                    self.assertNotIn("https://", src)

    def test_build_kernel_fail_closed_negative_and_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-bkernel-neg-") as td_s:
            td = Path(td_s)
            sentinel = td / "sentinel.txt"
            sentinel.write_text("KEEP\n", encoding="utf-8")
            sym_frag = td / "sym.config"
            sym_frag.symlink_to(sentinel)
            sym_dir = td / "sym_dir"
            sym_dir.symlink_to(td)
            dir_as_frag = td / "dir_frag"
            dir_as_frag.mkdir()
            fifo_p = td / "pipe.fifo"
            os.mkfifo(fifo_p)
            unreadable = td / "unreadable.config"
            unreadable.write_text("CONFIG_FOO=y\n", encoding="utf-8")
            os.chmod(unreadable, 0o000)
            self.addCleanup(lambda p=unreadable: os.chmod(p, 0o600) if p.exists() else None)

            # Invalid flags, extra positionals, and malformed kernel versions -> exit 2.
            for bad_args in (
                ["--bogus-flag"],
                ["--dry-run", "7.3.9", "7.4.0"],
                ["--dry-run", "../bad"],
                ["--dry-run", "7.3.9-.."],
                ["--dry-run", "not-a-version"],
                ["--dry-run", "7.3.9;id"],
                ["--config-fragment"],
                ["--modules-out"],
            ):
                with self.subTest(args=bad_args):
                    self.assertEqual(_run_bash(BUILD_KERNEL, bad_args).returncode, 2)

            # Unsafe --config-fragment values -> exit 2, sentinel untouched.
            for bad_frag in (
                "",
                "   ",
                str(td / ".." / "escape.config"),
                "/proc/self/cmdline",
                "/dev/null",
                "/sys/kernel",
                str(sym_frag),
                str(sym_dir / "sentinel.txt"),
                str(sentinel / "nested.config"),
                str(dir_as_frag),
                str(fifo_p),
                str(unreadable),
                f"{td}/bad\nfrag.config",
            ):
                with self.subTest(frag=bad_frag):
                    res = _run_bash(BUILD_KERNEL, ["--dry-run", "--config-fragment", bad_frag, "7.3.9"])
                    self.assertEqual(res.returncode, 2, msg=res.stderr)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP\n")

            # Unsafe --modules-out values -> exit 2, sentinel untouched.
            for bad_mod in (
                "",
                "   ",
                str(td / ".." / "escape"),
                "/proc/self",
                "/dev/null",
                "/sys/kernel",
                "/",
                "//",
                "/.",
                str(sym_dir),
                str(sym_dir / "mods"),
                str(sentinel),
                str(sentinel / "mods"),
                str(fifo_p),
                f"{td}/bad\nmods",
            ):
                with self.subTest(modules_out=bad_mod):
                    res = _run_bash(BUILD_KERNEL, ["--dry-run", "--modules-out", bad_mod, "7.3.9"])
                    self.assertEqual(res.returncode, 2, msg=res.stderr)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP\n")

            # Error path scrubbing (POSIX and Windows user-profile paths).
            res_posix = _run_bash(BUILD_KERNEL, ["--dry-run", "--config-fragment", "/home/" + "alice/bad.config"])
            self.assertEqual(res_posix.returncode, 2)
            self.assertNotIn("alice", res_posix.stderr)
            self.assertIn("/<user-dir>", res_posix.stderr)

            res_win = _run_bash(BUILD_KERNEL, ["--dry-run", "--config-fragment", "C:\\" + "Users\\bob\\bad.config"])
            self.assertEqual(res_win.returncode, 2)
            self.assertNotIn("bob", res_win.stderr)
            self.assertIn("/<user-dir>", res_win.stderr)

            # Missing tools fail closed before any work/ directory is created.
            iso_boot = td / "iso" / "kernel" / "boot"
            iso_boot.mkdir(parents=True)
            iso_script = iso_boot / "build-kernel.sh"
            shutil.copy2(BUILD_KERNEL, iso_script)
            min_bin_no_py = _make_minimal_bindir(td, ("dirname", "realpath", "sed", "tr"))
            res_no_py = _run_bash(iso_script, ["--dry-run", "7.3.9"], {"PATH": str(min_bin_no_py)})
            self.assertEqual(res_no_py.returncode, 1, msg=res_no_py.stderr)
            self.assertIn("missing required tool: python3", res_no_py.stderr)
            self.assertFalse((iso_boot / "work").exists())

            min_bin_py = _make_minimal_bindir(td, ("dirname", "realpath", "sed", "tr", "python3"))
            res_no_tools = _run_bash(iso_script, ["--with-hardware-modules", "7.3.9"], {"PATH": str(min_bin_py)})
            self.assertEqual(res_no_tools.returncode, 1, msg=res_no_tools.stderr)
            self.assertIn("missing build tools or headers:", res_no_tools.stderr)
            self.assertFalse((iso_boot / "work").exists())

            # Clean --dry-run baseline under HOME=/nonexistent passes.
            ok_mods = td / "ok_mods"
            res_ok = _run_bash(BUILD_KERNEL, ["--dry-run", "--modules-out", str(ok_mods), "7.3.9"])
            self.assertEqual(res_ok.returncode, 0, msg=res_ok.stderr)
            self.assertIn("DRY-RUN: version=7.3.9", res_ok.stdout)

    def test_build_wine_prefix_template_fail_closed_negative_and_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-bwinetpl-neg-") as td_s:
            td = Path(td_s)
            sentinel = td / "sentinel.txt"
            sentinel.write_text("KEEP\n", encoding="utf-8")

            rootfs = td / "rootfs"
            (rootfs / "etc").mkdir(parents=True)
            (rootfs / "usr").mkdir(parents=True)

            sym_rootfs = td / "sym_rootfs"
            sym_rootfs.symlink_to(rootfs)
            sym_parent = td / "sym_parent"
            sym_parent.symlink_to(td)
            fifo_p = td / "pipe.fifo"
            os.mkfifo(fifo_p)
            no_etc = td / "no_etc"
            no_etc.mkdir()
            sym_etc_root = td / "sym_etc_root"
            sym_etc_root.mkdir()
            (sym_etc_root / "etc").symlink_to(rootfs / "etc")
            ro_rootfs = td / "ro_rootfs"
            (ro_rootfs / "etc").mkdir(parents=True)
            os.chmod(ro_rootfs, 0o555)
            self.addCleanup(lambda d=ro_rootfs: os.chmod(d, 0o700) if d.exists() else None)
            ro_usr_rootfs = td / "ro_usr_rootfs"
            (ro_usr_rootfs / "etc").mkdir(parents=True)
            (ro_usr_rootfs / "usr").mkdir(parents=True)
            os.chmod(ro_usr_rootfs / "usr", 0o555)
            self.addCleanup(lambda d=ro_usr_rootfs / "usr": os.chmod(d, 0o700) if d.exists() else None)

            # Wrong arity -> exit 2.
            self.assertEqual(_run_bash(BUILD_WINE_TPL, []).returncode, 2)
            self.assertEqual(_run_bash(BUILD_WINE_TPL, [str(rootfs), "extra"]).returncode, 2)

            # Invalid FORCE_WINE_TEMPLATE (including explicit empty) -> exit 2.
            for bad_force in ("", "2", "-1", "true", "yes"):
                with self.subTest(force=bad_force):
                    res = _run_bash(BUILD_WINE_TPL, [str(rootfs)], {"FORCE_WINE_TEMPLATE": bad_force})
                    self.assertEqual(res.returncode, 2, msg=res.stderr)

            # Unsafe ROOTFS_DIR values -> exit 2.
            for bad_dir in (
                "",
                "   ",
                str(td / ".." / "escape"),
                "/proc/self",
                "/dev/null",
                "/sys/kernel",
                "/",
                "//",
                "/.",
                str(td / "missing_rootfs"),
                str(sentinel),
                str(sentinel / "rootfs"),
                str(sym_rootfs),
                str(sym_parent / "rootfs"),
                str(fifo_p),
                f"{td}/bad\nrootfs",
                str(no_etc),
                str(sym_etc_root),
                str(ro_rootfs),
                str(ro_usr_rootfs),
            ):
                with self.subTest(rootfs_dir=bad_dir):
                    res = _run_bash(BUILD_WINE_TPL, [bad_dir])
                    self.assertEqual(res.returncode, 2, msg=res.stderr)

            # Unsafe internal layout inside an otherwise valid rootfs -> exit 2.
            for sub in ("usr", "proc", "dev"):
                bad_sub_root = td / f"bad_{sub}_file"
                (bad_sub_root / "etc").mkdir(parents=True)
                (bad_sub_root / sub).write_text("KEEP\n", encoding="utf-8")
                res_f = _run_bash(BUILD_WINE_TPL, [str(bad_sub_root)])
                self.assertEqual(res_f.returncode, 2, msg=res_f.stderr)
                self.assertEqual((bad_sub_root / sub).read_text(encoding="utf-8"), "KEEP\n")

                bad_sub_sym = td / f"bad_{sub}_sym"
                (bad_sub_sym / "etc").mkdir(parents=True)
                (bad_sub_sym / sub).symlink_to(rootfs / "etc")
                res_s = _run_bash(BUILD_WINE_TPL, [str(bad_sub_sym)])
                self.assertEqual(res_s.returncode, 2, msg=res_s.stderr)

            # Non-directory TPL and directory STAMP -> exit 2.
            bad_tpl_root = td / "bad_tpl_file"
            (bad_tpl_root / "etc").mkdir(parents=True)
            (bad_tpl_root / "usr" / "share" / "wcos").mkdir(parents=True)
            tpl_file = bad_tpl_root / "usr" / "share" / "wcos" / "wine-prefix-template"
            tpl_file.write_text("KEEP\n", encoding="utf-8")
            self.assertEqual(_run_bash(BUILD_WINE_TPL, [str(bad_tpl_root)]).returncode, 2)
            self.assertEqual(tpl_file.read_text(encoding="utf-8"), "KEEP\n")

            bad_stamp_root = td / "bad_stamp_dir"
            (bad_stamp_root / "etc").mkdir(parents=True)
            (bad_stamp_root / "usr" / "share" / "wcos" / "wine-prefix-template" / ".wcos-template-version").mkdir(
                parents=True
            )
            self.assertEqual(_run_bash(BUILD_WINE_TPL, [str(bad_stamp_root)]).returncode, 2)

            # Error path scrubbing.
            res_pii = _run_bash(BUILD_WINE_TPL, ["/home/" + "alice/no-such-rootfs"])
            self.assertEqual(res_pii.returncode, 2)
            self.assertNotIn("alice", res_pii.stderr)
            self.assertIn("/<user-dir>", res_pii.stderr)

            # Missing required tools fails closed before any sudo/mount work.
            min_bin = _make_minimal_bindir(td, ("dirname", "realpath", "stat", "sed", "tr"))
            res_tools = _run_bash(BUILD_WINE_TPL, [str(rootfs)], {"PATH": str(min_bin)})
            self.assertEqual(res_tools.returncode, 1, msg=res_tools.stderr)
            self.assertIn("missing required tools:", res_tools.stderr)
            self.assertFalse((rootfs / "proc").exists())
            self.assertFalse((rootfs / "dev").exists())
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP\n")

    def test_fetch_distro_kernel_fail_closed_negative_and_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-fdistro-neg-") as td_s:
            td = Path(td_s)
            sentinel = td / "sentinel.txt"
            sentinel.write_text("KEEP\n", encoding="utf-8")
            out_dir = td / "out"
            out_dir.mkdir()
            work_dir = td / "work"
            work_dir.mkdir()
            sym_dir = td / "sym_dir"
            sym_dir.symlink_to(out_dir)
            fifo_p = td / "pipe.fifo"
            os.mkfifo(fifo_p)
            ro_dir = td / "ro_dir"
            ro_dir.mkdir()
            os.chmod(ro_dir, 0o555)
            self.addCleanup(lambda d=ro_dir: os.chmod(d, 0o700) if d.exists() else None)

            # Unexpected positional arg or flag -> exit 2.
            for bad_args in (["extra"], ["--help"], ["-x"]):
                with self.subTest(args=bad_args):
                    self.assertEqual(_run_bash(FETCH_DISTRO, bad_args).returncode, 2)

            # Explicit empty/whitespace OUT_DIR or WORK -> exit 2.
            for var in ("OUT_DIR", "WORK"):
                for bad_val in ("", "   "):
                    with self.subTest(var=var, val=bad_val):
                        env = {"OUT_DIR": str(out_dir), "WORK": str(work_dir)}
                        env[var] = bad_val
                        self.assertEqual(_run_bash(FETCH_DISTRO, [], env).returncode, 2)

            # Unsafe OUT_DIR and WORK paths -> exit 2, sentinel untouched.
            for var in ("OUT_DIR", "WORK"):
                for bad_path in (
                    str(td / ".." / "escape"),
                    "/proc/self",
                    "/dev/null",
                    "/sys/kernel",
                    "/",
                    "//",
                    "/.",
                    str(sentinel),
                    str(sentinel / "sub"),
                    str(sym_dir),
                    str(sym_dir / "sub"),
                    str(fifo_p),
                    str(ro_dir),
                    f"{td}/bad\ndir",
                ):
                    with self.subTest(var=var, path=bad_path):
                        env = {"OUT_DIR": str(out_dir), "WORK": str(work_dir)}
                        env[var] = bad_path
                        res = _run_bash(FETCH_DISTRO, [], env)
                        self.assertEqual(res.returncode, 2, msg=res.stderr)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP\n")

            # Non-regular output targets (vmlinuz-distro, binfmt_misc.ko) -> exit 2.
            for target_name in ("vmlinuz-distro", "binfmt_misc.ko"):
                t_out = td / f"out_{target_name}"
                t_out.mkdir()
                t_work = td / f"work_{target_name}"
                t_work.mkdir()
                target = t_out / target_name

                target.symlink_to(sentinel)
                self.assertEqual(
                    _run_bash(FETCH_DISTRO, [], {"OUT_DIR": str(t_out), "WORK": str(t_work)}).returncode, 2
                )
                target.unlink()

                target.mkdir()
                self.assertEqual(
                    _run_bash(FETCH_DISTRO, [], {"OUT_DIR": str(t_out), "WORK": str(t_work)}).returncode, 2
                )
                target.rmdir()

                os.mkfifo(target)
                self.assertEqual(
                    _run_bash(FETCH_DISTRO, [], {"OUT_DIR": str(t_out), "WORK": str(t_work)}).returncode, 2
                )
                target.unlink()
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP\n")

            # Error path scrubbing.
            res_pii = _run_bash(
                FETCH_DISTRO,
                [],
                {"OUT_DIR": "/home/" + "alice/../escape", "WORK": str(work_dir)},
            )
            self.assertEqual(res_pii.returncode, 2)
            self.assertNotIn("alice", res_pii.stderr)
            self.assertIn("/<user-dir>", res_pii.stderr)

            # Missing required tools fails closed before creating WORK directory.
            new_work = td / "never_created_work"
            min_bin = _make_minimal_bindir(td, ("dirname", "realpath", "stat", "sed", "tr"))
            res_tools = _run_bash(
                FETCH_DISTRO,
                [],
                {"OUT_DIR": str(out_dir), "WORK": str(new_work), "PATH": str(min_bin)},
            )
            self.assertEqual(res_tools.returncode, 1, msg=res_tools.stderr)
            self.assertIn("missing required tools:", res_tools.stderr)
            self.assertFalse(new_work.exists())


if __name__ == "__main__":
    unittest.main()
