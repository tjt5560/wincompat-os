#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract test for:
- compat/apps/fetch-apps.sh
- compat/apps/overlay-boot.sh

Runs under HOME=/nonexistent with zero PYTHONPATH, temp dirs only, zero QEMU, and zero network.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
FETCH_APPS_SH = REPO_ROOT / "compat" / "apps" / "fetch-apps.sh"
OVERLAY_BOOT_SH = REPO_ROOT / "compat" / "apps" / "overlay-boot.sh"


def _offline_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["HOME"] = "/nonexistent"
    env["LC_ALL"] = "C.UTF-8"
    if extra:
        env.update(extra)
    return env


def _run_bash(script: Path, *args: str, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [shutil.which("bash") or "/bin/bash", str(script), *args],
        cwd=str(REPO_ROOT),
        env=_offline_env(env_extra),
        text=True,
        capture_output=True,
        timeout=30,
        check=False,
    )


def _make_tool_dir(base: Path, tools: tuple[str, ...]) -> Path:
    tdir = base / f"bin_{len(tools)}"
    tdir.mkdir(exist_ok=True)
    for name in tools:
        src = shutil.which(name)
        if src:
            dst = tdir / name
            if not dst.exists():
                dst.symlink_to(src)
    return tdir


class TestFetchAppsAndOverlayBootFailClosedNegativeContract(unittest.TestCase):
    def test_01_spdx_strict_shell_headers_and_bash_n(self) -> None:
        for script in (FETCH_APPS_SH, OVERLAY_BOOT_SH):
            text = script.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:300])
            self.assertIn("set -euo pipefail", text[:1200])
            self.assertIn("umask 077", text[:1200])
            r = subprocess.run(["bash", "-n", str(script)], text=True, capture_output=True, timeout=15, check=False)
            self.assertEqual(r.returncode, 0, f"bash -n failed on {script.name}: {r.stderr}")

    def test_02_fetch_apps_fail_closed_negative_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-fa-neg-") as tmp:
            td = Path(tmp)
            ok_dest = td / "ok_dest"
            ok_cache = td / "ok_cache"
            sentinel = td / "sentinel.txt"
            sentinel.write_text("FA_SENTINEL\n", encoding="utf-8")
            real_dir = td / "real_dir"
            real_dir.mkdir()
            sym_dir = td / "sym_dir"
            sym_dir.symlink_to(real_dir)
            sym_file = td / "sym_file"
            sym_file.symlink_to(sentinel)
            ro_dir = td / "ro_dir"
            ro_dir.mkdir()
            os.chmod(ro_dir, 0o555)

            try:
                # Unexpected CLI args fail closed with rc=2 before touching dirs.
                for arg in ("--unknown", "extra"):
                    r = _run_bash(
                        FETCH_APPS_SH,
                        arg,
                        env_extra={"WCOS_APPS_DIR": str(ok_dest), "WCOS_APPS_CACHE": str(ok_cache)},
                    )
                    self.assertEqual(r.returncode, 2)
                    self.assertFalse(ok_dest.exists())
                    self.assertFalse(ok_cache.exists())

                # Explicit empty env vars fail closed (do not fall back to default work dirs).
                r_ed = _run_bash(FETCH_APPS_SH, env_extra={"WCOS_APPS_DIR": "", "WCOS_APPS_CACHE": str(ok_cache)})
                self.assertEqual(r_ed.returncode, 2)
                r_ec = _run_bash(FETCH_APPS_SH, env_extra={"WCOS_APPS_DIR": str(ok_dest), "WCOS_APPS_CACHE": ""})
                self.assertEqual(r_ec.returncode, 2)

                # Missing python3 fails closed with rc=2 and zero dir creation.
                no_py_bin = _make_tool_dir(td, ("dirname", "pwd", "sed", "stat", "realpath", "mkdir"))
                r_nopy = _run_bash(
                    FETCH_APPS_SH,
                    env_extra={
                        "PATH": str(no_py_bin),
                        "WCOS_APPS_DIR": str(ok_dest),
                        "WCOS_APPS_CACHE": str(ok_cache),
                    },
                )
                self.assertEqual(r_nopy.returncode, 2)
                self.assertIn("missing required tool: python3", r_nopy.stderr)
                self.assertFalse(ok_dest.exists())
                self.assertFalse(ok_cache.exists())

                # Unsafe paths rejected on both WCOS_APPS_DIR and WCOS_APPS_CACHE.
                bad_paths = (
                    ("whitespace", "   "),
                    ("ctrl_char", f"{td}/bad\x07dir"),
                    ("traversal", f"{td}/../escape"),
                    ("root", "/"),
                    ("proc", "/proc/self"),
                    ("dev", "/dev/null"),
                    ("sys", "/sys/kernel"),
                    ("symlink_file", str(sym_file)),
                    ("symlink_dir", str(sym_dir)),
                    ("symlink_parent", str(sym_dir / "child")),
                    ("regular_file", str(sentinel)),
                    ("nested_non_dir", str(sentinel / "sub")),
                    ("ro_dir", str(ro_dir)),
                    ("ro_parent", str(ro_dir / "child")),
                )
                for var in ("WCOS_APPS_DIR", "WCOS_APPS_CACHE"):
                    other = "WCOS_APPS_CACHE" if var == "WCOS_APPS_DIR" else "WCOS_APPS_DIR"
                    other_dir = td / f"other_{var}"
                    for label, bp in bad_paths:
                        r = _run_bash(FETCH_APPS_SH, env_extra={var: bp, other: str(other_dir)})
                        self.assertEqual(r.returncode, 2, f"{var} {label}: expected rc=2, got {r.returncode}: {r.stderr}")
                        self.assertFalse(other_dir.exists(), f"{var} {label} mutated sibling dir")

                # Stderr user-path scrubbing.
                fake_home = "/" + "home" + "/alice/private/../apps"
                r_scrub = _run_bash(FETCH_APPS_SH, env_extra={"WCOS_APPS_DIR": fake_home, "WCOS_APPS_CACHE": str(ok_cache)})
                self.assertEqual(r_scrub.returncode, 2)
                self.assertNotIn("alice", r_scrub.stderr)

                self.assertEqual(sentinel.read_text(encoding="utf-8"), "FA_SENTINEL\n")
            finally:
                try:
                    os.chmod(ro_dir, 0o700)
                except OSError:
                    pass

    def test_03_overlay_boot_cli_and_path_fail_closed_negative_edge_cases(self) -> None:
        # Invalid options and missing required args.
        self.assertEqual(_run_bash(OVERLAY_BOOT_SH).returncode, 64)
        self.assertEqual(_run_bash(OVERLAY_BOOT_SH, "--unknown", "x").returncode, 2)
        self.assertEqual(_run_bash(OVERLAY_BOOT_SH, "--cpu").returncode, 2)
        self.assertEqual(_run_bash(OVERLAY_BOOT_SH, "--kind", "bogus").returncode, 64)
        for bad_t in ("0", "-10", "abc"):
            self.assertEqual(_run_bash(OVERLAY_BOOT_SH, "--timeout", bad_t).returncode, 64)
        for bad_c in ("bad cpu", "max;id", ""):
            self.assertEqual(_run_bash(OVERLAY_BOOT_SH, "--cpu", bad_c).returncode, 64)
        self.assertEqual(_run_bash(OVERLAY_BOOT_SH, env_extra={"WCOS_KERNEL": ""}).returncode, 2)
        self.assertEqual(_run_bash(OVERLAY_BOOT_SH, env_extra={"WINE_IMG": ""}).returncode, 2)

        with tempfile.TemporaryDirectory(prefix="wcos-ob-neg-") as tmp:
            td = Path(tmp)
            kernel = td / "bzImage"
            kernel.write_bytes(b"fake-kernel")
            img = td / "rootfs.ext4"
            img.write_bytes(b"fake-rootfs")
            overlay = td / "overlay.ext4"
            overlay.write_bytes(b"fake-overlay")
            sentinel = td / "sentinel.txt"
            sentinel.write_text("OB_SENTINEL\n", encoding="utf-8")
            real_dir = td / "real_dir"
            real_dir.mkdir()
            sym_dir = td / "sym_dir"
            sym_dir.symlink_to(real_dir)
            sym_file = td / "sym_file"
            sym_file.symlink_to(overlay)
            fifo_path = td / "pipe.fifo"
            os.mkfifo(fifo_path)
            unreadable = td / "mode0000.img"
            unreadable.write_bytes(b"x")
            os.chmod(unreadable, 0o000)
            ro_dir = td / "ro_dir"
            ro_dir.mkdir()
            os.chmod(ro_dir, 0o555)

            base_env = {"WCOS_KERNEL": str(kernel), "WINE_IMG": str(img)}
            try:
                # Bad --overlay paths -> rc=2, no --out created.
                for label, bad_ov in (
                    ("whitespace", "   "),
                    ("ctrl_char", f"{td}/bad\x07.img"),
                    ("traversal", f"{td}/../escape.img"),
                    ("proc", "/proc/version"),
                    ("dev", "/dev/null"),
                    ("sys", "/sys/kernel"),
                    ("symlink", str(sym_file)),
                    ("symlink_parent", str(sym_dir / "ov.img")),
                    ("dir", str(real_dir)),
                    ("fifo", str(fifo_path)),
                    ("mode_0000", str(unreadable)),
                    ("missing", str(td / "missing.img")),
                ):
                    out_dir = td / f"out_ov_{label}"
                    r = _run_bash(OVERLAY_BOOT_SH, "--overlay", bad_ov, "--out", str(out_dir), env_extra=base_env)
                    self.assertEqual(r.returncode, 2, f"overlay {label}: expected rc=2, got {r.returncode}: {r.stdout}{r.stderr}")
                    self.assertFalse(out_dir.exists())

                # Bad --out paths -> rc=2 or 64, sentinel untouched.
                for label, bad_out, want_rc in (
                    ("whitespace", "   ", 2),
                    ("ctrl_char", f"{td}/bad\x07out", 2),
                    ("traversal", f"{td}/../escape_out", 2),
                    ("root", "/", 2),
                    ("proc", "/proc/self/out", 2),
                    ("dev", "/dev/null", 2),
                    ("sys", "/sys/kernel/out", 2),
                    ("symlink_dir", str(sym_dir), 2),
                    ("symlink_parent", str(sym_dir / "out"), 2),
                    ("nested_non_dir", str(sentinel / "out"), 2),
                    ("ro_parent", str(ro_dir / "out"), 2),
                    ("existing_dir", str(real_dir), 64),
                ):
                    r = _run_bash(OVERLAY_BOOT_SH, "--overlay", str(overlay), "--out", bad_out, env_extra=base_env)
                    self.assertEqual(r.returncode, want_rc, f"out {label}: expected rc={want_rc}, got {r.returncode}: {r.stdout}{r.stderr}")

                # Missing required boot tool (no qemu-system-x86_64 / mkfs.ext4 in PATH) fails closed BEFORE creating --out.
                min_bin = _make_tool_dir(td, ("dirname", "pwd", "sed", "stat", "realpath", "tr", "grep", "tail", "head"))
                out_notool = td / "out_notool"
                r_notool = _run_bash(
                    OVERLAY_BOOT_SH,
                    "--overlay",
                    str(overlay),
                    "--out",
                    str(out_notool),
                    env_extra={**base_env, "PATH": str(min_bin)},
                )
                self.assertEqual(r_notool.returncode, 2)
                self.assertIn("missing required tool:", r_notool.stdout)
                self.assertFalse(out_notool.exists())

                # Scrubbing of user paths in error output.
                fake_home = "/" + "home" + "/bob/private/../ov.img"
                r_scrub = _run_bash(OVERLAY_BOOT_SH, "--overlay", fake_home, "--out", str(td / "out_s"), env_extra=base_env)
                self.assertEqual(r_scrub.returncode, 2)
                self.assertNotIn("bob", r_scrub.stdout + r_scrub.stderr)

                self.assertEqual(sentinel.read_text(encoding="utf-8"), "OB_SENTINEL\n")
            finally:
                for p, m in ((unreadable, 0o600), (ro_dir, 0o700)):
                    try:
                        os.chmod(p, m)
                    except OSError:
                        pass

    def test_04_overlay_boot_judge_mode_negative_and_positive_contracts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-ob-judge-") as tmp:
            td = Path(tmp)
            real_dir = td / "real_dir"
            real_dir.mkdir()
            sym_dir = td / "sym_dir"
            sym_dir.symlink_to(real_dir)
            fifo_path = td / "pipe.fifo"
            os.mkfifo(fifo_path)
            unreadable = td / "mode0000.log"
            unreadable.write_text("x\n", encoding="utf-8")
            os.chmod(unreadable, 0o000)

            good_suite = td / "pass_suite.log"
            good_suite.write_text(
                "WCOS-CPU avx2 0 of 4\n"
                "PHASE1-NONROOT: uid 1000 PASS\n"
                "WCOS-WINE: summary 5 passed, 0 failed\n",
                encoding="utf-8",
            )
            fail_suite = td / "fail_suite.log"
            fail_suite.write_text(
                "WCOS-CPU avx2 0 of 4\n"
                "PHASE1-NONROOT: uid 1000 PASS\n"
                "WCOS-WINE: summary 4 passed, 1 failed\n",
                encoding="utf-8",
            )
            good_probe = td / "pass_probe.log"
            good_probe.write_text(
                "WCOS-CPU avx2 4 of 4\n"
                "PROBE uid=1000\n"
                "PROBE total ok=3 crash=0 other=0\n",
                encoding="utf-8",
            )
            sym_log = td / "sym.log"
            sym_log.symlink_to(good_suite)

            try:
                # Unsafe --judge paths -> rc=2.
                for label, bad_log in (
                    ("empty", ""),
                    ("whitespace", "   "),
                    ("ctrl_char", f"{td}/bad\x07.log"),
                    ("traversal", f"{td}/../escape.log"),
                    ("proc", "/proc/version"),
                    ("dev", "/dev/null"),
                    ("sys", "/sys/kernel"),
                    ("symlink", str(sym_log)),
                    ("symlink_parent", str(sym_dir / "x.log")),
                    ("dir", str(real_dir)),
                    ("fifo", str(fifo_path)),
                    ("mode_0000", str(unreadable)),
                    ("missing", str(td / "missing.log")),
                ):
                    r = _run_bash(OVERLAY_BOOT_SH, "--judge", bad_log)
                    self.assertEqual(r.returncode, 2, f"judge {label}: expected rc=2, got {r.returncode}: {r.stdout}{r.stderr}")
                    self.assertIn("OVERLAY-BOOT: INVALID", r.stdout)

                # Malformed/incomplete logs -> rc=2 (INVALID).
                for name, body, cpu in (
                    ("no_cpu", "PHASE1-NONROOT: uid 1000 PASS\nWCOS-WINE: summary 1 passed, 0 failed\n", "max"),
                    ("avx2_mismatch_off", "WCOS-CPU avx2 4 of 4\nPHASE1-NONROOT: uid 1000 PASS\nWCOS-WINE: summary 1 passed, 0 failed\n", "max,avx2=off"),
                    ("avx2_mismatch_on", "WCOS-CPU avx2 0 of 4\nPHASE1-NONROOT: uid 1000 PASS\nWCOS-WINE: summary 1 passed, 0 failed\n", "max"),
                    ("no_nonroot", "WCOS-CPU avx2 4 of 4\nWCOS-WINE: summary 1 passed, 0 failed\n", "max"),
                    ("no_final", "WCOS-CPU avx2 4 of 4\nPHASE1-NONROOT: uid 1000 PASS\n", "max"),
                ):
                    p = td / f"{name}.log"
                    p.write_text(body, encoding="utf-8")
                    r = _run_bash(OVERLAY_BOOT_SH, "--judge", str(p), "--cpu", cpu)
                    self.assertEqual(r.returncode, 2, f"judge {name}: expected rc=2, got {r.returncode}: {r.stdout}")
                    self.assertIn("OVERLAY-BOOT: INVALID", r.stdout)

                # Clean PASS and FAIL verdicts.
                r_ps = _run_bash(OVERLAY_BOOT_SH, "--judge", str(good_suite), "--cpu", "max,avx2=off", "--kind", "suite")
                self.assertEqual(r_ps.returncode, 0)
                self.assertIn("OVERLAY-BOOT: PASS", r_ps.stdout)

                r_fs = _run_bash(OVERLAY_BOOT_SH, "--judge", str(fail_suite), "--cpu", "max,avx2=off", "--kind", "suite")
                self.assertEqual(r_fs.returncode, 1)
                self.assertIn("OVERLAY-BOOT: FAIL", r_fs.stdout)

                r_pp = _run_bash(OVERLAY_BOOT_SH, "--judge", str(good_probe), "--cpu", "max", "--kind", "probe")
                self.assertEqual(r_pp.returncode, 0)
                self.assertIn("OVERLAY-BOOT: PASS", r_pp.stdout)
            finally:
                try:
                    os.chmod(unreadable, 0o600)
                except OSError:
                    pass


if __name__ == "__main__":
    unittest.main()
