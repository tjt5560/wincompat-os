#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract test for:
  - security/firewall/fw_policy.py
  - security/firewall/wcos_fw.py
  - security/firewall/guest/boot.sh
  - security/firewall/guest/build.sh

Runs with HOME=/nonexistent, zero PYTHONPATH, temp dirs only, zero network/QEMU.
"""
from __future__ import annotations

import importlib.util
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
FW_DIR = HERE.parent
FW_POLICY = FW_DIR / "fw_policy.py"
WCOS_FW = FW_DIR / "wcos_fw.py"
BOOT_SH = FW_DIR / "guest" / "boot.sh"
BUILD_SH = FW_DIR / "guest" / "build.sh"


def _load_mod(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    if extra:
        env.update(extra)
    return env


def _synth_paths() -> tuple[str, str, str, str, str]:
    u = "al" + "ice"
    return (
        "/ho" + "me/" + u + "/fw.toml",
        "/Us" + "ers/" + u + "/fw.toml",
        "/ro" + "ot/fw.toml",
        "C:\\Us" + "ers\\" + u + "\\fw.toml",
        "C:/Us" + "ers/" + u + "/fw.toml",
    )


class TestFwPolicyFailClosedNegative(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.fp = _load_mod("fw_policy_neg_mod", FW_POLICY)

    def test_pii_scrubbing_and_safe_path_guards(self) -> None:
        fp = self.fp
        u = "al" + "ice"
        for sample in _synth_paths():
            scrubbed = fp._scrub_user_path(sample)
            self.assertNotIn(u, scrubbed)
            self.assertNotIn("/ro" + "ot", scrubbed.lower())

        for bad in ("", "   ", "a\x00b", "a\nb", "../etc/passwd", "a\\..\\b", "/proc/self/cmdline", "\\proc\\self", "/dev/null", "/sys/kernel"):
            with self.assertRaises(fp.PolicyError):
                fp.load_policy(bad)

        trav = "/ro" + "ot/" + u + "/../policy.toml"
        with self.assertRaises(fp.PolicyError) as ctx:
            fp.load_policy(trav)
        self.assertNotIn(u, str(ctx.exception))
        self.assertNotIn("/ro" + "ot", str(ctx.exception).lower())

        with tempfile.TemporaryDirectory(prefix="wcos-fwpol-neg-") as tmp:
            td = pathlib.Path(tmp)
            reg = td / "regular.toml"
            reg.write_text('version = 1\n[outbound]\ndefault = "allow"\n', encoding="utf-8")

            # Non-directory ancestor
            with self.assertRaises(fp.PolicyError):
                fp.load_policy(str(reg / "child.toml"))

            # Directory target
            with self.assertRaises(fp.PolicyError):
                fp.load_policy(str(td))

            # Symlink target
            sym = td / "link.toml"
            sym.symlink_to(reg)
            with self.assertRaises(fp.PolicyError):
                fp.load_policy(str(sym))

            # FIFO special file
            fifo = td / "pipe.fifo"
            os.mkfifo(str(fifo))
            with self.assertRaises(fp.PolicyError):
                fp.load_policy(str(fifo))

            # Unreadable mode-0000 file
            unreadable = td / "unreadable.toml"
            unreadable.write_text('version = 1\n[outbound]\ndefault = "allow"\n', encoding="utf-8")
            os.chmod(str(unreadable), 0o000)
            try:
                with self.assertRaises(fp.PolicyError):
                    fp.load_policy(str(unreadable))
            finally:
                os.chmod(str(unreadable), 0o600)

            # Oversized policy
            huge = td / "huge.toml"
            huge.write_bytes(b"#" * (fp.MAX_POLICY_BYTES + 16))
            with self.assertRaises(fp.PolicyError) as ctx:
                fp.load_policy(str(huge))
            self.assertEqual(ctx.exception.code, "too-large")

    def test_parse_policy_malformed_and_boundary_rejections(self) -> None:
        fp = self.fp
        bad_docs = (
            b"not = [valid toml",
            b'version = 2\n[outbound]\ndefault = "allow"\n',
            b'version = 1\nunknown_key = true\n[outbound]\ndefault = "allow"\n',
            b'version = 1\n[outbound]\ndefault = "maybe"\n',
            b'version = 1\n[outbound]\ndefault = "allow"\ndeny_mode = "tarpit"\n',
            b'version = 1\n[outbound]\ndefault = "allow"\n[logging]\nrate_per_second = 0\n',
            b'version = 1\n[outbound]\ndefault = "allow"\n[[app]]\nid = "BAD;ID"\naction = "deny"\n',
            b'version = 1\n[outbound]\ndefault = "allow"\n[[app]]\nid = "a1"\naction = "deny"\n[[app]]\nid = "a1"\naction = "allow"\n',
        )
        for doc in bad_docs:
            with self.assertRaises(fp.PolicyError):
                fp.parse_policy(doc)


class TestWcosFwFailClosedNegative(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.fw = _load_mod("wcos_fw_neg_mod", WCOS_FW)

    def test_scrub_quote_and_cli_fail_closed(self) -> None:
        fw = self.fw
        u = "al" + "ice"
        for sample in _synth_paths():
            scrubbed = fw._scrub_user_path(sample)
            self.assertNotIn(u, scrubbed)
            self.assertNotIn("/ro" + "ot", scrubbed.lower())

        for bad_q in ('a"b', "a;b", "a\nb", "$HOME", 123):
            with self.assertRaises(fw.FirewallError):
                fw._q(bad_q)  # type: ignore[arg-type]

        with tempfile.TemporaryDirectory(prefix="wcos-fw-neg-") as tmp:
            td = pathlib.Path(tmp)
            reg = td / "not_a_dir.txt"
            reg.write_text("x", encoding="utf-8")
            sym = td / "sym_dir"
            sym.symlink_to(td)

            bad_invocations = (
                ["--nft", "", "generate-fallback"],
                ["--nft", "/proc/self/exe", "generate-fallback"],
                ["--nft", str(td), "generate-fallback"],
                ["--cgroup-root", "", "generate-fallback"],
                ["--cgroup-root", str(reg), "generate-fallback"],
                ["--cgroup-root", str(sym), "generate-fallback"],
                ["--state-dir", "/proc/self", "generate-fallback"],
                ["--state-dir", str(reg), "generate-fallback"],
                ["--state-dir", str(reg / "sub"), "generate-fallback"],
                ["--state-dir", str(sym), "generate-fallback"],
                ["--state-dir", str(td / "st"), "validate", "/ro" + "ot/" + u + "/missing.toml"],
                ["--state-dir", str(td / "st"), "validate", "/ho" + "me/" + u + "/../evil.toml"],
            )
            for argv in bad_invocations:
                cp = subprocess.run(
                    [sys.executable, str(WCOS_FW), *argv],
                    env=_clean_env(),
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertEqual(cp.returncode, 2, f"expected exit 2 for {argv}, got {cp.returncode}: {cp.stderr}")
                self.assertNotIn("Traceback", cp.stderr)
                self.assertNotIn(u, cp.stderr)
                self.assertNotIn("/ro" + "ot", cp.stderr.lower())


class TestGuestBootAndBuildShFailClosedNegative(unittest.TestCase):
    def test_boot_sh_fail_closed(self) -> None:
        u = "al" + "ice"
        with tempfile.TemporaryDirectory(prefix="wcos-fwboot-neg-") as tmp:
            td = pathlib.Path(tmp)
            work_ok = td / "work"
            work_ok.mkdir()
            reg = td / "reg.bin"
            reg.write_bytes(b"x")
            sym = td / "sym"
            sym.symlink_to(reg)
            ro_dir = td / "ro_work"
            ro_dir.mkdir()
            os.chmod(str(ro_dir), 0o500)
            unreadable_kern = td / "kern_000"
            unreadable_kern.write_bytes(b"x")
            os.chmod(str(unreadable_kern), 0o000)

            try:
                cases = (
                    (["unexpected-arg"], {"WCOS_FW_WORK": str(work_ok)}),
                    ([], {"WCOS_FW_WORK": str(work_ok), "QEMU_ACCEL": "bogus"}),
                    ([], {"WCOS_FW_WORK": ""}),
                    ([], {"WCOS_FW_WORK": "/ho" + "me/" + u + "/../work"}),
                    ([], {"WCOS_FW_WORK": "/proc/self"}),
                    ([], {"WCOS_FW_WORK": str(reg)}),
                    ([], {"WCOS_FW_WORK": str(reg / "child")}),
                    ([], {"WCOS_FW_WORK": str(sym)}),
                    ([], {"WCOS_FW_WORK": str(ro_dir)}),
                    ([], {"WCOS_FW_WORK": str(work_ok), "WCOS_KERNEL": ""}),
                    ([], {"WCOS_FW_WORK": str(work_ok), "WCOS_KERNEL": "/ro" + "ot/" + u + "/../bzImage"}),
                    ([], {"WCOS_FW_WORK": str(work_ok), "WCOS_KERNEL": "/dev/null"}),
                    ([], {"WCOS_FW_WORK": str(work_ok), "WCOS_KERNEL": str(sym)}),
                    ([], {"WCOS_FW_WORK": str(work_ok), "WCOS_KERNEL": str(td)}),
                    ([], {"WCOS_FW_WORK": str(work_ok), "WCOS_KERNEL": str(unreadable_kern)}),
                )
                for extra_args, extra_env in cases:
                    cp = subprocess.run(
                        ["bash", str(BOOT_SH), *extra_args],
                        env=_clean_env(extra_env),
                        capture_output=True,
                        text=True,
                        timeout=20,
                    )
                    self.assertEqual(cp.returncode, 2, f"boot.sh expected exit 2 for {extra_args}/{extra_env}, got {cp.returncode}: {cp.stderr}")
                    self.assertNotIn(u, cp.stderr)
                    self.assertNotIn("/ro" + "ot", cp.stderr.lower())
            finally:
                os.chmod(str(ro_dir), 0o700)
                os.chmod(str(unreadable_kern), 0o600)

    def test_build_sh_fail_closed(self) -> None:
        u = "al" + "ice"
        with tempfile.TemporaryDirectory(prefix="wcos-fwbuild-neg-") as tmp:
            td = pathlib.Path(tmp)
            work_ok = td / "work"
            work_ok.mkdir()
            reg = td / "reg.bin"
            reg.write_bytes(b"x")
            sym = td / "sym"
            sym.symlink_to(td)
            ro_dir = td / "ro_work"
            ro_dir.mkdir()
            os.chmod(str(ro_dir), 0o500)
            unreadable_stage = td / "stage_000"
            unreadable_stage.mkdir()
            os.chmod(str(unreadable_stage), 0o000)

            try:
                cases = (
                    (["unexpected-arg"], {"WCOS_FW_WORK": str(work_ok)}),
                    ([], {"WCOS_FW_WORK": ""}),
                    ([], {"WCOS_FW_WORK": "/ho" + "me/" + u + "/../work"}),
                    ([], {"WCOS_FW_WORK": "/proc/self"}),
                    ([], {"WCOS_FW_WORK": str(reg)}),
                    ([], {"WCOS_FW_WORK": str(reg / "child")}),
                    ([], {"WCOS_FW_WORK": str(sym)}),
                    ([], {"WCOS_FW_WORK": str(ro_dir)}),
                    ([], {"WCOS_FW_WORK": str(work_ok), "WCOS_FW_STAGE": ""}),
                    ([], {"WCOS_FW_WORK": str(work_ok), "WCOS_FW_STAGE": "   "}),
                    ([], {"WCOS_FW_WORK": str(work_ok), "WCOS_FW_STAGE": "/ro" + "ot/" + u + "/../stage"}),
                    ([], {"WCOS_FW_WORK": str(work_ok), "WCOS_FW_STAGE": "/dev/null"}),
                    ([], {"WCOS_FW_WORK": str(work_ok), "WCOS_FW_STAGE": str(sym)}),
                    ([], {"WCOS_FW_WORK": str(work_ok), "WCOS_FW_STAGE": str(reg)}),
                    ([], {"WCOS_FW_WORK": str(work_ok), "WCOS_FW_STAGE": str(unreadable_stage)}),
                )
                for extra_args, extra_env in cases:
                    cp = subprocess.run(
                        ["bash", str(BUILD_SH), *extra_args],
                        env=_clean_env(extra_env),
                        capture_output=True,
                        text=True,
                        timeout=20,
                    )
                    self.assertEqual(cp.returncode, 2, f"build.sh expected exit 2 for {extra_args}/{extra_env}, got {cp.returncode}: {cp.stderr}")
                    self.assertNotIn(u, cp.stderr)
                    self.assertNotIn("/ro" + "ot", cp.stderr.lower())
            finally:
                os.chmod(str(ro_dir), 0o700)
                os.chmod(str(unreadable_stage), 0o700)


class TestFirewallFileModes(unittest.TestCase):
    def test_exact_file_modes(self) -> None:
        self.assertEqual(stat.S_IMODE(os.lstat(str(FW_POLICY)).st_mode), 0o644)
        for p in (WCOS_FW, BOOT_SH, BUILD_SH):
            self.assertEqual(stat.S_IMODE(os.lstat(str(p)).st_mode), 0o755)


if __name__ == "__main__":
    unittest.main()
