#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed parity contract for security/firewall/."""
from __future__ import annotations

import ast
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
FW_DIR = REPO_ROOT / "security" / "firewall"
GUEST_DIR = FW_DIR / "guest"
sys.path.insert(0, str(FW_DIR))

import fw_policy as fp  # noqa: E402
import wcos_fw as fw  # noqa: E402

FORBIDDEN_NET_IMPORTS = {
    "socket",
    "urllib",
    "http",
    "ftplib",
    "smtplib",
    "xmlrpc",
    "requests",
    "aiohttp",
    "httpx",
}

TARGET_FILES = [
    FW_DIR / "fw_policy.py",
    FW_DIR / "wcos_fw.py",
    GUEST_DIR / "common.sh",
    GUEST_DIR / "boot.sh",
    GUEST_DIR / "build.sh",
    GUEST_DIR / "gen.sh",
    GUEST_DIR / "parse-result.sh",
    GUEST_DIR / "preflight.sh",
    GUEST_DIR / "fwprobe.c",
]

GUEST_SH_FILES = [
    GUEST_DIR / "common.sh",
    GUEST_DIR / "boot.sh",
    GUEST_DIR / "build.sh",
    GUEST_DIR / "gen.sh",
    GUEST_DIR / "parse-result.sh",
    GUEST_DIR / "preflight.sh",
]


class _DummyNft:
    def table_text(self):
        return None

    def apply(self, _script: str):
        return 0, ""


class FirewallBaremetalStrictParityContract(unittest.TestCase):
    def test_spdx_zero_network_bash_syntax_and_set_e_loop_hygiene(self) -> None:
        for path in TARGET_FILES:
            head = path.read_text(encoding="utf-8").splitlines()[:3]
            self.assertTrue(
                any("SPDX-License-Identifier: MPL-2.0" in ln for ln in head),
                f"missing MPL-2.0 SPDX header in {path}",
            )
        for py_path in (FW_DIR / "fw_policy.py", FW_DIR / "wcos_fw.py"):
            tree = ast.parse(py_path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)

        bad_loop_re = re.compile(r"&&\s*(?:break|continue|return)\s*;\s*done\b")
        for sh_path in GUEST_SH_FILES:
            proc = subprocess.run(
                ["bash", "-n", str(sh_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"bash -n failed for {sh_path}: {proc.stderr}")
            src = sh_path.read_text(encoding="utf-8")
            self.assertIsNone(
                bad_loop_re.search(src),
                f"set -e trailing && jump before done found in {sh_path}",
            )

    def test_fw_policy_and_wcos_fw_pii_scrubbing_readonly_and_0o000_rollback(self) -> None:
        win_user = "fakewin" + "user99"
        win_path = f"C:\\Users\\{win_user}\\..\\bad.toml"
        with self.assertRaises(fp.PolicyError) as ctx:
            fp.load_policy(win_path)
        self.assertNotIn(win_user, str(ctx.exception))

        mnt_user = "fakemnt" + "user88"
        self.assertNotIn(mnt_user, fp._scrub_user_path(f"/mnt/{mnt_user}/policy.toml"))
        self.assertNotIn(win_user, fw._scrub_user_path(win_path))

        with tempfile.TemporaryDirectory() as td:
            ro_dir = Path(td) / "ro_state"
            ro_dir.mkdir(mode=0o700)
            os.chmod(ro_dir, 0o555)
            try:
                with self.assertRaises(fw.FirewallError):
                    fw._atomic_write(str(ro_dir / "current.nft"), "add table inet wcos_fw\n")
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            rb_dir = Path(td) / "rb_state"
            rb_dir.mkdir(mode=0o700)
            prev = rb_dir / "previous.nft"
            prev.write_text("add table inet wcos_fw\ndelete table inet wcos_fw\n", encoding="utf-8")
            os.chmod(prev, 0o000)
            try:
                with self.assertRaises(fw.FirewallError) as rctx:
                    fw.rollback(_DummyNft(), str(rb_dir))
                self.assertTrue(
                    "not readable" in str(rctx.exception)
                    or "no previous ruleset recorded" in str(rctx.exception)
                )
            finally:
                os.chmod(prev, 0o600)

    def test_guest_scripts_readonly_work_backslash_traversal_0o000_and_pii_scrub(self) -> None:
        win_user = "fakeguest" + "user77"
        bad_win_path = f"C:\\Users\\{win_user}\\..\\evil.log"

        with tempfile.TemporaryDirectory() as td:
            ro_work = Path(td) / "ro_work"
            ro_work.mkdir(mode=0o700)
            os.chmod(ro_work, 0o555)
            try:
                env = os.environ.copy()
                env["WCOS_FW_WORK"] = str(ro_work)
                for script in ("gen.sh", "build.sh", "boot.sh"):
                    proc = subprocess.run(
                        ["bash", str(GUEST_DIR / script)],
                        env=env,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(proc.returncode, 2, f"{script} expected exit 2: {proc.stderr}")
                    self.assertEqual(list(ro_work.iterdir()), [], f"{script} left residue in ro_work")
            finally:
                os.chmod(ro_work, 0o700)

            # Backslash traversal + Windows PII scrubbing in parse-result.sh and preflight.sh
            pr = subprocess.run(
                ["bash", str(GUEST_DIR / "parse-result.sh"), bad_win_path],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(pr.returncode, 1)
            self.assertNotIn(win_user, pr.stderr)

            pf_env = os.environ.copy()
            pf_env["WCOS_KERNEL"] = bad_win_path
            pf = subprocess.run(
                ["bash", str(GUEST_DIR / "preflight.sh")],
                env=pf_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(pf.returncode, 2)
            self.assertNotIn(win_user, pf.stderr)

            # 0o000 unreadable log refusal in parse-result.sh
            unreadable = Path(td) / "qemu.log"
            unreadable.write_text("FWCHECK-DONE\nFWCHECK summary: 53 passed, 0 failed\n", encoding="utf-8")
            os.chmod(unreadable, 0o000)
            try:
                pr2 = subprocess.run(
                    ["bash", str(GUEST_DIR / "parse-result.sh"), str(unreadable)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(pr2.returncode, 1)
            finally:
                os.chmod(unreadable, 0o600)

    def test_fwprobe_c_strict_compile_and_zero_pii_echo(self) -> None:
        gcc = shutil.which("gcc")
        if not gcc:
            self.skipTest("gcc not installed")
        with tempfile.TemporaryDirectory() as td:
            bin_path = Path(td) / "fwprobe"
            cc = subprocess.run(
                [
                    gcc,
                    "-std=c11",
                    "-O2",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-o",
                    str(bin_path),
                    str(GUEST_DIR / "fwprobe.c"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cc.returncode, 0, f"gcc failed: {cc.stderr}")
            self.assertTrue(stat.S_ISREG(bin_path.stat().st_mode))

            pii_user = "fakeprobe" + "user55"
            for bad_ip in (f"/home/{pii_user}/secret", f"C:\\Users\\{pii_user}\\x"):
                for args in (
                    [str(bin_path), "udpsend", bad_ip, "6000"],
                    [str(bin_path), "tcpconnect", bad_ip, "6000", "1"],
                ):
                    r = subprocess.run(args, capture_output=True, text=True, check=False)
                    self.assertEqual(r.returncode, 2)
                    self.assertNotIn(pii_user, r.stdout + r.stderr)

            r_bad_port = subprocess.run(
                [str(bin_path), "udpsend", "127.0.0.1", "70000"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_bad_port.returncode, 2)


if __name__ == "__main__":
    unittest.main()
