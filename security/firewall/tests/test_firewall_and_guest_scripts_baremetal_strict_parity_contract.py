#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / clean git archive / offline fail-closed parity contract
for security/firewall/{fw_policy.py,wcos_fw.py} and security/firewall/guest/{boot,build,common,gen,parse-result}.sh."""
from __future__ import annotations

import ast
import errno
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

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

TARGET_PY = [
    FW_DIR / "fw_policy.py",
    FW_DIR / "wcos_fw.py",
]

TARGET_SH = [
    GUEST_DIR / "boot.sh",
    GUEST_DIR / "build.sh",
    GUEST_DIR / "common.sh",
    GUEST_DIR / "gen.sh",
    GUEST_DIR / "parse-result.sh",
]


def _make_clean_archive_tree(dst_root: Path) -> Path:
    """Copy security/firewall into a clean non-.git directory tree."""
    dst_fw = dst_root / "security" / "firewall"
    shutil.copytree(
        FW_DIR,
        dst_fw,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".git"),
    )
    assert not (dst_root / ".git").exists()
    return dst_fw


def _clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    if extra:
        env.update(extra)
    return env


class FirewallAndGuestScriptsBaremetalStrictParityContract(unittest.TestCase):
    def test_static_spdx_zero_network_bash_syntax_hygiene_and_json_rs_parity(self) -> None:
        for path in TARGET_PY + TARGET_SH:
            head = path.read_text(encoding="utf-8").splitlines()[:3]
            self.assertTrue(
                any("SPDX-License-Identifier: MPL-2.0" in ln for ln in head),
                f"missing MPL-2.0 SPDX header in {path}",
            )

        for py_path in TARGET_PY:
            tree = ast.parse(py_path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)

        bad_loop_re = re.compile(r"&&\s*(?:break|continue|return)\s*;\s*done\b")
        for sh_path in TARGET_SH:
            proc = subprocess.run(
                ["bash", "-n", str(sh_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"bash -n failed for {sh_path}: {proc.stderr}")
            self.assertIsNone(
                bad_loop_re.search(sh_path.read_text(encoding="utf-8")),
                f"set -e trailing && jump before done in {sh_path}",
            )

        sec_json = REPO_ROOT / "security" / "rust-verifier" / "src" / "json.rs"
        sh_json = REPO_ROOT / "shell" / "native" / "src" / "json.rs"
        self.assertEqual(sec_json.read_bytes(), sh_json.read_bytes())

    def test_unified_pii_scrubbing_python_and_shell_including_stripped_path(self) -> None:
        tok = "fwpii" + "user42"
        samples = [
            f"/home/{tok}/policy.toml",
            f"/Users/{tok}/policy.toml",
            f"/run/media/{tok}/usb/policy.toml",
            f"/media/{tok}/usb/policy.toml",
            f"/mnt/{tok}/usb/policy.toml",
            "C:" + "\\" + "Users" + "\\" + tok + "\\policy.toml",
            "C:" + "\\\\" + "Users" + "\\\\" + tok + "\\\\policy.toml",
            f"C:/Users/{tok}/policy.toml",
        ]
        for s in samples:
            self.assertNotIn(tok, fp._scrub_user_path(s), f"fw_policy leaked on {s!r}")
            self.assertNotIn(tok, fw._scrub_user_path(s), f"wcos_fw leaked on {s!r}")

        # Verify common.sh _fw_scrub_path works even with a stripped PATH
        joined = " | ".join(samples)
        proc = subprocess.run(
            [
                "/bin/bash",
                "-c",
                '. "$1" && _fw_scrub_path "$2"',
                "_",
                str(GUEST_DIR / "common.sh"),
                joined,
            ],
            env={"PATH": "", "HOME": "/nonexistent"},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn(tok, proc.stdout, f"common.sh leaked token: {proc.stdout!r}")

        # Verify netfilter_available scrubs error details
        class _LeakNft(fw.Nft):
            def ruleset_json(self):
                raise fw.FirewallError(f"cannot run /home/{tok}/nft: No such file or directory")

        res = fw.netfilter_available(_LeakNft("/nonexistent/nft"))
        self.assertFalse(res["available"])
        self.assertNotIn(tok, res["detail"])

        # Verify FAT32-tolerant fchmod ignores EPERM / EOPNOTSUPP / EINVAL
        for err_no in (errno.EPERM, errno.EOPNOTSUPP, errno.EINVAL):
            with mock.patch("os.fchmod", side_effect=OSError(err_no, "unsupported")):
                fw._best_effort_fchmod(3, 0o600)

    def test_clean_archive_wcos_fw_fail_closed_and_readonly_zero_residue(self) -> None:
        tok = "fwarch" + "user77"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "clean_archive"
            fw_dir = _make_clean_archive_tree(root)
            wcos_fw_py = fw_dir / "wcos_fw.py"
            env = _clean_env()

            # generate-fallback succeeds in clean non-.git archive with HOME=/nonexistent
            fb = subprocess.run(
                [sys.executable, str(wcos_fw_py), "generate-fallback"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(fb.returncode, 0, fb.stderr)
            self.assertIn("table inet wcos_fw", fb.stdout)

            # Backslash-normalized '..' traversal refused on policy and --nft
            bad_pol = f"/home/{tok}\\..\\evil.toml"
            p_trav = subprocess.run(
                [sys.executable, str(wcos_fw_py), "validate", bad_pol],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_trav.returncode, 2)
            self.assertNotIn(tok, p_trav.stderr)

            p_nft = subprocess.run(
                [sys.executable, str(wcos_fw_py), "--nft", "C:\\Users\\x\\..\\nft", "status"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_nft.returncode, 2)

            # 0o000 unreadable policy fails closed
            unreadable_pol = Path(td) / "unreadable.toml"
            unreadable_pol.write_text("[outbound]\ndefault = 'allow'\n", encoding="utf-8")
            os.chmod(unreadable_pol, 0o000)
            try:
                p_unr = subprocess.run(
                    [sys.executable, str(wcos_fw_py), "validate", str(unreadable_pol)],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(p_unr.returncode, 2)
            finally:
                os.chmod(unreadable_pol, 0o600)

            # 0o555 deepest-existing-ancestor pre-mkdir() refusal with zero residue
            ro_base = Path(td) / "ro_usb"
            ro_base.mkdir(mode=0o700)
            nested_state = ro_base / "nested" / "state"
            os.chmod(ro_base, 0o555)
            try:
                with self.assertRaises(fw.FirewallError):
                    fw._atomic_write(str(nested_state / "current.nft"), "add table inet wcos_fw\n")
                self.assertEqual(list(ro_base.iterdir()), [])
            finally:
                os.chmod(ro_base, 0o700)

            # 0o000 unreadable previous.nft fails closed in rollback
            st_dir = Path(td) / "state_dir"
            st_dir.mkdir(mode=0o700)
            prev_nft = st_dir / "previous.nft"
            prev_nft.write_text("add table inet wcos_fw\ndelete table inet wcos_fw\n", encoding="utf-8")
            os.chmod(prev_nft, 0o000)
            try:
                with self.assertRaises(fw.FirewallError):
                    fw.rollback(fw.Nft("/nonexistent/nft"), str(st_dir))
            finally:
                os.chmod(prev_nft, 0o600)

    def test_clean_archive_guest_scripts_readonly_traversal_0o000_and_zero_residue(self) -> None:
        tok = "fwguest" + "user55"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "clean_archive"
            fw_dir = _make_clean_archive_tree(root)
            guest_dir = fw_dir / "guest"

            # 1. gen.sh succeeds in a writable work dir (even under a /mnt/<tok>-like subdir name)
            work_ok = Path(td) / "mnt" / tok / "work_ok"
            work_ok.mkdir(parents=True, mode=0o700)
            g_ok = subprocess.run(
                ["bash", str(guest_dir / "gen.sh")],
                env=_clean_env({"WCOS_FW_WORK": str(work_ok)}),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(g_ok.returncode, 0, g_ok.stderr)
            rules_dir = work_ok / "rules"
            self.assertTrue((rules_dir / "allow.nft").is_file())
            self.assertTrue((rules_dir / "fallback.nft").is_file())
            self.assertTrue((rules_dir / "wstest.nft").is_file())
            self.assertEqual(list(rules_dir.glob(".tmp.*")), [])
            self.assertNotIn(tok, g_ok.stdout)

            # 2. 0o555 deepest-existing-ancestor pre-mkdir() refusal with zero residue across gen/build/boot
            ro_parent = Path(td) / "ro_parent"
            ro_parent.mkdir(mode=0o700)
            ro_nested = ro_parent / "sub" / "work"
            os.chmod(ro_parent, 0o555)
            try:
                for script_name in ("gen.sh", "build.sh", "boot.sh"):
                    proc = subprocess.run(
                        ["bash", str(guest_dir / script_name)],
                        env=_clean_env({"WCOS_FW_WORK": str(ro_nested)}),
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertNotEqual(proc.returncode, 0, f"{script_name} unexpectedly succeeded on 0o555")
                    self.assertEqual(list(ro_parent.iterdir()), [], f"{script_name} left residue in 0o555 dir")
            finally:
                os.chmod(ro_parent, 0o700)

            # 3. Backslash '..' traversal and repeated leading-slash //proc refusal
            for script_name, extra_env in (
                ("gen.sh", {"WCOS_FW_WORK": f"/home/{tok}\\..\\badwork"}),
                ("build.sh", {"WCOS_FW_WORK": str(work_ok), "WCOS_FW_STAGE": f"C:/Users/{tok}/../stage"}),
                ("boot.sh", {"WCOS_FW_WORK": str(work_ok), "WCOS_KERNEL": "//proc/self/cmdline"}),
            ):
                proc = subprocess.run(
                    ["bash", str(guest_dir / script_name)],
                    env=_clean_env(extra_env),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 2, f"{script_name} rc={proc.returncode} stderr={proc.stderr}")
                self.assertNotIn(tok, proc.stderr)

            # 4. parse-result.sh: traversal, //proc, symlink, FIFO, 0o000, unparsable PII scrub, and valid pass
            pr = str(guest_dir / "parse-result.sh")
            for bad_arg in (f"/home/{tok}\\..\\qemu.log", "//proc/self/cmdline"):
                p = subprocess.run(["bash", pr, bad_arg], env=_clean_env(), capture_output=True, text=True, check=False)
                self.assertEqual(p.returncode, 1)
                self.assertNotIn(tok, p.stderr)

            valid_log = Path(td) / "good.log"
            valid_log.write_text("FWCHECK summary: 12 passed, 0 failed\nFWCHECK-DONE\n", encoding="utf-8")
            p_good = subprocess.run(["bash", pr, str(valid_log)], env=_clean_env(), capture_output=True, text=True, check=False)
            self.assertEqual(p_good.returncode, 0, p_good.stderr)
            self.assertIn("RESULT: PASS", p_good.stdout)

            sym_log = Path(td) / "sym.log"
            sym_log.symlink_to(valid_log)
            p_sym = subprocess.run(["bash", pr, str(sym_log)], env=_clean_env(), capture_output=True, text=True, check=False)
            self.assertEqual(p_sym.returncode, 1)

            fifo_log = Path(td) / "fifo.log"
            os.mkfifo(fifo_log)
            p_fifo = subprocess.run(["bash", pr, str(fifo_log)], env=_clean_env(), capture_output=True, text=True, check=False)
            self.assertEqual(p_fifo.returncode, 1)

            unr_log = Path(td) / "unr.log"
            unr_log.write_text("FWCHECK summary: 12 passed, 0 failed\nFWCHECK-DONE\n", encoding="utf-8")
            os.chmod(unr_log, 0o000)
            try:
                p_unr = subprocess.run(["bash", pr, str(unr_log)], env=_clean_env(), capture_output=True, text=True, check=False)
                self.assertEqual(p_unr.returncode, 1)
            finally:
                os.chmod(unr_log, 0o600)

            bad_sum_log = Path(td) / "badsum.log"
            bad_sum_log.write_text(
                f"FWCHECK summary: broken /home/{tok}/x C:/Users/{tok}/y\nFWCHECK-DONE\n",
                encoding="utf-8",
            )
            p_bs = subprocess.run(["bash", pr, str(bad_sum_log)], env=_clean_env(), capture_output=True, text=True, check=False)
            self.assertEqual(p_bs.returncode, 1)
            self.assertNotIn(tok, p_bs.stdout)
            self.assertNotIn(tok, p_bs.stderr)


if __name__ == "__main__":
    unittest.main()
