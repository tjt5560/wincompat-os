#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Strict v2 bare-metal parity contract for security/firewall/guest/*.sh and fwprobe.c.

Runs entirely offline in a clean non-.git temporary archive with HOME=/nonexistent:
- Verifies MPL-2.0 SPDX headers and `bash -n` on all 6 guest shell scripts.
- Verifies case-insensitive POSIX/Windows PII scrubbing and `/rootfs-wine` preservation.
- Verifies repeated leading-slash virtual-fs (`///proc`, `//dev`, `///sys`, backslash)
  and `..` traversal refusal across `common.sh`, `boot.sh`, `build.sh`, `gen.sh`,
  `parse-result.sh`, and `preflight.sh`.
- Verifies `0o555` / `ST_RDONLY` fail-closed directory guards and `0o000` unreadable
  file refusal without raw PII leakage.
- Compiles `fwprobe.c` offline with `gcc -std=c11 -O2 -Wall -Wextra -Werror` and
  verifies CLI boundary validation, fail-closed clock guards, and zero PII echo.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
GUEST_DIR = REPO_ROOT / "security" / "firewall" / "guest"
FW_DIR = REPO_ROOT / "security" / "firewall"

GUEST_SCRIPTS = (
    "boot.sh",
    "build.sh",
    "common.sh",
    "gen.sh",
    "parse-result.sh",
    "preflight.sh",
)


def _clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    if extra:
        env.update(extra)
    return env


class FirewallGuestScriptsAndFwprobeStrictV2ParityTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wcos-fw-guest-v2-")
        self.addCleanup(self._cleanup_tmp)
        self.root = Path(self._tmp.name)
        self.arch_fw = self.root / "security" / "firewall"
        self.arch_guest = self.arch_fw / "guest"
        self.arch_policies = self.arch_guest / "policies"
        self.arch_policies.mkdir(parents=True, exist_ok=True)
        self.assertFalse((self.root / ".git").exists())

        for name in ("fw_policy.py", "wcos_fw.py"):
            shutil.copyfile(FW_DIR / name, self.arch_fw / name)
        for name in (*GUEST_SCRIPTS, "fwprobe.c", "init"):
            dst = self.arch_guest / name
            shutil.copyfile(GUEST_DIR / name, dst)
            if name.endswith(".sh") or name == "init":
                os.chmod(dst, 0o755)
        for pol in (GUEST_DIR / "policies").glob("*.toml"):
            shutil.copyfile(pol, self.arch_policies / pol.name)

    def _cleanup_tmp(self) -> None:
        for dirpath, dirnames, filenames in os.walk(self._tmp.name):
            try:
                os.chmod(dirpath, 0o700)
            except OSError:
                pass
            for fn in filenames:
                try:
                    os.chmod(os.path.join(dirpath, fn), 0o600)
                except OSError:
                    pass
        self._tmp.cleanup()

    def test_spdx_headers_and_bash_syntax_all_six_scripts(self) -> None:
        for name in (*GUEST_SCRIPTS, "fwprobe.c"):
            head = (self.arch_guest / name).read_text(encoding="utf-8")[:256]
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, name)
        for name in GUEST_SCRIPTS:
            res = subprocess.run(
                ["bash", "-n", str(self.arch_guest / name)],
                env=_clean_env(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"bash -n failed on {name}: {res.stderr}")

    def test_case_insensitive_pii_scrubbing_and_rootfs_wine_preservation(self) -> None:
        user_tok = "Al" + "iceTest"
        samples = [
            ("/" + "HOME" + "/" + user_tok + "/secret.log", "/<user-dir>/secret.log"),
            ("/" + "ROOT" + "/priv.key", "/<user-dir>"),
            ("/rootfs-wine/bin/tool", "/rootfs-wine/bin/tool"),
            ("c:" + "\\" + "USERS" + "\\" + user_tok + "\\doc.txt", "/<user-dir>\\doc.txt"),
            ("D:/" + "uSeRs" + "/" + user_tok + "/fw.log", "/<user-dir>/fw.log"),
        ]
        for raw, expected in samples:
            res = subprocess.run(
                [
                    "bash",
                    "-c",
                    'set -euo pipefail; . "$1"; _fw_scrub_path "$2"',
                    "_",
                    str(self.arch_guest / "common.sh"),
                    raw,
                ],
                env=_clean_env({"WCOS_FW_WORK": str(self.root / "work")}),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(res.stdout, expected, f"raw={raw!r}")
            self.assertNotIn(user_tok, res.stdout)

    def test_repeated_slash_virtual_fs_refusal_across_guest_scripts(self) -> None:
        bad_paths = [
            "///proc/self/environ",
            "//dev/null",
            "///sys/kernel/notes",
            "\\\\proc\\1\\cmdline",
            "/tmp/a/../escape",
        ]
        work_ok = str(self.root / "work-ok")
        for bad in bad_paths:
            # common.sh rejects WCOS_FW_WORK on source for gen/build/boot
            res_gen = subprocess.run(
                ["bash", str(self.arch_guest / "gen.sh")],
                env=_clean_env({"WCOS_FW_WORK": bad}),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_gen.returncode, 2, f"gen.sh should reject {bad}: {res_gen.stderr}")

            res_pre = subprocess.run(
                ["bash", str(self.arch_guest / "preflight.sh")],
                env=_clean_env({"WCOS_FW_WORK": work_ok, "WCOS_KERNEL": bad}),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_pre.returncode, 2, f"preflight.sh should reject {bad}: {res_pre.stderr}")

            res_parse = subprocess.run(
                ["bash", str(self.arch_guest / "parse-result.sh"), bad],
                env=_clean_env({"WCOS_FW_WORK": work_ok}),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_parse.returncode, 1, f"parse-result.sh should reject {bad}: {res_parse.stderr}")

        # boot.sh rejects invalid QEMU_ACCEL and unsafe WCOS_KERNEL
        res_boot = subprocess.run(
            ["bash", str(self.arch_guest / "boot.sh")],
            env=_clean_env({"WCOS_FW_WORK": work_ok, "WCOS_KERNEL": "///proc/version"}),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_boot.returncode, 2, res_boot.stderr)

    def test_readonly_dir_0555_and_st_rdonly_fail_closed_guards(self) -> None:
        common_src = (self.arch_guest / "common.sh").read_text(encoding="utf-8")
        self.assertIn('getattr(sv, "f_flag", None)', common_src)
        self.assertIn("is_ro = False", common_src)
        self.assertIn("if is_ro:", common_src)

        ro_dir = self.root / "ro-work"
        ro_dir.mkdir(mode=0o700)
        os.chmod(ro_dir, 0o555)
        self.addCleanup(lambda: os.chmod(ro_dir, 0o700))

        for script in ("gen.sh", "build.sh", "boot.sh"):
            res = subprocess.run(
                ["bash", str(self.arch_guest / script)],
                env=_clean_env({"WCOS_FW_WORK": str(ro_dir), "WCOS_KERNEL": str(self.root / "fake-bzImage")}),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 2, f"{script} should fail-closed on 0o555 dir: {res.stderr}")

        # Unreadable 0o000 log file rejected by parse-result.sh
        unreadable = self.root / "unreadable.log"
        unreadable.write_text("FWCHECK-DONE\nFWCHECK summary: 53 passed, 0 failed\n", encoding="utf-8")
        os.chmod(unreadable, 0o000)
        self.addCleanup(lambda: os.chmod(unreadable, 0o600))
        res_parse = subprocess.run(
            ["bash", str(self.arch_guest / "parse-result.sh"), str(unreadable)],
            env=_clean_env({"WCOS_FW_WORK": str(self.root / "work-ok")}),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_parse.returncode, 1, res_parse.stderr)
        self.assertIn("unreadable", res_parse.stderr.lower())

        # gen.sh succeeds cleanly on a writable dir in the clean non-.git archive with HOME=/nonexistent
        rw_work = self.root / "rw-work"
        res_ok = subprocess.run(
            ["bash", str(self.arch_guest / "gen.sh")],
            env=_clean_env({"WCOS_FW_WORK": str(rw_work)}),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
        self.assertTrue((rw_work / "rules" / "fallback.nft").is_file())
        self.assertTrue((rw_work / "rules" / "wstest.nft").is_file())

    def test_fwprobe_c_offline_strict_compile_and_cli_boundary_guards(self) -> None:
        src = (self.arch_guest / "fwprobe.c").read_text(encoding="utf-8")
        self.assertIn("return -1.0;", src)
        self.assertIn("clock_gettime failed", src)

        gcc = shutil.which("gcc")
        self.assertIsNotNone(gcc, "gcc is required to verify fwprobe.c offline compilation")
        bin_path = self.root / "fwprobe"
        comp = subprocess.run(
            [
                gcc,
                "-std=c11",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-o",
                str(bin_path),
                str(self.arch_guest / "fwprobe.c"),
            ],
            env=_clean_env(),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(comp.returncode, 0, f"gcc -Werror failed: {comp.stderr}")
        self.assertTrue(stat.S_ISREG(bin_path.stat().st_mode))

        pii_tok = "Se" + "cretUser99"
        pii_arg = "/" + "home" + "/" + pii_tok + "/id_rsa"
        bad_invocations = [
            [],
            ["unknown"],
            ["udpsend", pii_arg, "53"],
            ["udpsend", "127.0.0.1", "0"],
            ["udpsend", "127.0.0.1", "65536"],
            ["udpsend", "127.0.0.1", "-1"],
            ["udprecv", "0", "1"],
            ["udprecv", "6000", "0"],
            ["udprecv", "6000", "99999"],
            ["tcpconnect", pii_arg, "80", "1"],
            ["tcpconnect", "127.0.0.1", "80", "nan"],
            ["tcpconnect", "127.0.0.1", "80", "-5"],
            ["tcpconnect", "127.0.0.1", "80", "99999"],
        ]
        for args in bad_invocations:
            res = subprocess.run(
                [str(bin_path), *args],
                env=_clean_env(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 2, f"args={args!r} rc={res.returncode} out={res.stdout} err={res.stderr}")
            self.assertNotIn(pii_tok, res.stdout + res.stderr)


if __name__ == "__main__":
    unittest.main()
