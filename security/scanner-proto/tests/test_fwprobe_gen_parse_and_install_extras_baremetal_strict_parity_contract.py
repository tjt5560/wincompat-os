#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed parity contract for
fwprobe.c, gen.sh, parse-result.sh, and install-extras.sh.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
FW_GUEST = REPO / "security" / "firewall" / "guest"
FWPROBE_C = FW_GUEST / "fwprobe.c"
GEN_SH = FW_GUEST / "gen.sh"
PARSE_SH = FW_GUEST / "parse-result.sh"
INSTALL_EXTRAS_SH = REPO / "security" / "scanner-proto" / "install-extras.sh"


class TestFwprobeGenParseAndInstallExtrasBaremetalContract(unittest.TestCase):
    def test_shell_scripts_syntax_and_hardening_guards(self) -> None:
        for script in (GEN_SH, PARSE_SH, INSTALL_EXTRAS_SH):
            res = subprocess.run(
                ["bash", "-n", str(script)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"bash -n failed for {script}: {res.stderr}")
            src = script.read_text(encoding="utf-8")
            self.assertIn("set -euo pipefail", src)
            self.assertIn("umask 077", src)

        gen_src = GEN_SH.read_text(encoding="utf-8")
        self.assertIn("_fw_reject_readonly_dir", gen_src)
        self.assertIn("_fw_reject_unreadable_file", gen_src)

        parse_src = PARSE_SH.read_text(encoding="utf-8")
        self.assertIn("_fw_scrub_path", parse_src)
        self.assertIn("head -c", parse_src)

        extras_src = INSTALL_EXTRAS_SH.read_text(encoding="utf-8")
        self.assertIn("_scrub_path", extras_src)
        self.assertIn("_reject_readonly_dir", extras_src)

    def test_fwprobe_c_compiles_cleanly_and_fails_closed_on_bad_args(self) -> None:
        src = FWPROBE_C.read_text(encoding="utf-8")
        self.assertIn("_Static_assert(FWPROBE_MAX_SECS", src)
        self.assertIn("_Static_assert(FWPROBE_RECV_BUF", src)
        self.assertIn("_Static_assert(FWPROBE_MAX_DGRAMS", src)
        self.assertIn("stdout write failed", src)
        self.assertIn("stdout flush failed", src)

        gcc = shutil.which("gcc")
        self.assertIsNotNone(gcc, "gcc required for host compile check of fwprobe.c")

        with tempfile.TemporaryDirectory(prefix="wcos-fwprobe-") as td:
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
                    str(FWPROBE_C),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cc.returncode, 0, f"gcc failed: {cc.stderr}")

            bad_cases = [
                [],
                ["unknown"],
                ["udpsend", "127.0.0.1", "0"],
                ["udpsend", "127.0.0.1", "65536"],
                ["udpsend", "127.0.0.1", "-1"],
                ["udpsend", "999.999.999.999", "53"],
                ["udpsend", "127.0.0.1\n", "53"],
                ["udprecv", "0", "1"],
                ["udprecv", "5353", "0"],
                ["udprecv", "5353", "99999"],
                ["tcpconnect", "127.0.0.1", "80", "0"],
                ["tcpconnect", "127.0.0.1", "80", "NaN"],
                ["tcpconnect", "127.0.0.1", "80", "99999"],
                ["tcpconnect", "127.0.0.1\x01", "80", "1"],
            ]
            for args in bad_cases:
                r = subprocess.run(
                    [str(bin_path), *args],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=5,
                )
                self.assertEqual(r.returncode, 2, f"expected exit 2 for {args!r}, got {r.returncode}: {r.stderr}")

    def test_gen_sh_readonly_symlink_fifo_refusal_and_clean_generation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-fwgen-") as td:
            base = Path(td)
            ro_work = base / "ro-work"
            ro_work.mkdir()
            os.chmod(ro_work, 0o555)
            try:
                env = os.environ.copy()
                env["WCOS_FW_WORK"] = str(ro_work)
                r = subprocess.run(
                    ["bash", str(GEN_SH)],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r.returncode, 2, f"expected exit 2 on 0o555 work dir: {r.stderr}")
                self.assertEqual(list(ro_work.iterdir()), [], "0o555 work dir must have zero residue")
            finally:
                os.chmod(ro_work, 0o700)

            sym_work = base / "sym-work"
            sym_work.symlink_to(ro_work)
            env = os.environ.copy()
            env["WCOS_FW_WORK"] = str(sym_work)
            r_sym = subprocess.run(["bash", str(GEN_SH)], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(r_sym.returncode, 2)

            fifo_work = base / "fifo-work"
            os.mkfifo(fifo_work)
            env["WCOS_FW_WORK"] = str(fifo_work)
            r_fifo = subprocess.run(["bash", str(GEN_SH)], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(r_fifo.returncode, 2)

            r_arg = subprocess.run(["bash", str(GEN_SH), "--extra"], capture_output=True, text=True, check=False)
            self.assertEqual(r_arg.returncode, 2)

            ok_work = base / "ok-work"
            env["WCOS_FW_WORK"] = str(ok_work)
            r_ok = subprocess.run(["bash", str(GEN_SH)], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(r_ok.returncode, 0, f"gen.sh failed: {r_ok.stderr}")
            rules_dir = ok_work / "rules"
            for name in ("allow.nft", "deny.nft", "denyunset.nft", "bad.nft", "wsallow.nft", "fallback.nft", "wstest.nft"):
                f = rules_dir / name
                self.assertTrue(f.is_file() and f.stat().st_size > 0, f"missing/empty {name}")
            leftovers = [p.name for p in rules_dir.iterdir() if p.name.startswith(".tmp.")]
            self.assertEqual(leftovers, [])

    def test_parse_result_sh_fail_closed_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-fwparse-") as td:
            base = Path(td)

            unreadable = base / "unreadable.log"
            unreadable.write_text("FWCHECK-DONE\nFWCHECK summary: 1 passed, 0 failed\n", encoding="utf-8")
            os.chmod(unreadable, 0o000)
            try:
                r = subprocess.run(["bash", str(PARSE_SH), str(unreadable)], capture_output=True, text=True, check=False)
                self.assertEqual(r.returncode, 1)
                self.assertIn("unreadable", r.stderr)
            finally:
                os.chmod(unreadable, 0o600)

            sym = base / "sym.log"
            sym.symlink_to(unreadable)
            r_sym = subprocess.run(["bash", str(PARSE_SH), str(sym)], capture_output=True, text=True, check=False)
            self.assertEqual(r_sym.returncode, 1)

            fifo = base / "fifo.log"
            os.mkfifo(fifo)
            r_fifo = subprocess.run(["bash", str(PARSE_SH), str(fifo)], capture_output=True, text=True, check=False)
            self.assertEqual(r_fifo.returncode, 1)

            fake_user = "fake" + "person99"
            fake_path = f"/home/{fake_user}/missing.log"
            r_pii = subprocess.run(["bash", str(PARSE_SH), fake_path], capture_output=True, text=True, check=False)
            self.assertEqual(r_pii.returncode, 1)
            self.assertNotIn(fake_user, r_pii.stderr)
            self.assertIn("<user-dir>", r_pii.stderr)

            good = base / "good.log"
            good.write_text("boot ok\nFWCHECK summary: 12 passed, 0 failed\nFWCHECK-DONE\n", encoding="utf-8")
            r_good = subprocess.run(["bash", str(PARSE_SH), str(good)], capture_output=True, text=True, check=False)
            self.assertEqual(r_good.returncode, 0, f"expected PASS: {r_good.stdout} {r_good.stderr}")
            self.assertIn("RESULT: PASS", r_good.stdout)

            bad = base / "bad.log"
            bad.write_text("FWCHECK summary: 11 passed, 1 failed\nFWCHECK-DONE\n", encoding="utf-8")
            r_bad = subprocess.run(["bash", str(PARSE_SH), str(bad)], capture_output=True, text=True, check=False)
            self.assertEqual(r_bad.returncode, 1)
            self.assertIn("RESULT: FAIL", r_bad.stdout)

    def test_install_extras_sh_readonly_symlink_fifo_pii_and_staging(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-extras-") as td:
            base = Path(td)

            ro = base / "ro-rootfs"
            ro.mkdir()
            os.chmod(ro, 0o555)
            try:
                r = subprocess.run(
                    ["bash", str(INSTALL_EXTRAS_SH), str(ro), "--with-open-gate"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(r.returncode, 2, f"expected exit 2 on 0o555 rootfs: {r.stderr}")
                self.assertEqual(list(ro.iterdir()), [], "0o555 rootfs must have zero residue")
            finally:
                os.chmod(ro, 0o700)

            sym = base / "sym-rootfs"
            sym.symlink_to(ro)
            r_sym = subprocess.run(["bash", str(INSTALL_EXTRAS_SH), str(sym)], capture_output=True, text=True, check=False)
            self.assertEqual(r_sym.returncode, 2)

            fifo = base / "fifo-rootfs"
            os.mkfifo(fifo)
            r_fifo = subprocess.run(["bash", str(INSTALL_EXTRAS_SH), str(fifo)], capture_output=True, text=True, check=False)
            self.assertEqual(r_fifo.returncode, 2)

            sym_sub_root = base / "symsub-rootfs"
            (sym_sub_root / "usr").mkdir(parents=True)
            (sym_sub_root / "usr" / "lib").symlink_to(ro)
            r_sub = subprocess.run(["bash", str(INSTALL_EXTRAS_SH), str(sym_sub_root)], capture_output=True, text=True, check=False)
            self.assertEqual(r_sub.returncode, 2)

            fake_user = "fake" + "person88"
            r_pii = subprocess.run(
                ["bash", str(INSTALL_EXTRAS_SH), f"/home/{fake_user}/../escape"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_pii.returncode, 2)
            self.assertNotIn(fake_user, r_pii.stderr)

            ok = base / "ok-rootfs"
            ok.mkdir()
            r_ok = subprocess.run(
                ["bash", str(INSTALL_EXTRAS_SH), str(ok), "--with-open-gate"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_ok.returncode, 0, f"install-extras failed: {r_ok.stderr}")
            self.assertTrue((ok / "usr" / "lib" / "wcos" / "security" / "wcos_update_install.py").is_file())
            self.assertTrue((ok / "usr" / "lib" / "wcos" / "security" / "wcos_open_gate.py").is_file())
            cfg = json.loads((ok / "etc" / "wcos" / "security" / "open-gate.json").read_text(encoding="utf-8"))
            self.assertIs(cfg.get("enabled"), False)
            wants = list((ok / "etc").rglob("*wcos-open-gate*"))
            self.assertEqual(wants, [], "open-gate must remain disabled (no .wants symlinks)")


if __name__ == "__main__":
    unittest.main()
