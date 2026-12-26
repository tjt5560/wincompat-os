#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative & edge-case contract test for:
- security/firewall/guest/common.sh
- security/firewall/guest/preflight.sh
- security/firewall/guest/gen.sh
- security/firewall/guest/parse-result.sh

Runs cleanly with HOME=/nonexistent and PYTHONPATH unset, using only temporary
directories, zero QEMU, zero network, and zero host-state mutation.
"""
from __future__ import annotations

import os
import re
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent.parent
GUEST_DIR = REPO_ROOT / "security" / "firewall" / "guest"

COMMON_SH = GUEST_DIR / "common.sh"
PREFLIGHT_SH = GUEST_DIR / "preflight.sh"
GEN_SH = GUEST_DIR / "gen.sh"
PARSE_SH = GUEST_DIR / "parse-result.sh"

NET_TOKEN_RE = re.compile(r"\b(?:curl|wget|nc|ncat|socat|ssh|scp|ftp)\b|https?://")


def _clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["HOME"] = "/nonexistent"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra:
        env.update(extra)
    return env


def _run_bash(
    script: Path,
    args: list[str] | None = None,
    *,
    env_extra: dict[str, str] | None = None,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(script), *(args or [])],
        capture_output=True,
        text=True,
        env=_clean_env(env_extra),
        cwd=str(cwd) if cwd else None,
        timeout=30,
        check=False,
    )


class TestFirewallGuestScriptsFailClosedNegativeContract(unittest.TestCase):
    def test_spdx_bash_syntax_zero_network_and_json_rs_parity(self) -> None:
        for p in (COMMON_SH, PREFLIGHT_SH, GEN_SH, PARSE_SH, Path(__file__).resolve()):
            head = "\n".join(p.read_text(encoding="utf-8").splitlines()[:4])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 SPDX in {p.name}")

        syn = subprocess.run(
            ["bash", "-n", str(COMMON_SH), str(PREFLIGHT_SH), str(GEN_SH), str(PARSE_SH)],
            capture_output=True,
            text=True,
            env=_clean_env(),
            timeout=15,
            check=False,
        )
        self.assertEqual(syn.returncode, 0, syn.stderr)

        for p in (COMMON_SH, PREFLIGHT_SH, GEN_SH, PARSE_SH):
            src = p.read_text(encoding="utf-8")
            self.assertIsNone(NET_TOKEN_RE.search(src), f"unexpected network token in {p.name}")

        sec_json = (REPO_ROOT / "security" / "rust-verifier" / "src" / "json.rs").read_bytes()
        sh_json = (REPO_ROOT / "shell" / "native" / "src" / "json.rs").read_bytes()
        self.assertEqual(sec_json, sh_json, "security and shell json.rs diverged")

    def test_common_and_gen_sh_fail_closed_negative_contract(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-fwgen-neg-") as td:
            root = Path(td)
            sentinel = root / "sentinel.txt"
            sentinel.write_text("UNTOUCHED\n", encoding="utf-8")

            real_dir = root / "real_dir"
            real_dir.mkdir(mode=0o700)
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)
            fifo_path = root / "work.fifo"
            os.mkfifo(fifo_path, 0o600)
            ro_dir = root / "ro_dir"
            ro_dir.mkdir(mode=0o500)

            work_bad_rules = root / "work_bad_rules"
            work_bad_rules.mkdir(mode=0o700)
            rules_sentinel = work_bad_rules / "rules"
            rules_sentinel.write_text("RULES_UNTOUCHED\n", encoding="utf-8")

            work_sym_out = root / "work_sym_out"
            (work_sym_out / "rules").mkdir(parents=True, mode=0o700)
            (work_sym_out / "rules" / "allow.nft").symlink_to(sentinel)

            try:
                # Unexpected CLI args rejected with rc=2.
                self.assertEqual(_run_bash(GEN_SH, ["--bogus"], env_extra={"WCOS_FW_WORK": str(root / "w")}).returncode, 2)

                # Unsafe / empty / traversal / virtual / symlink / non-dir / FIFO / read-only WCOS_FW_WORK values fail closed (rc=2).
                bad_works = [
                    "",
                    "   ",
                    str(root / "bad\x07work"),
                    str(real_dir / ".." / "escape_work"),
                    "/",
                    "/proc/self",
                    "/dev/null",
                    "/sys/kernel",
                    str(sym_dir),
                    str(sym_dir / "nested"),
                    str(fifo_path),
                    str(sentinel),
                    str(sentinel / "child"),
                    str(ro_dir),
                    str(ro_dir / "sub"),
                    str(work_bad_rules),
                    str(work_sym_out),
                ]
                for bw in bad_works:
                    r = _run_bash(GEN_SH, env_extra={"WCOS_FW_WORK": bw})
                    self.assertEqual(r.returncode, 2, f"gen.sh must fail closed for WCOS_FW_WORK={bw!r}: {r.stderr}")

                # Relative symlinked ancestor rejected too.
                r_rel = _run_bash(GEN_SH, env_extra={"WCOS_FW_WORK": "sym_dir/nested"}, cwd=root)
                self.assertEqual(r_rel.returncode, 2, r_rel.stderr)

                # Sentinels & read-only dir strictly untouched.
                self.assertEqual(sentinel.read_text(encoding="utf-8"), "UNTOUCHED\n")
                self.assertEqual(rules_sentinel.read_text(encoding="utf-8"), "RULES_UNTOUCHED\n")
                self.assertFalse((root / "escape_work").exists())
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            # Stderr user-path scrubbing.
            fake_user = "kyle" + "fwgen"
            for raw_p in ("/home/" + fake_user + "/../w", "C:\\" + "Users\\" + fake_user + "\\..\\w"):
                pr = _run_bash(GEN_SH, env_extra={"WCOS_FW_WORK": raw_p})
                self.assertEqual(pr.returncode, 2)
                self.assertNotIn(fake_user, pr.stderr)

            # Clean offline gen.sh run produces 7 non-empty 0600 rulesets with zero .tmp residue.
            ok_work = root / "ok_work"
            r_ok = _run_bash(GEN_SH, env_extra={"WCOS_FW_WORK": str(ok_work)})
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            rules = ok_work / "rules"
            names = sorted(p.name for p in rules.iterdir())
            self.assertEqual(
                names,
                ["allow.nft", "bad.nft", "deny.nft", "denyunset.nft", "fallback.nft", "wsallow.nft", "wstest.nft"],
            )
            for fn in names:
                st = os.lstat(rules / fn)
                self.assertGreater(st.st_size, 0)
                self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)

    def test_preflight_sh_fail_closed_negative_contract(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-fwpre-neg-") as td:
            root = Path(td)
            fake_bin = root / "fakebin"
            fake_bin.mkdir(mode=0o700)
            pgrep_noop = fake_bin / "pgrep"
            pgrep_noop.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            os.chmod(pgrep_noop, 0o755)

            real_dir = root / "real_dir"
            real_dir.mkdir(mode=0o700)
            fake_kern = real_dir / "bzImage"
            fake_kern.write_bytes(b"FAKEKERNEL")
            sym_kern = root / "sym_bzImage"
            sym_kern.symlink_to(fake_kern)
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)
            fifo_k = root / "kern.fifo"
            os.mkfifo(fifo_k, 0o600)
            unreadable_k = root / "unreadable_bzImage"
            unreadable_k.write_bytes(b"FAKEKERNEL")
            os.chmod(unreadable_k, 0o000)

            work_ok = root / "work"
            work_ok.mkdir(mode=0o700)
            base_path = f"{fake_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}"

            try:
                # Unexpected args -> rc=2.
                self.assertEqual(
                    _run_bash(PREFLIGHT_SH, ["--extra"], env_extra={"WCOS_FW_WORK": str(work_ok), "PATH": base_path}).returncode,
                    2,
                )

                # Unsafe WCOS_KERNEL paths -> rc=2 (never rc=0 or rc=77).
                for bk in (
                    "",
                    "   ",
                    str(root / "bad\x04kern"),
                    str(real_dir / ".." / "bzImage"),
                    "/",
                    "/proc/version",
                    "/dev/null",
                    "/sys/kernel",
                    str(sym_kern),
                    str(sym_dir / "bzImage"),
                    str(fake_kern / "nested"),
                    str(fifo_k),
                    str(real_dir),
                    str(unreadable_k),
                ):
                    r = _run_bash(
                        PREFLIGHT_SH,
                        env_extra={"WCOS_FW_WORK": str(work_ok), "WCOS_KERNEL": bk, "PATH": base_path},
                    )
                    self.assertEqual(r.returncode, 2, f"preflight.sh must refuse WCOS_KERNEL={bk!r}: {r.stderr}")

                # Relative symlinked ancestor and relative non-directory ancestor rejected too.
                for rel_k in ("sym_dir/bzImage", "real_dir/bzImage/nested"):
                    r_rel = _run_bash(
                        PREFLIGHT_SH,
                        env_extra={"WCOS_FW_WORK": str(work_ok), "WCOS_KERNEL": rel_k, "PATH": base_path},
                        cwd=root,
                    )
                    self.assertEqual(r_rel.returncode, 2, f"preflight.sh must refuse relative {rel_k!r}: {r_rel.stderr}")

                # Missing kernel -> rc=77 (skip).
                r_miss = _run_bash(
                    PREFLIGHT_SH,
                    env_extra={"WCOS_FW_WORK": str(work_ok), "WCOS_KERNEL": str(root / "missing.img"), "PATH": base_path},
                )
                self.assertEqual(r_miss.returncode, 77, r_miss.stderr)

                # Running QEMU reported by fake pgrep -> rc=3 (refuse).
                pgrep_noop.write_text("#!/bin/sh\necho '999 qemu-system-x86_64 -kernel /home/fakeu/k'\nexit 0\n", encoding="utf-8")
                r_busy = _run_bash(
                    PREFLIGHT_SH,
                    env_extra={"WCOS_FW_WORK": str(work_ok), "WCOS_KERNEL": str(fake_kern), "PATH": base_path},
                )
                self.assertEqual(r_busy.returncode, 3, r_busy.stderr)
                self.assertNotIn("fakeu", r_busy.stderr)

                # Stderr user-path scrubbing.
                fake_user = "nina" + "fwpre"
                for raw_p in ("/home/" + fake_user + "/../bzImage", "C:\\" + "Users\\" + fake_user + "\\..\\bzImage"):
                    pr = _run_bash(
                        PREFLIGHT_SH,
                        env_extra={"WCOS_FW_WORK": str(work_ok), "WCOS_KERNEL": raw_p, "PATH": base_path},
                    )
                    self.assertEqual(pr.returncode, 2)
                    self.assertNotIn(fake_user, pr.stderr)
            finally:
                os.chmod(unreadable_k, 0o600)

    def test_parse_result_sh_fail_closed_negative_contract(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-fwparse-neg-") as td:
            root = Path(td)
            work_ok = root / "work"
            work_ok.mkdir(mode=0o700)
            env_ok = {"WCOS_FW_WORK": str(work_ok)}

            real_dir = root / "real_dir"
            real_dir.mkdir(mode=0o700)
            good_log = real_dir / "good.log"
            good_log.write_text("FWCHECK summary: 53 passed, 0 failed, 0 skipped\nFWCHECK-DONE\n", encoding="utf-8")
            sym_log = root / "sym.log"
            sym_log.symlink_to(good_log)
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)
            fifo_log = root / "log.fifo"
            os.mkfifo(fifo_log, 0o600)
            unreadable_log = root / "unreadable.log"
            unreadable_log.write_text("FWCHECK summary: 53 passed, 0 failed\nFWCHECK-DONE\n", encoding="utf-8")
            os.chmod(unreadable_log, 0o000)

            try:
                # Wrong arg count -> rc=1.
                self.assertEqual(_run_bash(PARSE_SH, [], env_extra=env_ok).returncode, 1)
                self.assertEqual(_run_bash(PARSE_SH, [str(good_log), "extra"], env_extra=env_ok).returncode, 1)

                # Unsafe / missing / unreadable / symlink / traversal / virtual / non-dir-ancestor paths -> rc=1.
                for bp in (
                    "",
                    "   ",
                    str(root / "bad\x02.log"),
                    str(real_dir / ".." / "good.log"),
                    "/",
                    "/proc/version",
                    "/dev/null",
                    "/sys/kernel",
                    str(sym_log),
                    str(sym_dir / "good.log"),
                    str(good_log / "nested"),
                    str(fifo_log),
                    str(real_dir),
                    str(root / "missing.log"),
                    str(unreadable_log),
                ):
                    r = _run_bash(PARSE_SH, [bp], env_extra=env_ok)
                    self.assertEqual(r.returncode, 1, f"parse-result.sh must reject {bp!r}: {r.stdout} {r.stderr}")

                # Relative symlinked ancestor and relative non-directory ancestor rejected too.
                for rel_p in ("sym_dir/good.log", "real_dir/good.log/nested"):
                    r_rel = _run_bash(PARSE_SH, [rel_p], env_extra=env_ok, cwd=root)
                    self.assertEqual(r_rel.returncode, 1, f"parse-result.sh must reject relative {rel_p!r}")

                # Malformed log contents fail closed (rc=1).
                bad_contents = {
                    "no_done.log": b"FWCHECK summary: 53 passed, 0 failed\n",
                    "no_summary.log": b"FWCHECK-DONE\n",
                    "has_fail.log": b"FWCHECK summary: 52 passed, 1 failed, 0 skipped\nFWCHECK-DONE\n",
                    "trailing_garbage.log": b"FWCHECK summary: 53 passed, 0 failed, 99 crashed\nFWCHECK-DONE\n",
                    "nul_garbage.log": b"\x00\x01FWCHECK summary: bad\x00line\nFWCHECK-DONE\n",
                }
                for fname, raw in bad_contents.items():
                    lp = root / fname
                    lp.write_bytes(raw)
                    r = _run_bash(PARSE_SH, [str(lp)], env_extra=env_ok)
                    self.assertEqual(r.returncode, 1, f"parse-result.sh must reject {fname}: {r.stdout}")
                    self.assertNotIn("ignored null byte", r.stderr)

                # Oversized (>8 MiB) log rejected (rc=1).
                big_log = root / "big.log"
                with open(big_log, "wb") as fh:
                    fh.seek(8388609)
                    fh.write(b"\n")
                self.assertEqual(_run_bash(PARSE_SH, [str(big_log)], env_extra=env_ok).returncode, 1)

                # User-path scrubbing on unparsable summary.
                fake_user = "owen" + "fwparse"
                pii_log = root / "pii.log"
                pii_log.write_text(
                    f"FWCHECK summary: broken /home/{fake_user}/x C:\\Users\\{fake_user}\\y\nFWCHECK-DONE\n",
                    encoding="utf-8",
                )
                r_pii = _run_bash(PARSE_SH, [str(pii_log)], env_extra=env_ok)
                self.assertEqual(r_pii.returncode, 1)
                self.assertNotIn(fake_user, r_pii.stdout + r_pii.stderr)

                # Valid baselines pass (rc=0).
                r_ok = _run_bash(PARSE_SH, [str(good_log)], env_extra=env_ok)
                self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
                self.assertIn("RESULT: PASS", r_ok.stdout)
            finally:
                os.chmod(unreadable_log, 0o600)


if __name__ == "__main__":
    unittest.main()
