#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract test for:
  - kernel/boot/verify-config.sh
  - kernel/minipc/make-bundle.sh
  - kernel/systemd-image/hwcheck-test.sh

Runs strictly offline under HOME=/nonexistent with zero QEMU, zero root, zero
network calls, and zero host/repo mutation (temporary directories only).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
VERIFY_CONFIG = REPO_ROOT / "kernel" / "boot" / "verify-config.sh"
MAKE_BUNDLE = REPO_ROOT / "kernel" / "minipc" / "make-bundle.sh"
HWCHECK_TEST = REPO_ROOT / "kernel" / "systemd-image" / "hwcheck-test.sh"
JSON_RS_SEC = REPO_ROOT / "security" / "rust-verifier" / "src" / "json.rs"
JSON_RS_SHELL = REPO_ROOT / "shell" / "native" / "src" / "json.rs"

VALID_SERIAL_LOG = "\n".join(
    [
        "WCOS-EXTRA: started wcos-hwcheck-probe.service",
        "WCOS-HWCHECK: status=PASS",
        "WCOS-HWCHECK-PROBE: json_ok=yes status=pass cpu_v2=True fw=uefi gpu_tier=virtual-kms gpu_family=virtio-gpu PASS",
        "WCOS-SELFTEST: multi-user.target=active",
        "WCOS-SELFTEST: failed-units=[]",
        "WCOS-SYSTEMD-OK",
        "reboot: Power down",
    ]
) + "\n"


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
        ["bash", str(script), *args],
        capture_output=True,
        text=True,
        env=_clean_env(extra_env),
        timeout=15,
        check=False,
    )


class TestVerifyConfigMakeBundleAndHwcheckTestFailClosedNegativeContract(unittest.TestCase):
    def test_bash_syntax_spdx_strict_shell_safety_and_zero_network_calls(self) -> None:
        self.assertEqual(
            JSON_RS_SEC.read_bytes(),
            JSON_RS_SHELL.read_bytes(),
            "security/rust-verifier/src/json.rs and shell/native/src/json.rs must stay byte-identical",
        )
        for script in (VERIFY_CONFIG, MAKE_BUNDLE, HWCHECK_TEST):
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
                if script in (VERIFY_CONFIG, MAKE_BUNDLE):
                    self.assertNotIn("qemu-system", src)
                else:
                    self.assertIn("-nic none", src)

    def test_verify_config_fail_closed_negative_and_edge_cases(self) -> None:
        # Wrong CLI arity -> exit 2.
        self.assertEqual(_run_bash(VERIFY_CONFIG, []).returncode, 2)
        self.assertEqual(_run_bash(VERIFY_CONFIG, ["a", "b", "c"]).returncode, 2)

        with tempfile.TemporaryDirectory(prefix="wcos-vcfg-neg-") as td_s:
            td = Path(td_s)
            good_frag = td / "good.frag"
            good_cfg = td / "good.config"
            frag_txt = (
                "# comment\n"
                "CONFIG_FOO=y\n"
                "CONFIG_SECURITY_LANDLOCK=y\n"
                'CONFIG_LSM="landlock,capability"\n'
            )
            good_frag.write_text(frag_txt, encoding="utf-8")
            good_cfg.write_text(frag_txt + "CONFIG_EXTRA=m\n", encoding="utf-8")

            # Clean baseline passes and does not mutate either file.
            ok = _run_bash(VERIFY_CONFIG, [str(good_cfg), str(good_frag)])
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
            self.assertEqual(good_cfg.read_text(encoding="utf-8"), frag_txt + "CONFIG_EXTRA=m\n")
            self.assertEqual(good_frag.read_text(encoding="utf-8"), frag_txt)

            # Semantic failures -> exit 1.
            semantic_cases = [
                ("missing-option", 'CONFIG_SECURITY_LANDLOCK=y\nCONFIG_LSM="landlock,capability"\n', frag_txt),
                ("lsm-mismatch", 'CONFIG_FOO=y\nCONFIG_SECURITY_LANDLOCK=y\nCONFIG_LSM="capability"\n', frag_txt),
                ("lsm-not-builtin", 'CONFIG_FOO=y\nCONFIG_SECURITY_LANDLOCK=m\nCONFIG_LSM="landlock,capability"\n', 'CONFIG_LSM="landlock,capability"\n'),
                ("unknown-lsm", 'CONFIG_LSM="nosuchlsm"\n', 'CONFIG_LSM="nosuchlsm"\n'),
                ("missing-lsm-in-frag", "CONFIG_FOO=y\n", "CONFIG_FOO=y\n"),
                ("empty-frag", "CONFIG_FOO=y\n", ""),
            ]
            for name, c_txt, f_txt in semantic_cases:
                with self.subTest(case=name):
                    cp = td / f"{name}.cfg"
                    fp = td / f"{name}.frag"
                    cp.write_text(c_txt, encoding="utf-8")
                    fp.write_text(f_txt, encoding="utf-8")
                    res = _run_bash(VERIFY_CONFIG, [str(cp), str(fp)])
                    self.assertEqual(res.returncode, 1, f"{name}: out={res.stdout!r} err={res.stderr!r}")
                    self.assertEqual(cp.read_text(encoding="utf-8"), c_txt)
                    self.assertEqual(fp.read_text(encoding="utf-8"), f_txt)

            # Unsafe paths -> exit 2.
            sym_file = td / "sym.cfg"
            sym_file.symlink_to(good_cfg)
            real_dir = td / "real_dir"
            real_dir.mkdir()
            sym_dir = td / "sym_dir"
            sym_dir.symlink_to(real_dir)
            fifo_p = td / "pipe.fifo"
            os.mkfifo(fifo_p)
            unr_file = td / "unreadable.cfg"
            unr_file.write_text(frag_txt, encoding="utf-8")
            os.chmod(unr_file, 0o000)
            self.addCleanup(lambda f=unr_file: os.chmod(f, 0o600) if f.exists() else None)
            big_file = td / "oversized.cfg"
            with open(big_file, "wb") as fh:
                fh.truncate(8 * 1024 * 1024 + 16)

            bad_paths = [
                ("empty", ""),
                ("whitespace", "   "),
                ("ctrl", str(td / "bad\ncfg")),
                ("traversal", str(td / ".." / "escape.cfg")),
                ("symlink", str(sym_file)),
                ("symlink-parent", str(sym_dir / "file.cfg")),
                ("proc", "/proc/version"),
                ("dev", "/dev/null"),
                ("sys", "/sys/kernel"),
                ("missing", str(td / "does_not_exist.cfg")),
                ("dir", str(real_dir)),
                ("fifo", str(fifo_p)),
                ("unreadable", str(unr_file)),
                ("oversized", str(big_file)),
            ]
            for name, bad_p in bad_paths:
                with self.subTest(role="cfg", case=name):
                    res = _run_bash(VERIFY_CONFIG, [bad_p, str(good_frag)])
                    self.assertEqual(res.returncode, 2, f"cfg/{name}: err={res.stderr!r}")
                with self.subTest(role="frag", case=name):
                    res = _run_bash(VERIFY_CONFIG, [str(good_cfg), bad_p])
                    self.assertEqual(res.returncode, 2, f"frag/{name}: err={res.stderr!r}")

            # PII scrubbing on stderr.
            fake_user_p = "/home/" + "alice/../../secret.config"
            res_pii = _run_bash(VERIFY_CONFIG, [fake_user_p, str(good_frag)])
            self.assertEqual(res_pii.returncode, 2)
            self.assertNotIn("alice", res_pii.stderr)
            self.assertIn("/<user-dir>", res_pii.stderr)

    def test_make_bundle_fail_closed_negative_and_edge_cases(self) -> None:
        # --help exits 0; unexpected argument exits 2 with user path scrubbed to /<user-dir>.
        self.assertEqual(_run_bash(MAKE_BUNDLE, ["--help"]).returncode, 0)
        fake_arg = "/home/" + "alice/private-arg"
        res_arg = _run_bash(MAKE_BUNDLE, [fake_arg])
        self.assertEqual(res_arg.returncode, 2)
        self.assertNotIn("alice", res_arg.stderr)
        self.assertIn("/<user-dir>", res_arg.stderr)

        # Bad BUNDLE_COMPRESS_LEVEL values exit 2 immediately.
        for bad_lvl in ("", "0", "-1", "20", "abc", "10;id"):
            with self.subTest(level=bad_lvl):
                res = _run_bash(MAKE_BUNDLE, [], {"BUNDLE_COMPRESS_LEVEL": bad_lvl})
                self.assertEqual(res.returncode, 2, f"level={bad_lvl!r}: err={res.stderr!r}")

        # Isolated mirror in temp dir (never touches real kernel/minipc/work or kernel/boot/work).
        with tempfile.TemporaryDirectory(prefix="wcos-mkbundle-neg-") as td_s:
            td = Path(td_s)
            boot_work = td / "kernel" / "boot" / "work"
            minipc = td / "kernel" / "minipc"
            boot_work.mkdir(parents=True)
            minipc.mkdir(parents=True)
            script = minipc / "make-bundle.sh"
            shutil.copy2(MAKE_BUNDLE, script)
            (minipc / "run-wcos.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
            (minipc / "README.md").write_text("# bundle\n", encoding="utf-8")

            # 1) Missing bzImage-wcos -> exit 1.
            self.assertEqual(_run_bash(script, []).returncode, 1)

            # 2) FIFO bzImage-wcos -> exit 2.
            k = boot_work / "bzImage-wcos"
            os.mkfifo(k)
            self.assertEqual(_run_bash(script, []).returncode, 2)
            k.unlink()

            # 3) Unreadable bzImage-wcos -> exit 2.
            k.write_bytes(b"fake-kernel")
            os.chmod(k, 0o000)
            try:
                self.assertEqual(_run_bash(script, []).returncode, 2)
            finally:
                os.chmod(k, 0o600)

            # 4) Symlinked initramfs.cpio.gz -> exit 2.
            ext = td / "outside.img"
            ext.write_bytes(b"outside")
            initrd = boot_work / "initramfs.cpio.gz"
            initrd.symlink_to(ext)
            (boot_work / "rootfs-wine.ext4").write_bytes(b"rootfs")
            self.assertEqual(_run_bash(script, []).returncode, 2)
            initrd.unlink()
            initrd.write_bytes(b"initrd")

            # 5) Read-only work/ directory -> exit 2.
            work_dir = minipc / "work"
            work_dir.mkdir()
            os.chmod(work_dir, 0o555)
            try:
                self.assertEqual(_run_bash(script, []).returncode, 2)
            finally:
                os.chmod(work_dir, 0o700)

            # 6) Symlinked work/bundle output -> exit 2 and target sentinel untouched.
            sentinel_dir = td / "sentinel_dir"
            sentinel_dir.mkdir()
            sentinel_f = sentinel_dir / "keep.txt"
            sentinel_f.write_text("KEEP\n", encoding="utf-8")
            (work_dir / "bundle").symlink_to(sentinel_dir)
            self.assertEqual(_run_bash(script, []).returncode, 2)
            self.assertEqual(sentinel_f.read_text(encoding="utf-8"), "KEEP\n")

    def test_hwcheck_test_fail_closed_negative_and_edge_cases(self) -> None:
        # --help exits 0; unknown option exits 2 with user path scrubbed.
        self.assertEqual(_run_bash(HWCHECK_TEST, ["--help"]).returncode, 0)
        res_unk = _run_bash(HWCHECK_TEST, ["--bogus=/home/" + "alice/x"])
        self.assertEqual(res_unk.returncode, 2)
        self.assertNotIn("alice", res_unk.stderr)

        # Missing option values -> exit 2.
        for flag in ("--image", "--accel", "--mem", "--smp", "--timeout", "--log-dir", "--check-logs"):
            with self.subTest(missing_val=flag):
                self.assertEqual(_run_bash(HWCHECK_TEST, [flag]).returncode, 2)

        # Invalid option values -> exit 2.
        for args in (
            ["--accel", "bogus"],
            ["--mem", "0"],
            ["--mem", "-1"],
            ["--mem", "abc"],
            ["--smp", "0"],
            ["--smp", "129"],
            ["--smp", "abc"],
            ["--timeout", "0"],
            ["--timeout", "86401"],
            ["--timeout", "abc"],
        ):
            with self.subTest(bad_opt=args):
                self.assertEqual(_run_bash(HWCHECK_TEST, args).returncode, 2)

        with tempfile.TemporaryDirectory(prefix="wcos-hwtest-neg-") as td_s:
            td = Path(td_s)
            good_log = td / "good.serial.log"
            good_log.write_text(VALID_SERIAL_LOG, encoding="utf-8")
            bad_log = td / "bad.serial.log"
            bad_log.write_text("WCOS-EXTRA: started wcos-hwcheck-probe.service\n", encoding="utf-8")

            # Clean offline --check-logs passes (exit 0) without mutating log.
            ok = _run_bash(HWCHECK_TEST, ["--check-logs", str(good_log)])
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
            self.assertEqual(good_log.read_text(encoding="utf-8"), VALID_SERIAL_LOG)

            # Incomplete offline --check-logs fails closed (exit 1) without mutating log.
            fail = _run_bash(HWCHECK_TEST, ["--check-logs", str(bad_log)])
            self.assertEqual(fail.returncode, 1)
            self.assertEqual(bad_log.read_text(encoding="utf-8"), "WCOS-EXTRA: started wcos-hwcheck-probe.service\n")

            # Unsafe paths -> exit 2.
            sym_log = td / "sym.log"
            sym_log.symlink_to(good_log)
            real_dir = td / "real_dir"
            real_dir.mkdir()
            sym_dir = td / "sym_dir"
            sym_dir.symlink_to(real_dir)
            fifo_p = td / "pipe.fifo"
            os.mkfifo(fifo_p)
            unr_log = td / "unreadable.log"
            unr_log.write_text(VALID_SERIAL_LOG, encoding="utf-8")
            os.chmod(unr_log, 0o000)
            self.addCleanup(lambda f=unr_log: os.chmod(f, 0o600) if f.exists() else None)
            ro_dir = td / "ro_dir"
            ro_dir.mkdir()
            os.chmod(ro_dir, 0o555)
            self.addCleanup(lambda d=ro_dir: os.chmod(d, 0o700) if d.exists() else None)
            big_log = td / "oversized.log"
            with open(big_log, "wb") as fh:
                fh.truncate(16 * 1024 * 1024 + 16)

            bad_check_cases = [
                ("empty", ["--check-logs", ""]),
                ("ctrl", ["--check-logs", str(td / "bad\nlog")]),
                ("traversal", ["--check-logs", str(td / ".." / "escape.log")]),
                ("symlink", ["--check-logs", str(sym_log)]),
                ("symlink-parent", ["--check-logs", str(sym_dir / "good.serial.log")]),
                ("proc", ["--check-logs", "/proc/version"]),
                ("dev", ["--check-logs", "/dev/null"]),
                ("sys", ["--check-logs", "/sys/kernel"]),
                ("missing", ["--check-logs", str(td / "missing.log")]),
                ("dir", ["--check-logs", str(real_dir)]),
                ("fifo", ["--check-logs", str(fifo_p)]),
                ("unreadable", ["--check-logs", str(unr_log)]),
                ("oversized", ["--check-logs", str(big_log)]),
                ("log-dir-is-file", ["--log-dir", str(good_log), "--check-logs", str(good_log)]),
                ("log-dir-readonly", ["--log-dir", str(ro_dir), "--check-logs", str(good_log)]),
                ("log-dir-symlink", ["--log-dir", str(sym_dir), "--check-logs", str(good_log)]),
                ("image-dir", ["--image", str(real_dir)]),
                ("image-symlink", ["--image", str(sym_log)]),
                ("image-proc", ["--image", "/proc/version"]),
            ]
            for name, argv in bad_check_cases:
                with self.subTest(case=name):
                    res = _run_bash(HWCHECK_TEST, argv)
                    self.assertEqual(res.returncode, 2, f"{name}: out={res.stdout!r} err={res.stderr!r}")

            # Unsafe HWCHECK_FAIL_DIR -> exit 2.
            res_fdir = _run_bash(HWCHECK_TEST, ["--check-logs", str(good_log)], {"HWCHECK_FAIL_DIR": "/proc/fail"})
            self.assertEqual(res_fdir.returncode, 2)

            # Missing --image exits 77 (SKIP, zero QEMU) and scrubs user path.
            fake_img = "/home/" + "alice/missing.img"
            res_skip = _run_bash(HWCHECK_TEST, ["--image", fake_img])
            self.assertEqual(res_skip.returncode, 77)
            self.assertNotIn("alice", res_skip.stdout + res_skip.stderr)
            self.assertIn("/<user-dir>", res_skip.stdout + res_skip.stderr)


if __name__ == "__main__":
    unittest.main()
