#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract test for:
  - kernel/systemd-image/host-watch.py
  - kernel/systemd-image/set_status_gids.py
  - kernel/systemd-image/stall-watch.py

Runs strictly offline under HOME=/nonexistent with zero QEMU, zero root, and
zero host-state mutation (temporary directories only).
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import py_compile
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
IMG_DIR = REPO_ROOT / "kernel" / "systemd-image"
HOST_WATCH = IMG_DIR / "host-watch.py"
SET_STATUS_GIDS = IMG_DIR / "set_status_gids.py"
STALL_WATCH = IMG_DIR / "stall-watch.py"

FORBIDDEN_REMOTE_NET_MODULES = frozenset(
    {
        "aiohttp",
        "ftplib",
        "http",
        "httplib",
        "httpx",
        "imaplib",
        "paramiko",
        "poplib",
        "requests",
        "smtplib",
        "ssl",
        "telnetlib",
        "urllib",
        "urllib3",
        "xmlrpc",
    }
)

VALID_GROUP = "root:x:0:\nwcos-app:x:1001:\nwcos-users:x:991:wcos-user\n"
VALID_PASSWD = (
    "root:x:0:0::/root:/bin/sh\n"
    "wcos-app:x:1001:1001::/var/lib/wcos-app:/usr/sbin/nologin\n"
)
VALID_BROKER = json.dumps({"socket": "/run/wcos-sec/broker.sock", "status_gids": []}, indent=2) + "\n"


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


def _run_py(script: Path, args: list[str], extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        capture_output=True,
        text=True,
        env=_clean_env(extra_env),
        timeout=10,
        check=False,
    )


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_rootfs(
    base: Path,
    *,
    group: str | bytes = VALID_GROUP,
    passwd: str | bytes = VALID_PASSWD,
    broker: str | bytes = VALID_BROKER,
) -> tuple[Path, Path]:
    etc = base / "etc"
    sec = etc / "wcos" / "security"
    sec.mkdir(parents=True, exist_ok=True)
    grp_p = etc / "group"
    pwd_p = etc / "passwd"
    brk_p = sec / "broker.json"
    if isinstance(group, bytes):
        grp_p.write_bytes(group)
    else:
        grp_p.write_text(group, encoding="utf-8")
    if isinstance(passwd, bytes):
        pwd_p.write_bytes(passwd)
    else:
        pwd_p.write_text(passwd, encoding="utf-8")
    if isinstance(broker, bytes):
        brk_p.write_bytes(broker)
    else:
        brk_p.write_text(broker, encoding="utf-8")
    return base, brk_p


class TestHostWatchStatusGidsAndStallWatchFailClosedNegativeContract(unittest.TestCase):
    def test_spdx_headers_syntax_and_zero_remote_network_imports(self) -> None:
        for script in (HOST_WATCH, SET_STATUS_GIDS, STALL_WATCH):
            with self.subTest(script=script.name):
                self.assertTrue(script.is_file(), f"missing {script}")
                py_compile.compile(str(script), doraise=True)
                src = script.read_text(encoding="utf-8")
                self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
                tree = ast.parse(src, filename=str(script))
                imported: set[str] = set()
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            imported.add(alias.name.split(".")[0])
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        imported.add(node.module.split(".")[0])
                forbidden = imported & FORBIDDEN_REMOTE_NET_MODULES
                self.assertEqual(forbidden, set(), f"{script.name} imported forbidden net modules: {forbidden}")

                if script is SET_STATUS_GIDS:
                    self.assertNotIn("socket", imported)
                else:
                    self.assertIn("socket.AF_UNIX", src)
                    for bad_tok in ("AF_INET", "AF_INET6", "create_connection", "getaddrinfo"):
                        self.assertNotIn(bad_tok, src, f"{script.name} must not use {bad_tok}")

    def test_host_watch_fail_closed_negative_and_edge_cases(self) -> None:
        # Wrong CLI arity fails closed with exit 2.
        for bad_args in ([], ["m"], ["m", "l"], ["m", "l", "o", "s", "extra"]):
            with self.subTest(arity=len(bad_args)):
                res = _run_py(HOST_WATCH, bad_args)
                self.assertEqual(res.returncode, 2)

        with tempfile.TemporaryDirectory(prefix="wcos-hw-neg-") as td_s:
            td = Path(td_s)
            log_file = td / "serial.log"
            log_file.write_text("boot\n", encoding="utf-8")
            sentinel = td / "sentinel.host"
            sentinel_text = "SENTINEL-HOST-WATCH\n"
            sentinel.write_text(sentinel_text, encoding="utf-8")

            # Empty/whitespace/control-char marker refused immediately.
            for bad_marker in ("", "   ", "bad\nmarker", "bad\x07marker"):
                with self.subTest(marker=repr(bad_marker)):
                    res = _run_py(HOST_WATCH, [bad_marker, str(log_file), str(sentinel)])
                    self.assertEqual(res.returncode, 2)
                    self.assertEqual(sentinel.read_text(encoding="utf-8"), sentinel_text)

            # Prepare symlinks, dirs, FIFO, and read-only targets.
            sym_file = td / "sym.log"
            sym_file.symlink_to(log_file)
            real_dir = td / "real_dir"
            real_dir.mkdir()
            sym_dir = td / "sym_dir"
            sym_dir.symlink_to(real_dir)
            fifo_p = td / "pipe.fifo"
            os.mkfifo(fifo_p)
            ro_file = td / "ro.host"
            ro_file.write_text("RO\n", encoding="utf-8")
            os.chmod(ro_file, 0o444)
            ro_dir = td / "ro_dir"
            ro_dir.mkdir()
            os.chmod(ro_dir, 0o555)
            self.addCleanup(lambda d=ro_dir: os.chmod(d, 0o700) if d.exists() else None)
            self.addCleanup(lambda f=ro_file: os.chmod(f, 0o600) if f.exists() else None)

            bad_out_cases = [
                ("empty-out", ""),
                ("ctrl-out", str(td / "bad\nout")),
                ("traversal-out", str(td / ".." / "escape.host")),
                ("symlink-out", str(sym_file)),
                ("symlink-parent-out", str(sym_dir / "out.host")),
                ("proc-out", "/proc/version"),
                ("dev-out", "/dev/null"),
                ("sys-out", "/sys/kernel"),
                ("dir-out", str(real_dir)),
                ("fifo-out", str(fifo_p)),
                ("ro-file-out", str(ro_file)),
                ("ro-dir-out", str(ro_dir / "out.host")),
            ]
            for name, bad_out in bad_out_cases:
                with self.subTest(case=name):
                    res = _run_py(HOST_WATCH, ["marker-ok", str(log_file), bad_out])
                    self.assertEqual(res.returncode, 2, f"{name}: stderr={res.stderr!r}")
            self.assertEqual(ro_file.read_text(encoding="utf-8"), "RO\n")

            bad_log_cases = [
                ("empty-log", ""),
                ("traversal-log", str(td / ".." / "serial.log")),
                ("symlink-log", str(sym_file)),
                ("symlink-parent-log", str(sym_dir / "serial.log")),
                ("proc-log", "/proc/version"),
                ("dir-log", str(real_dir)),
                ("fifo-log", str(fifo_p)),
            ]
            for name, bad_log in bad_log_cases:
                with self.subTest(case=name):
                    res = _run_py(HOST_WATCH, ["marker-ok", bad_log, str(sentinel)])
                    self.assertEqual(res.returncode, 2, f"{name}: stderr={res.stderr!r}")
                    self.assertEqual(sentinel.read_text(encoding="utf-8"), sentinel_text)

            bad_sock_cases = [
                ("empty-sock", ""),
                ("traversal-sock", str(td / ".." / "hmp.sock")),
                ("symlink-sock", str(sym_file)),
                ("proc-sock", "/proc/version"),
                ("reg-file-sock", str(log_file)),
                ("dir-sock", str(real_dir)),
                ("fifo-sock", str(fifo_p)),
            ]
            for name, bad_sock in bad_sock_cases:
                with self.subTest(case=name):
                    res = _run_py(HOST_WATCH, ["marker-ok", str(log_file), str(sentinel), bad_sock])
                    self.assertEqual(res.returncode, 2, f"{name}: stderr={res.stderr!r}")
                    self.assertEqual(sentinel.read_text(encoding="utf-8"), sentinel_text)

            # PII scrubbing on stderr.
            fake_user_path = "/home/" + "alice/../../escape.host"
            res = _run_py(HOST_WATCH, ["marker-ok", str(log_file), fake_user_path])
            self.assertEqual(res.returncode, 2)
            self.assertNotIn("alice", res.stderr)

            # Direct unit checks on helper guards.
            hw = _load_module("wcos_host_watch_neg_mod", HOST_WATCH)
            for bad_env in ("", "abc", "NaN", "inf", "-inf", "-5", "0"):
                os.environ["HOST_WATCH_TEST_NUM"] = bad_env
                self.assertEqual(hw._parse_float_env("HOST_WATCH_TEST_NUM", 2.5, allow_zero=False), 2.5)
            os.environ["HOST_WATCH_TEST_NUM"] = "0"
            self.assertEqual(hw._parse_float_env("HOST_WATCH_TEST_NUM", 2.5, allow_zero=True), 0.0)
            os.environ.pop("HOST_WATCH_TEST_NUM", None)

            self.assertEqual(hw.cpu(""), ("?", 0.0))
            self.assertEqual(hw.cpu("123 (qemu) R short"), ("?", 0.0))
            self.assertEqual(hw.cpu("123 (qemu) R " + " ".join(["x"] * 15)), ("?", 0.0))

            reg_msg = hw.registers(str(log_file))
            self.assertIn("no registers:", reg_msg)
            reg_scrub = hw.registers("/home/" + "alice/../hmp.sock")
            self.assertIn("no registers:", reg_scrub)
            self.assertNotIn("alice", reg_scrub)

            fresh_out = td / "fresh.host"
            hw._append_safe_line(str(fresh_out), "line1\n")
            self.assertEqual(stat.S_IMODE(os.lstat(fresh_out).st_mode), 0o600)
            self.assertEqual(fresh_out.read_text(encoding="utf-8"), "line1\n")

    def test_set_status_gids_fail_closed_negative_and_edge_cases(self) -> None:
        # Wrong CLI arity -> exit 2; empty rootfs -> exit 1.
        self.assertEqual(_run_py(SET_STATUS_GIDS, []).returncode, 2)
        self.assertEqual(_run_py(SET_STATUS_GIDS, ["a", "b"]).returncode, 2)
        self.assertEqual(_run_py(SET_STATUS_GIDS, [""]).returncode, 1)
        self.assertEqual(_run_py(SET_STATUS_GIDS, ["   "]).returncode, 1)

        with tempfile.TemporaryDirectory(prefix="wcos-gids-neg-") as td_s:
            td = Path(td_s)

            # Clean baseline succeeds and leaves no temp residue.
            good_root, good_brk = _make_rootfs(td / "good")
            ok = _run_py(SET_STATUS_GIDS, [str(good_root)])
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertEqual(json.loads(good_brk.read_text(encoding="utf-8"))["status_gids"], [991])
            self.assertEqual(list(good_brk.parent.glob(".set-status-gids.*.tmp")), [])

            # Unsafe rootfs paths fail closed with exit 1 and scrub user path.
            sym_root = td / "sym_root"
            sym_root.symlink_to(good_root)
            reg_root = td / "not_a_dir"
            reg_root.write_text("x", encoding="utf-8")
            for name, bad_root in (
                ("traversal", str(td / ".." / "escape")),
                ("symlink-root", str(sym_root)),
                ("proc", "/proc"),
                ("dev", "/dev"),
                ("sys", "/sys"),
                ("ctrl", str(td / "bad\nroot")),
                ("missing", str(td / "does_not_exist")),
                ("reg-file-root", str(reg_root)),
            ):
                with self.subTest(case=name):
                    res = _run_py(SET_STATUS_GIDS, [bad_root])
                    self.assertEqual(res.returncode, 1, f"{name}: stderr={res.stderr!r}")

            fake_user_root = "/home/" + "alice/../escape"
            res_pii = _run_py(SET_STATUS_GIDS, [fake_user_root])
            self.assertEqual(res_pii.returncode, 1)
            self.assertNotIn("alice", res_pii.stderr)

            # Corrupt/edge-case group, passwd, and broker.json leave broker.json byte-identical.
            bad_content_cases: list[tuple[str, dict[str, str | bytes]]] = [
                ("malformed-group-line", {"group": "broken_line\n"}),
                ("missing-group", {"group": "root:x:0:\n"}),
                ("duplicate-group", {"group": VALID_GROUP + "wcos-users:x:992:\n"}),
                ("non-numeric-gid", {"group": VALID_GROUP.replace("991", "abc")}),
                ("zero-gid", {"group": VALID_GROUP.replace("991", "0")}),
                ("invalid-gid-minus1", {"group": VALID_GROUP.replace("991", "4294967295")}),
                ("overflow-gid", {"group": VALID_GROUP.replace("991", "99999999999")}),
                ("shared-gid", {"group": VALID_GROUP + "other:x:991:\n"}),
                ("shared-gid-leading-zero", {"group": VALID_GROUP + "other:x:0991:\n"}),
                ("app-member", {"group": VALID_GROUP.replace("wcos-user", "wcos-user,wcos-app")}),
                ("app-primary-gid", {"passwd": VALID_PASSWD.replace("1001:1001", "1001:991")}),
                ("app-primary-gid-leading-zero", {"passwd": VALID_PASSWD.replace("1001:1001", "1001:0991")}),
                ("malformed-app-passwd", {"passwd": "root:x:0:0::/root:/bin/sh\nwcos-app:x\n"}),
                ("invalid-utf8-group", {"group": b"\xff\xfe\xfd"}),
                ("invalid-utf8-passwd", {"passwd": b"\xff\xfe\xfd"}),
                ("truncated-broker-json", {"broker": '{"status_gids": ['}),
                ("invalid-utf8-broker", {"broker": b"\xff\xfe\xfd"}),
                ("duplicate-key-broker", {"broker": '{"status_gids": [1], "status_gids": [2]}'}),
                ("nan-broker", {"broker": '{"status_gids": [NaN]}'}),
                ("inf-broker", {"broker": '{"status_gids": [Infinity]}'}),
                ("non-object-broker", {"broker": "[1, 2, 3]"}),
            ]
            for name, kwargs in bad_content_cases:
                with self.subTest(case=name):
                    rdir, brk = _make_rootfs(td / f"case_{name}", **kwargs)
                    before = brk.read_bytes()
                    res = _run_py(SET_STATUS_GIDS, [str(rdir)])
                    self.assertEqual(res.returncode, 1, f"{name}: stdout={res.stdout!r} stderr={res.stderr!r}")
                    self.assertEqual(brk.read_bytes(), before, f"{name} mutated broker.json")

            # Symlinked broker.json, symlinked etc/group, unreadable group, read-only sec dir, FIFO group.
            r_sym_brk, brk_real = _make_rootfs(td / "sym_brk")
            target_brk = td / "outside_broker.json"
            target_brk.write_text(VALID_BROKER, encoding="utf-8")
            brk_real.unlink()
            brk_real.symlink_to(target_brk)
            self.assertEqual(_run_py(SET_STATUS_GIDS, [str(r_sym_brk)]).returncode, 1)
            self.assertEqual(target_brk.read_text(encoding="utf-8"), VALID_BROKER)

            r_sym_grp, brk_sg = _make_rootfs(td / "sym_grp")
            ext_grp = td / "ext_group"
            ext_grp.write_text(VALID_GROUP, encoding="utf-8")
            (r_sym_grp / "etc" / "group").unlink()
            (r_sym_grp / "etc" / "group").symlink_to(ext_grp)
            self.assertEqual(_run_py(SET_STATUS_GIDS, [str(r_sym_grp)]).returncode, 1)
            self.assertEqual(brk_sg.read_text(encoding="utf-8"), VALID_BROKER)

            r_unr, brk_unr = _make_rootfs(td / "unreadable_grp")
            unr_grp = r_unr / "etc" / "group"
            os.chmod(unr_grp, 0o000)
            self.addCleanup(lambda f=unr_grp: os.chmod(f, 0o600) if f.exists() else None)
            self.assertEqual(_run_py(SET_STATUS_GIDS, [str(r_unr)]).returncode, 1)
            self.assertEqual(brk_unr.read_text(encoding="utf-8"), VALID_BROKER)

            r_rodir, brk_rodir = _make_rootfs(td / "ro_sec_dir")
            os.chmod(brk_rodir.parent, 0o555)
            self.addCleanup(lambda d=brk_rodir.parent: os.chmod(d, 0o700) if d.exists() else None)
            try:
                self.assertEqual(_run_py(SET_STATUS_GIDS, [str(r_rodir)]).returncode, 1)
                self.assertEqual(brk_rodir.read_text(encoding="utf-8"), VALID_BROKER)
            finally:
                os.chmod(brk_rodir.parent, 0o700)

            r_fifo, brk_fifo = _make_rootfs(td / "fifo_grp")
            (r_fifo / "etc" / "group").unlink()
            os.mkfifo(r_fifo / "etc" / "group")
            self.assertEqual(_run_py(SET_STATUS_GIDS, [str(r_fifo)]).returncode, 1)
            self.assertEqual(brk_fifo.read_text(encoding="utf-8"), VALID_BROKER)

    def test_stall_watch_fail_closed_negative_and_edge_cases(self) -> None:
        # Wrong CLI arity -> exit 2.
        for bad_args in ([], ["a", "b", "10", "0"], ["a", "b", "10", "0", "o", "extra"]):
            with self.subTest(arity=len(bad_args)):
                self.assertEqual(_run_py(STALL_WATCH, bad_args).returncode, 2)

        with tempfile.TemporaryDirectory(prefix="wcos-sw-neg-") as td_s:
            td = Path(td_s)
            sock_p = td / "hmp.sock"
            log_p = td / "serial.log"
            log_p.write_text("boot\n", encoding="utf-8")
            out_p = td / "stall.out"

            # Clean MAX=0 baseline exits 0 without creating output.
            ok = _run_py(STALL_WATCH, [str(sock_p), str(log_p), "15", "0", str(out_p)])
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertFalse(out_p.exists())

            sentinel = td / "sentinel.out"
            sentinel_text = "SENTINEL-STALL-WATCH\n"
            sentinel.write_text(sentinel_text, encoding="utf-8")

            # Bad thresholds fail closed with exit 2 and leave sentinel untouched.
            for secs_s, mx_s in (
                ("0", "0"),
                ("-1", "0"),
                ("abc", "0"),
                ("1.5", "0"),
                ("NaN", "0"),
                ("", "0"),
                ("10", "-1"),
                ("10", "abc"),
                ("10", "1.5"),
                ("10", "NaN"),
                ("10", ""),
            ):
                with self.subTest(secs=secs_s, mx=mx_s):
                    res = _run_py(STALL_WATCH, [str(sock_p), str(log_p), secs_s, mx_s, str(sentinel)])
                    self.assertEqual(res.returncode, 2)
                    self.assertEqual(sentinel.read_text(encoding="utf-8"), sentinel_text)

            # Unsafe paths fail closed immediately even with MAX=0.
            sym_file = td / "sym.file"
            sym_file.symlink_to(log_p)
            real_dir = td / "real_dir"
            real_dir.mkdir()
            sym_dir = td / "sym_dir"
            sym_dir.symlink_to(real_dir)
            fifo_p = td / "pipe.fifo"
            os.mkfifo(fifo_p)
            ro_file = td / "ro.out"
            ro_file.write_text("RO\n", encoding="utf-8")
            os.chmod(ro_file, 0o444)
            ro_dir = td / "ro_dir"
            ro_dir.mkdir()
            os.chmod(ro_dir, 0o555)
            self.addCleanup(lambda d=ro_dir: os.chmod(d, 0o700) if d.exists() else None)
            self.addCleanup(lambda f=ro_file: os.chmod(f, 0o600) if f.exists() else None)

            bad_path_cases = [
                ("empty-sock", ["", str(log_p), "10", "0", str(sentinel)]),
                ("traversal-sock", [str(td / ".." / "hmp.sock"), str(log_p), "10", "0", str(sentinel)]),
                ("symlink-sock", [str(sym_file), str(log_p), "10", "0", str(sentinel)]),
                ("proc-sock", ["/proc/version", str(log_p), "10", "0", str(sentinel)]),
                ("reg-file-sock", [str(log_p), str(log_p), "10", "0", str(sentinel)]),
                ("dir-sock", [str(real_dir), str(log_p), "10", "0", str(sentinel)]),
                ("fifo-sock", [str(fifo_p), str(log_p), "10", "0", str(sentinel)]),
                ("empty-log", [str(sock_p), "", "10", "0", str(sentinel)]),
                ("traversal-log", [str(sock_p), str(td / ".." / "serial.log"), "10", "0", str(sentinel)]),
                ("symlink-log", [str(sock_p), str(sym_file), "10", "0", str(sentinel)]),
                ("proc-log", [str(sock_p), "/proc/version", "10", "0", str(sentinel)]),
                ("dir-log", [str(sock_p), str(real_dir), "10", "0", str(sentinel)]),
                ("fifo-log", [str(sock_p), str(fifo_p), "10", "0", str(sentinel)]),
                ("empty-out", [str(sock_p), str(log_p), "10", "0", ""]),
                ("ctrl-out", [str(sock_p), str(log_p), "10", "0", str(td / "bad\nout")]),
                ("traversal-out", [str(sock_p), str(log_p), "10", "0", str(td / ".." / "out")]),
                ("symlink-out", [str(sock_p), str(log_p), "10", "0", str(sym_file)]),
                ("symlink-parent-out", [str(sock_p), str(log_p), "10", "0", str(sym_dir / "out")]),
                ("proc-out", [str(sock_p), str(log_p), "10", "0", "/proc/version"]),
                ("dev-out", [str(sock_p), str(log_p), "10", "0", "/dev/null"]),
                ("sys-out", [str(sock_p), str(log_p), "10", "0", "/sys/kernel"]),
                ("dir-out", [str(sock_p), str(log_p), "10", "0", str(real_dir)]),
                ("fifo-out", [str(sock_p), str(log_p), "10", "0", str(fifo_p)]),
                ("ro-file-out", [str(sock_p), str(log_p), "10", "0", str(ro_file)]),
                ("ro-dir-out", [str(sock_p), str(log_p), "10", "0", str(ro_dir / "out")]),
            ]
            for name, argv in bad_path_cases:
                with self.subTest(case=name):
                    res = _run_py(STALL_WATCH, argv)
                    self.assertEqual(res.returncode, 2, f"{name}: stderr={res.stderr!r}")
            self.assertEqual(sentinel.read_text(encoding="utf-8"), sentinel_text)
            self.assertEqual(ro_file.read_text(encoding="utf-8"), "RO\n")

            # PII scrubbing on stderr.
            fake_user_out = "/home/" + "alice/../escape.out"
            res_pii = _run_py(STALL_WATCH, [str(sock_p), str(log_p), "10", "0", fake_user_out])
            self.assertEqual(res_pii.returncode, 2)
            self.assertNotIn("alice", res_pii.stderr)

            # Direct unit checks on helper guards.
            sw = _load_module("wcos_stall_watch_neg_mod", STALL_WATCH)
            with self.assertRaises(ValueError):
                sw.hmp(str(log_p), ["info status"])
            with self.assertRaises(ValueError):
                sw.hmp(str(sym_file), ["info status"])
            with self.assertRaises(ValueError):
                sw.hmp("/proc/version", ["info status"])

            fresh_out = td / "fresh_stall.out"
            sw._append_safe_text(str(fresh_out), "entry\n")
            self.assertEqual(stat.S_IMODE(os.lstat(fresh_out).st_mode), 0o600)
            self.assertEqual(fresh_out.read_text(encoding="utf-8"), "entry\n")


if __name__ == "__main__":
    unittest.main()
