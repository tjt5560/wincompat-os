#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative & edge-case contract test for:
- security/scanner-proto/amsi_stub.py
- security/scanner-proto/event_consumer.py
- security/scanner-proto/guest_session.py

Runs cleanly with HOME=/nonexistent and PYTHONPATH unset, using only temporary
directories, zero network I/O, and zero host-state mutation.
"""
from __future__ import annotations

import ast
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SCANNER_DIR = TESTS_DIR.parent
REPO_ROOT = SCANNER_DIR.parent.parent

if str(SCANNER_DIR) not in sys.path:
    sys.path.insert(0, str(SCANNER_DIR))

import amsi_stub as amsi  # noqa: E402
import event_consumer as ec  # noqa: E402
import guest_session as gs  # noqa: E402

AMSI_STUB_PY = SCANNER_DIR / "amsi_stub.py"
EVENT_CONSUMER_PY = SCANNER_DIR / "event_consumer.py"
GUEST_SESSION_PY = SCANNER_DIR / "guest_session.py"

FORBIDDEN_NET_MODULES = frozenset(
    {
        "urllib",
        "http",
        "socket",
        "ssl",
        "ftplib",
        "smtplib",
        "requests",
        "httpx",
        "aiohttp",
        "xmlrpc",
        "paramiko",
        "websocket",
        "websockets",
    }
)


def _clean_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["HOME"] = "/nonexistent"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _run_cli(script: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        capture_output=True,
        text=True,
        env=_clean_env(),
        timeout=30,
        check=False,
    )


def _imported_roots(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])
    return roots


class TestAmsiStubEventConsumerAndGuestSessionFailClosedNegativeContract(unittest.TestCase):
    def test_spdx_zero_network_imports_and_json_rs_parity(self) -> None:
        for p in (AMSI_STUB_PY, EVENT_CONSUMER_PY, GUEST_SESSION_PY, Path(__file__).resolve()):
            head = "\n".join(p.read_text(encoding="utf-8").splitlines()[:4])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 SPDX in {p.name}")

        for mod_path in (AMSI_STUB_PY, EVENT_CONSUMER_PY, GUEST_SESSION_PY):
            found = _imported_roots(mod_path) & FORBIDDEN_NET_MODULES
            self.assertEqual(found, set(), f"unexpected network imports in {mod_path.name}: {found}")

        sec_json = (REPO_ROOT / "security" / "rust-verifier" / "src" / "json.rs").read_bytes()
        sh_json = (REPO_ROOT / "shell" / "native" / "src" / "json.rs").read_bytes()
        self.assertEqual(sec_json, sh_json, "security and shell json.rs diverged")

        for runtime_name in ("wcos_dbus.py", "engine_worker.py"):
            rt_imports = _imported_roots(SCANNER_DIR / runtime_name)
            self.assertNotIn("guest_session", rt_imports)
            self.assertNotIn("event_consumer", rt_imports)

    def test_amsi_stub_fail_closed_negative_and_redaction_contract(self) -> None:
        # Constructor rejects bool, zero, negative, and > hard ceiling.
        for bad_max in (True, False, 0, -1, amsi.MAX_CONFIGURABLE_BUFFER_BYTES + 1, "4096"):
            with self.assertRaises(ValueError):
                amsi.AmsiBrokerStub(max_buffer_bytes=bad_max)  # type: ignore[arg-type]

        # None scan_fn fails closed and marks degraded.
        stub_none = amsi.AmsiBrokerStub(scan_fn=None)
        v = stub_none.scan_buffer(b"hello", "app")
        self.assertFalse(v.allowed)
        self.assertTrue(amsi.amsi_result_is_blocked(v.amsi_result))
        self.assertEqual(v.reason_code, "engine_unavailable")
        self.assertTrue(v.degraded)

        # Engine timeout / crash exceptions fail closed.
        def _raise_timeout(_fd: int, _label: str) -> dict:
            raise TimeoutError("timed out")

        v_to = amsi.AmsiBrokerStub(scan_fn=_raise_timeout).scan_buffer(b"abc", "app")
        self.assertFalse(v_to.allowed)
        self.assertEqual(v_to.reason_code, "engine_timeout")

        def _raise_crash(_fd: int, _label: str) -> dict:
            raise RuntimeError("worker crashed")

        v_cr = amsi.AmsiBrokerStub(scan_fn=_raise_crash).scan_buffer(b"abc", "app")
        self.assertFalse(v_cr.allowed)
        self.assertEqual(v_cr.reason_code, "engine_unavailable")

        # Malformed / contradictory / skipped / unknown engine replies all fail closed.
        bad_replies: list[object] = [
            None,
            ["clean"],
            {"verdict": 123},
            {"verdict": "clean", "detections": "not-a-list"},
            {"verdict": "clean", "detections": ["x"] * (amsi.MAX_AMSI_DETECTIONS + 1)},
            {"verdict": "malicious", "detections": [""]},
            {"verdict": "malicious", "detections": [{"name": "rule", "engine": 42}]},
            {"verdict": "clean", "detections": ["unexpected-hit"]},
            {"verdict": "skipped", "detections": []},
            {"verdict": "error", "detections": []},
            {"verdict": "maybe", "detections": []},
        ]
        for rep in bad_replies:
            stub = amsi.AmsiBrokerStub(scan_fn=lambda _fd, _lbl, r=rep: r)  # type: ignore[misc,return-value]
            vr = stub.scan_buffer(b"payload", "app")
            self.assertFalse(vr.allowed, f"reply {rep!r} must fail closed")
            self.assertTrue(amsi.amsi_result_is_blocked(vr.amsi_result))

        # Invalid buffer types and oversized buffers fail closed without degrading healthy stub.
        healthy = amsi.AmsiBrokerStub(
            scan_fn=lambda _fd, _lbl: {"verdict": "clean", "detections": [], "sha256": "0" * 64},
            max_buffer_bytes=16,
        )
        for bad_buf in ("not-bytes", 12345, None, [1, 2]):
            vb = healthy.scan_buffer(bad_buf, "app")  # type: ignore[arg-type]
            self.assertFalse(vb.allowed)
            self.assertEqual(vb.reason_code, "invalid_buffer_type")
            self.assertFalse(healthy.degraded)
        v_big = healthy.scan_buffer(b"x" * 17, "app")
        self.assertFalse(v_big.allowed)
        self.assertEqual(v_big.reason_code, "buffer_too_large")

        # scan_memfd negative checks: bool/negative/closed fd, pipe, dir, oversized, O_WRONLY.
        for bad_fd in (True, False, -1, 999999):
            vf = healthy.scan_memfd(bad_fd, "app")  # type: ignore[arg-type]
            self.assertFalse(vf.allowed)
            self.assertEqual(vf.reason_code, "invalid_fd")

        r_pipe, w_pipe = os.pipe()
        try:
            vp = healthy.scan_memfd(r_pipe, "app")
            self.assertFalse(vp.allowed)
            self.assertEqual(vp.reason_code, "not_regular_file")
        finally:
            os.close(r_pipe)
            os.close(w_pipe)

        with tempfile.TemporaryDirectory(prefix="wcos-amsi-neg-") as td:
            root = Path(td)
            dir_fd = os.open(str(root), os.O_RDONLY)
            try:
                vd = healthy.scan_memfd(dir_fd, "app")
                self.assertFalse(vd.allowed)
                self.assertEqual(vd.reason_code, "not_regular_file")
            finally:
                os.close(dir_fd)

            big_f = root / "big.bin"
            big_f.write_bytes(b"A" * 32)
            bfd = os.open(str(big_f), os.O_RDONLY)
            try:
                vbf = healthy.scan_memfd(bfd, "app")
                self.assertFalse(vbf.allowed)
                self.assertEqual(vbf.reason_code, "buffer_too_large")
            finally:
                os.close(bfd)

            wo_f = root / "wo.bin"
            wfd = os.open(str(wo_f), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                vwo = healthy.scan_memfd(wfd, "app")
                self.assertFalse(vwo.allowed)
                self.assertEqual(vwo.reason_code, "invalid_fd")
            finally:
                os.close(wfd)

        # Label sanitization scrubs POSIX & Windows user paths and strips control characters.
        fake_user = "dana" + "amsi"
        win_label = "C:\\" + "Users\\" + fake_user + "\\script.ps1\x00\x07"
        posix_label = "/home/" + fake_user + "/bin/app\n\r"
        v_clean = healthy.scan_buffer(b"clean", posix_label, content_name=win_label)
        self.assertTrue(v_clean.allowed)
        self.assertEqual(v_clean.amsi_result, amsi.AMSI_RESULT_CLEAN)
        self.assertNotIn(fake_user, v_clean.app_name)
        self.assertNotIn(fake_user, v_clean.content_name)
        self.assertNotIn("\x00", v_clean.content_name)
        self.assertNotIn("\n", v_clean.app_name)

        # Malicious verdict maps to AMSI_RESULT_DETECTED and allowed=False.
        mal_stub = amsi.AmsiBrokerStub(
            scan_fn=lambda _fd, _lbl: {
                "verdict": "malicious",
                "detections": [{"engine": "yara", "name": "TestRule"}],
                "sha256": "a" * 64,
            }
        )
        v_mal = mal_stub.scan_buffer(b"bad", "app")
        self.assertFalse(v_mal.allowed)
        self.assertTrue(amsi.amsi_result_is_malware(v_mal.amsi_result))
        self.assertEqual(v_mal.detections, ("yara:TestRule",))

    def test_event_consumer_fail_closed_negative_and_stream_contract(self) -> None:
        # WineProcessMap bounds and LRU eviction.
        for bad_max in (True, 0, -5, 65537):
            with self.assertRaises(ValueError):
                ec.WineProcessMap(max_entries=bad_max)  # type: ignore[arg-type]
        wmap = ec.WineProcessMap(max_entries=2)
        with self.assertRaises(ValueError):
            wmap.put(ec.WineProcessInfo(pid=0, wineserver_pid=10, prefix="/p", pe_path="a.exe"))
        with self.assertRaises(ValueError):
            wmap.put(ec.WineProcessInfo(pid=True, wineserver_pid=10, prefix="/p", pe_path="a.exe"))  # type: ignore[arg-type]
        for pid in (101, 102, 103):
            wmap.put(ec.WineProcessInfo(pid=pid, wineserver_pid=10, prefix="/p", pe_path=f"app{pid}.exe"))
        self.assertEqual(len(wmap), 2)
        self.assertEqual(wmap.evictions, 1)

        # Malformed, truncated, invalid UTF-8, duplicate-key, NaN, Infinity, oversized, and schema-invalid lines fail closed.
        bad_lines = [
            b'{"schema":"wcos.security.event.v1"',  # truncated
            b"\xff\xfe\xfd",  # invalid UTF-8
            b'{"schema":"wcos.security.event.v1","schema":"dup","source":"bpf_lsm","kind":"exec","ts":1,"pid":10}',
            b'{"schema":"wcos.security.event.v1","source":"bpf_lsm","kind":"exec","ts":NaN,"pid":10}',
            b'{"schema":"wcos.security.event.v1","source":"bpf_lsm","kind":"exec","ts":Infinity,"pid":10}',
            b"[]",
            b'{"schema":"wrong","source":"bpf_lsm","kind":"exec","ts":1,"pid":10}',
            b'{"schema":"wcos.security.event.v1","source":"net","kind":"exec","ts":1,"pid":10}',
            b'{"schema":"wcos.security.event.v1","source":"bpf_lsm","kind":"bogus","ts":1,"pid":10}',
            b'{"schema":"wcos.security.event.v1","source":"bpf_lsm","kind":"exec","ts":true,"pid":10}',
            b'{"schema":"wcos.security.event.v1","source":"bpf_lsm","kind":"exec","ts":1,"pid":0}',
            b'{"schema":"wcos.security.event.v1","source":"bpf_lsm","kind":"exec","ts":1,"pid":true}',
            b'{"schema":"wcos.security.event.v1","source":"bpf_lsm","kind":"exec","ts":1,"pid":10,"extra":1}',
            b'{"schema":"wcos.security.event.v1","source":"bpf_lsm","kind":"exec","ts":1,"pid":10,"bytes_written":-1}',
            b'{"schema":"wcos.security.event.v1","source":"bpf_lsm","kind":"exec","ts":1,"pid":10,"exe":"bad\\u0007exe"}',
            # Malformed wine attribution objects
            b'{"schema":"wcos.security.event.v1","source":"bpf_lsm","kind":"exec","ts":1,"pid":10,"wine":"bad"}',
            b'{"schema":"wcos.security.event.v1","source":"bpf_lsm","kind":"exec","ts":1,"pid":10,"wine":{"pid":11,"wineserver_pid":5,"prefix":"/p","pe_path":"a.exe"}}',
            b'{"schema":"wcos.security.event.v1","source":"bpf_lsm","kind":"exec","ts":1,"pid":10,"wine":{"pid":10,"wineserver_pid":0,"prefix":"/p","pe_path":"a.exe"}}',
            b'{"schema":"wcos.security.event.v1","source":"bpf_lsm","kind":"exec","ts":1,"pid":10,"wine":{"pid":10,"wineserver_pid":5,"prefix":"","pe_path":"a.exe"}}',
            b'{"schema":"wcos.security.event.v1","source":"bpf_lsm","kind":"exec","ts":1,"pid":10,"wine":{"pid":10,"wineserver_pid":5,"prefix":"/p","pe_path":"a.exe","extra":1}}',
        ]
        for line in bad_lines:
            with self.assertRaises(ValueError, msg=f"expected ValueError for {line!r}"):
                ec.parse_producer_line(line)

        consumer = ec.EventConsumer()
        for bad_max_lb in (True, 0, -1, 1_048_577):
            with self.assertRaises(ValueError):
                consumer.consume_jsonl_stream(io.BytesIO(b""), max_line_bytes=bad_max_lb)  # type: ignore[arg-type]
        for bad_max_l in (True, 0, -1, 10_000_001):
            with self.assertRaises(ValueError):
                consumer.consume_jsonl_stream(io.BytesIO(b""), max_lines=bad_max_l)  # type: ignore[arg-type]

        # Output path fail-closed checks: symlink file, symlink parent, read-only parent, traversal, /proc, /dev.
        with tempfile.TemporaryDirectory(prefix="wcos-ec-neg-") as td:
            root = Path(td)
            sentinel = root / "sentinel.jsonl"
            sentinel.write_text("UNTOUCHED\n", encoding="utf-8")
            sym_out = root / "sym_out.jsonl"
            sym_out.symlink_to(sentinel)
            real_dir = root / "real_dir"
            real_dir.mkdir(mode=0o700)
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)
            ro_dir = root / "ro_dir"
            ro_dir.mkdir(mode=0o500)
            try:
                for bad_out in (
                    str(sym_out),
                    str(sym_dir / "events.jsonl"),
                    str(ro_dir / "events.jsonl"),
                    str(root / ".." / "escape.jsonl"),
                    "/proc/self/fd/1",
                    "/dev/null",
                ):
                    with self.assertRaises((OSError, ValueError), msg=f"events_out_path={bad_out!r} must fail"):
                        consumer.consume_jsonl_stream(io.BytesIO(b""), events_out_path=bad_out)
                    with self.assertRaises((OSError, ValueError), msg=f"alerts_out_path={bad_out!r} must fail"):
                        consumer.consume_jsonl_stream(io.BytesIO(b""), alerts_out_path=bad_out)
                self.assertEqual(sentinel.read_text(encoding="utf-8"), "UNTOUCHED\n")
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            # Mixed stream: malformed lines counted cleanly while valid Wine exec/fork/exit succeed.
            valid_exec = json.dumps(
                {
                    "schema": ec.SCHEMA_V1,
                    "seq": 1,
                    "ts": 1000.0,
                    "source": "bpf_lsm",
                    "kind": "exec",
                    "pid": 500,
                    "ppid": 1,
                    "uid": 1000,
                    "exe": "/usr/bin/wine64",
                    "wine": {"pid": 500, "wineserver_pid": 400, "prefix": "/tmp/pfx", "pe_path": "C:\\app\\tool.exe"},
                }
            ).encode("utf-8")
            valid_fork = json.dumps(
                {
                    "schema": ec.SCHEMA_V1,
                    "seq": 2,
                    "ts": 1001.0,
                    "source": "bpf_lsm",
                    "kind": "fork",
                    "pid": 501,
                    "ppid": 500,
                    "uid": 1000,
                }
            ).encode("utf-8")
            valid_exit = json.dumps(
                {
                    "schema": ec.SCHEMA_V1,
                    "seq": 3,
                    "ts": 1002.0,
                    "source": "bpf_lsm",
                    "kind": "exit",
                    "pid": 501,
                    "uid": 1000,
                }
            ).encode("utf-8")
            stream = io.BytesIO(b"\n".join([bad_lines[0], bad_lines[2], bad_lines[3], valid_exec, valid_fork, valid_exit]) + b"\n")
            ev_out = root / "events.jsonl"
            al_out = root / "alerts.jsonl"
            summary = consumer.consume_jsonl_stream(stream, events_out_path=str(ev_out), alerts_out_path=str(al_out))
            self.assertEqual(summary["malformed_lines"], 3)
            self.assertEqual(summary["records"], 3)
            self.assertEqual(summary["wine_inherited"], 1)
            self.assertEqual(summary["wine_tracked"], 1)
            self.assertEqual(stat.S_IMODE(ev_out.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(al_out.stat().st_mode), 0o600)

    def test_guest_session_fail_closed_negative_and_redaction_contract(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-gs-neg-") as td:
            root = Path(td)
            sessions_root = root / "sessions"
            sessions_root.mkdir(mode=0o700)
            sentinel = root / "sentinel.txt"
            sentinel.write_text("KEEP_SAFE\n", encoding="utf-8")

            # start fails closed on symlink, read-only, file, traversal, virtual, whitespace, control char.
            sym_root = root / "sym_sessions"
            sym_root.symlink_to(sessions_root)
            ro_root = root / "ro_sessions"
            ro_root.mkdir(mode=0o500)
            try:
                for bad_sr in (
                    str(sym_root),
                    str(ro_root),
                    str(sentinel),
                    str(root / ".." / "escape_sessions"),
                    "/proc/self",
                    "/dev/null",
                    "/sys/kernel",
                    "   ",
                    str(root / "bad\x03sessions"),
                ):
                    p_st = _run_cli(GUEST_SESSION_PY, ["start", "--sessions-root", bad_sr])
                    self.assertEqual(p_st.returncode, 2, f"start must refuse --sessions-root={bad_sr!r}")
                self.assertEqual(list(ro_root.iterdir()), [])
                self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP_SAFE\n")
            finally:
                os.chmod(ro_root, 0o700)

            # reset containment checks: never delete sessions_root itself, outside dirs, or symlink targets.
            outside = root / "outside_user_home"
            outside.mkdir(mode=0o700)
            (outside / "important.txt").write_text("DO_NOT_WIPE\n", encoding="utf-8")
            sym_home = sessions_root / "sym_guest"
            sym_home.symlink_to(outside)
            for bad_hd in (
                str(sessions_root),
                str(outside),
                str(sym_home),
                str(sessions_root / ".." / "outside_user_home"),
                "/proc/self",
                "/dev/null",
            ):
                p_rs = _run_cli(GUEST_SESSION_PY, ["reset", bad_hd, "--sessions-root", str(sessions_root)])
                self.assertEqual(p_rs.returncode, 2, f"reset must refuse home_dir={bad_hd!r}")
            self.assertEqual((outside / "important.txt").read_text(encoding="utf-8"), "DO_NOT_WIPE\n")
            sym_home.unlink()

            # validate fails closed (rc=2) on missing, truncated, invalid UTF-8, dup key, NaN, Infinity, oversized, mode 0000, symlink, traversal, virtual.
            prof_file = root / "bad_profile.json"
            for raw_b in (
                b'{"schema":"wcos-guest-session-v1"',
                b"\xff\xfe\xfd",
                b'{"schema":"wcos-guest-session-v1","schema":"dup"}',
                b'{"schema":"wcos-guest-session-v1","schema_version":NaN}',
                b'{"schema":"wcos-guest-session-v1","schema_version":Infinity}',
                b" " * (1024 * 1024 + 64),
            ):
                prof_file.write_bytes(raw_b)
                pv = _run_cli(GUEST_SESSION_PY, ["validate", str(prof_file)])
                self.assertEqual(pv.returncode, 2, f"validate must exit 2 for {raw_b[:32]!r}")

            prof_file.write_text("{}", encoding="utf-8")
            os.chmod(prof_file, 0o000)
            try:
                self.assertEqual(_run_cli(GUEST_SESSION_PY, ["validate", str(prof_file)]).returncode, 2)
            finally:
                os.chmod(prof_file, 0o600)

            sym_prof = root / "sym_profile.json"
            sym_prof.symlink_to(prof_file)
            for bad_vp in (
                str(root / "missing.json"),
                str(sym_prof),
                str(sessions_root),
                str(root / ".." / "bad_profile.json"),
                "/proc/version",
                "/dev/null",
                "/sys/kernel",
                "   ",
                str(root / "bad\x01.json"),
            ):
                self.assertEqual(_run_cli(GUEST_SESSION_PY, ["validate", bad_vp]).returncode, 2)

            # validate fails closed (rc=1, zero uncaught TypeError!) on semantic/privilege violations.
            base_prof = {
                "schema": gs.SCHEMA_ID,
                "schema_version": gs.SCHEMA_VERSION,
                "telemetry_enabled": False,
                "ephemeral_tmpfs": True,
                "privileged": False,
                "groups": ["wcos-guest"],
                "permissions": dict(gs.DEFAULT_GUEST_PERMISSIONS),
            }
            policy_violations = [
                [],
                dict(base_prof, schema="wrong"),
                dict(base_prof, schema_version=True),  # bool must not pass == 1
                dict(base_prof, telemetry_enabled=True),
                dict(base_prof, ephemeral_tmpfs=False),
                dict(base_prof, privileged=True),
                dict(base_prof, groups=[]),
                dict(base_prof, groups=[{}]),  # unhashable dict must not crash set(groups)
                dict(base_prof, groups=[123]),  # non-string group rejected
                dict(base_prof, groups=["wcos-guest", "sudo"]),
                dict(base_prof, groups=["wcos-guest", "docker"]),
                dict(base_prof, permissions=dict(gs.DEFAULT_GUEST_PERMISSIONS, sudo="allow")),
                dict(base_prof, permissions=dict(gs.DEFAULT_GUEST_PERMISSIONS, primary_user_files="allow")),
            ]
            for bad_doc in policy_violations:
                prof_file.write_text(json.dumps(bad_doc), encoding="utf-8")
                pv = _run_cli(GUEST_SESSION_PY, ["validate", str(prof_file)])
                self.assertEqual(pv.returncode, 1, f"expected rc=1 for {bad_doc!r}, stderr={pv.stderr!r}")
                self.assertNotIn("Traceback", pv.stderr)

            # User-path redaction on CLI stderr (POSIX /home, /mnt, and synthetic Windows path).
            fake_user = "erin" + "guest"
            for raw_p in (
                "/home/" + fake_user + "/../sessions",
                "/mnt/" + fake_user + "/../sessions",
                "C:\\" + "Users\\" + fake_user + "\\..\\sessions",
            ):
                p_red = _run_cli(GUEST_SESSION_PY, ["start", "--sessions-root", raw_p])
                self.assertEqual(p_red.returncode, 2)
                self.assertNotIn(fake_user, p_red.stderr, f"unredacted user token in stderr: {p_red.stderr!r}")

            # Clean offline start -> validate -> reset roundtrip.
            p_start = _run_cli(GUEST_SESSION_PY, ["start", "--sessions-root", str(sessions_root)])
            self.assertEqual(p_start.returncode, 0, p_start.stderr)
            prof = json.loads(p_start.stdout)
            self.assertFalse(prof["telemetry_enabled"])
            self.assertFalse(prof["privileged"])
            self.assertTrue(prof["ephemeral_tmpfs"])
            home_dir = Path(prof["home_dir"])
            self.assertEqual(stat.S_IMODE(home_dir.stat().st_mode), 0o700)
            p_json = home_dir / ".wcos-guest-profile.json"
            self.assertEqual(stat.S_IMODE(p_json.stat().st_mode), 0o600)

            p_val_ok = _run_cli(GUEST_SESSION_PY, ["validate", str(p_json)])
            self.assertEqual(p_val_ok.returncode, 0, p_val_ok.stderr)
            self.assertEqual(p_val_ok.stdout.strip(), "OK")

            p_reset_ok = _run_cli(GUEST_SESSION_PY, ["reset", str(home_dir), "--sessions-root", str(sessions_root)])
            self.assertEqual(p_reset_ok.returncode, 0, p_reset_ok.stderr)
            self.assertTrue(json.loads(p_reset_ok.stdout)["zero_residue"])
            self.assertEqual(list(sessions_root.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
