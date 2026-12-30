#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract: local PE scan service for runtime DLL loads (pe_scan_service.py / pe_scan_client.py).

AF_UNIX only, inside a 0700 runtime dir; the file travels as a descriptor (SCM_RIGHTS); the
verdict is the gate's JSON plus ``cache_hit``; the cache is keyed by device/inode and validated
by size, mtime, ctime and SHA-256; the client fails closed on every service problem.
Fixtures are PE32+ images built at test time; EICAR is assembled in memory.
"""
from __future__ import annotations

import ast
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
PROTO = HERE.parent
ROOT = PROTO.parents[1]
SERVICE = PROTO / "pe_scan_service.py"
CLIENT = PROTO / "pe_scan_client.py"
sys.path[:0] = [str(PROTO), str(HERE)]
import archive_fixtures as fx  # noqa: E402
import pe_scan_service as svc  # noqa: E402
from test_pe_prerun_gate_imports_contract import build_pe  # noqa: E402


class _FakeService:
    """A misbehaving service on a real AF_UNIX socket: replies with ``payload`` (or never)."""

    def __init__(self, path: str, payload: bytes | None) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(path)
        self.sock.listen(4)
        self.payload = payload
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self) -> None:
        self.sock.settimeout(0.2)
        while not self.stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except (TimeoutError, OSError):
                continue
            with conn:
                try:
                    _data, fds, _f, _a = socket.recv_fds(conn, 65536, 2)
                    for fd in fds:
                        os.close(fd)
                    if self.payload is None:
                        self.stop.wait(5)
                    else:
                        conn.sendall(self.payload)
                except OSError:
                    pass

    def close(self) -> None:
        self.stop.set()
        self.thread.join(5)
        self.sock.close()


def frame(obj) -> bytes:
    body = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
    return struct.pack(">I", len(body)) + body


class PeScanServiceContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = Path(tempfile.mkdtemp(prefix="wcos-pe-svc-test-"))
        cls.private_tmp = cls.tmp / "tmpdir"
        cls.private_tmp.mkdir()
        cls.runtime = cls.tmp / "run"
        cls.env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        cls.env.update({"HOME": "/nonexistent", "TMPDIR": str(cls.private_tmp), "PYTHONDONTWRITEBYTECODE": "1"})
        cls.proc = subprocess.Popen([sys.executable, "-B", str(SERVICE), "serve", "--runtime-dir", str(cls.runtime)],
                                    env=cls.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        line = cls.proc.stdout.readline()
        if not line:
            cls.proc.kill()
            raise RuntimeError("service did not start: " + cls.proc.stderr.read())
        cls.ready = json.loads(line)
        cls.sock = str(cls.runtime / svc.SOCKET_NAME)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.proc.terminate()
        try:
            cls.proc.wait(10)
        except subprocess.TimeoutExpired:
            cls.proc.kill()
            cls.proc.wait(5)
        cls.proc.stdout.close()
        cls.proc.stderr.close()
        shutil.rmtree(cls.tmp, True)

    def put(self, name: str, data: bytes) -> Path:
        p = self.tmp / name
        p.write_bytes(data)
        return p

    def ask(self, path: Path) -> dict:
        doc = svc.check_path(str(path), self.sock, timeout=60)
        self.assertEqual(doc["schema"], "wcos-pe-prerun-gate-v1")
        self.assertIs(doc["network_io"], False)
        self.assertIsInstance(doc["cache_hit"], bool)
        return doc

    def test_service_is_unix_only_in_a_private_dir(self) -> None:
        self.assertEqual(self.ready, {"ready": True, "socket": "pe-scan.sock", "network_io": False})
        self.assertEqual(os.stat(self.runtime).st_mode & 0o777, 0o700)
        st = os.lstat(self.sock)
        self.assertTrue(stat_is_sock(st.st_mode))
        self.assertEqual(st.st_mode & 0o077, 0)
        tree = ast.parse(SERVICE.read_text(encoding="utf-8"))
        fams = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute) and n.attr.startswith("AF_")}
        self.assertEqual(fams, {"AF_UNIX"})
        mods = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        self.assertFalse(mods & {"http", "urllib", "ssl", "requests"})
        self.assertNotIn("bind(", CLIENT.read_text(encoding="utf-8"))

    def test_clean_dll_allowed_then_cache_hit(self) -> None:
        dll = self.put("clean_a.dll", build_pe(dll=True, payload=b"\xc3clean a"))
        first, second = self.ask(dll), self.ask(dll)
        self.assertEqual((first["decision"], first["reason"], first["cache_hit"]), ("allow", "clean", False))
        self.assertEqual((second["decision"], second["cache_hit"]), ("allow", True))
        self.assertEqual(first["sha256"], second["sha256"])
        res = subprocess.run([sys.executable, "-B", str(CLIENT), "--socket", self.sock, str(dll)], env=self.env,
                             capture_output=True, text=True, timeout=60)
        self.assertEqual((res.returncode, json.loads(res.stdout)["cache_hit"]), (0, True))

    def test_eicar_dll_blocked(self) -> None:
        dll = self.put("bad.dll", build_pe(dll=True, payload=b"\xc3" + fx.eicar()))
        doc = self.ask(dll)
        self.assertEqual((doc["decision"], doc["reason"]), ("block", "malicious"))
        self.assertIn("WCOS_EICAR_Test_File", doc["detections"])
        res = subprocess.run([sys.executable, "-B", str(CLIENT), "--socket", self.sock, str(dll)], env=self.env,
                             capture_output=True, text=True, timeout=60)
        self.assertEqual(res.returncode, 1)

    def test_file_swapped_after_first_scan_is_rescanned(self) -> None:
        clean = build_pe(dll=True, payload=b"\xc3" + b"Z" * 68)
        evil = build_pe(dll=True, payload=b"\xc3" + fx.eicar())
        self.assertEqual(len(clean), len(evil))
        dll = self.put("swap.dll", clean)
        st = os.stat(dll)
        self.assertEqual(self.ask(dll)["decision"], "allow")
        with open(dll, "r+b") as f:  # same inode, same size, same mtime restored
            f.write(evil)
        os.utime(dll, ns=(st.st_atime_ns, st.st_mtime_ns))
        doc = self.ask(dll)
        self.assertEqual((doc["reason"], doc["cache_hit"]), ("malicious", False))
        repl = self.put("swap.tmp", clean)  # new inode renamed over the path
        os.replace(repl, dll)
        doc = self.ask(dll)
        self.assertEqual((doc["reason"], doc["cache_hit"]), ("clean", False))
        # an open fd keeps pointing at the file that was checked, not at what the path names later
        fd = os.open(dll, os.O_RDONLY)
        try:
            os.replace(self.put("swap2.tmp", evil), dll)
            self.assertEqual(svc.check_fd(fd, self.sock)["reason"], "clean")
        finally:
            os.close(fd)
        self.assertEqual(self.ask(dll)["reason"], "malicious")

    def test_non_regular_fds_and_non_pe_block(self) -> None:
        r, w = os.pipe()
        try:
            self.assertEqual(svc.check_fd(r, self.sock)["reason"], "not_regular_file")
        finally:
            os.close(r)
            os.close(w)
        self.assertEqual(self.ask(self.put("text.dll", b"not a pe\n"))["reason"], "not_pe")
        link = self.tmp / "link.dll"
        link.symlink_to(self.put("real.dll", build_pe(dll=True)))
        self.assertEqual(svc.check_path(str(link), self.sock)["reason"], "symlink")

    def test_service_not_running_blocks(self) -> None:
        doc = svc.check_path(str(self.put("x.dll", build_pe(dll=True))), str(self.tmp / "nope.sock"))
        self.assertEqual((doc["decision"], doc["reason"]), ("block", "service_unavailable"))
        stale = self.tmp / "stale.sock"
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(str(stale))
        s.close()  # socket file exists, nobody listening
        self.assertEqual(svc.check_path(str(self.tmp / "x.dll"), str(stale))["reason"], "service_unavailable")
        res = subprocess.run([sys.executable, "-B", str(CLIENT), "--socket", str(stale), str(self.tmp / "x.dll")],
                             env=self.env, capture_output=True, text=True, timeout=60)
        self.assertEqual(res.returncode, 2)

    def test_timeout_blocks(self) -> None:
        path = str(self.tmp / "silent.sock")
        fake = _FakeService(path, None)
        try:
            t0 = time.monotonic()
            doc = svc.check_path(str(self.put("t.dll", build_pe(dll=True))), path, timeout=1)
            self.assertLess(time.monotonic() - t0, 4)
        finally:
            fake.close()
        self.assertEqual((doc["decision"], doc["reason"]), ("block", "service_timeout"))

    def test_malformed_replies_block(self) -> None:
        good = dict(svc.gate._verdict("allow", "clean", sha256="a" * 64, size=1024), cache_hit=False)
        bad_replies = {
            "garbage": b"\xff\xfe garbage",
            "not-json": frame(b"{not json"),
            "short-frame": struct.pack(">I", 500) + b"{}",
            "wrong-schema": frame(dict(good, schema="other")),
            "allow-not-clean": frame(dict(good, reason="malicious")),
            "allow-with-detection": frame(dict(good, detections=["X"])),
            "allow-no-sha": frame(dict(good, sha256=None)),
            "float-field": frame(dict(good, size=1024.0)),
            "bool-count": frame(dict(good, dlls_scanned=True)),
            "network-true": frame(dict(good, network_io=True)),
            "missing-cache-flag": frame({k: v for k, v in good.items() if k != "cache_hit"}),
            "array": frame(b"[]"),
            "empty": b"",
        }
        dll = str(self.put("m.dll", build_pe(dll=True)))
        for name, payload in bad_replies.items():
            with self.subTest(name):
                path = str(self.tmp / f"fake-{name}.sock")
                fake = _FakeService(path, payload)
                try:
                    doc = svc.check_path(dll, path, timeout=3)
                finally:
                    fake.close()
                self.assertEqual(doc["decision"], "block")
                self.assertIn(doc["reason"], ("bad_reply", "service_timeout"))
        # the well-formed reply from the same fake is accepted, so the checks above are meaningful
        path = str(self.tmp / "fake-good.sock")
        fake = _FakeService(path, frame(good))
        try:
            self.assertEqual(svc.check_path(dll, path, timeout=3)["decision"], "allow")
        finally:
            fake.close()

    def test_unsafe_runtime_dirs_refused(self) -> None:
        loose = self.tmp / "loose"
        loose.mkdir(mode=0o755)
        os.chmod(loose, 0o755)
        target = self.tmp / "target"
        target.mkdir(mode=0o700)
        link = self.tmp / "linkdir"
        link.symlink_to(target)
        for d in (loose, link):
            with self.subTest(str(d.name)):
                res = subprocess.run([sys.executable, "-B", str(SERVICE), "serve", "--runtime-dir", str(d)],
                                     env=self.env, capture_output=True, text=True, timeout=30)
                self.assertEqual(res.returncode, 2)
                self.assertFalse((d / svc.SOCKET_NAME).exists())
        res = subprocess.run([sys.executable, "-B", str(SERVICE), "serve", "--runtime-dir", str(self.runtime)],
                             env=self.env, capture_output=True, text=True, timeout=30)
        self.assertEqual(res.returncode, 2, "a second service must not steal a live socket")
        self.assertIn("already listening", res.stderr)

    def test_interface_note_runtime_loads(self) -> None:
        note = (ROOT / "docs/security/PE_PRERUN_GATE.md").read_text(encoding="utf-8")
        for needle in ("## Runtime loads", "pe_scan_service.py serve --runtime-dir", "check_fd(",
                       "`service_unavailable`", "`service_timeout`", "`bad_reply`", "`service_untrusted`",
                       "`cache_hit`", "SCM_RIGHTS"):
            self.assertIn(needle, note)
        self.assertNotIn(fx.eicar(), Path(__file__).read_bytes())


def stat_is_sock(mode: int) -> bool:
    import stat
    return stat.S_ISSOCK(mode)


if __name__ == "__main__":
    unittest.main()
