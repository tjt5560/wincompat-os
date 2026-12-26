#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative contract test for quarantine.py and wcos_open_gate.py."""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SCANNER_DIR = REPO_ROOT / "security" / "scanner-proto"
QUARANTINE_PATH = SCANNER_DIR / "quarantine.py"
OPEN_GATE_PATH = SCANNER_DIR / "wcos_open_gate.py"
IPC_PATH = SCANNER_DIR / "ipc.py"
SEC_JSON_RS = REPO_ROOT / "security" / "rust-verifier" / "src" / "json.rs"
SHELL_JSON_RS = REPO_ROOT / "shell" / "native" / "src" / "json.rs"

FORBIDDEN_NET_MODULES = frozenset({
    "urllib",
    "http",
    "ssl",
    "ftplib",
    "smtplib",
    "requests",
    "httpx",
    "aiohttp",
})


def _load_module(name: str, path: Path):
    if str(SCANNER_DIR) not in sys.path:
        sys.path.insert(0, str(SCANNER_DIR))
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


quarantine = _load_module("wcos_quarantine_neg_test", QUARANTINE_PATH)
wcos_open_gate = _load_module("wcos_open_gate_neg_test", OPEN_GATE_PATH)
ipc = _load_module("wcos_ipc_neg_test", IPC_PATH)


def _imported_top_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module.split(".", 1)[0])
    return found


def _clean_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["HOME"] = "/nonexistent"
    return env


def _decode_responses(raw_responses: list[bytes]) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for chunk in raw_responses:
        fd, resp = wcos_open_gate.RESP_STRUCT.unpack(chunk)
        out.append((fd, resp))
    return out


class _MockUnixBroker:
    """Minimal local AF_UNIX server responding with a scripted payload or holding open."""

    def __init__(self, sock_path: str, mode: str, payload: dict | bytes | None = None):
        self.sock_path = sock_path
        self.mode = mode  # "json", "raw", "eof", "hold"
        self.payload = payload
        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._srv.bind(sock_path)
        self._srv.listen(4)
        self._srv.settimeout(0.05)
        self._stop = threading.Event()
        self._held: list[socket.socket] = []
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.settimeout(1.0)
                try:
                    _msg, fds = ipc.recv_msg(conn)
                    for fd in fds:
                        try:
                            os.close(fd)
                        except OSError:
                            pass
                except (OSError, ipc.IpcError):
                    pass
                if self.mode == "hold":
                    self._held.append(conn)
                    continue
                if self.mode == "json" and isinstance(self.payload, dict):
                    ipc.send_msg(conn, self.payload)
                elif self.mode == "raw" and isinstance(self.payload, bytes):
                    conn.sendall(self.payload)
                # mode == "eof": close immediately without sending
                conn.close()
            except OSError:
                try:
                    conn.close()
                except OSError:
                    pass

    def close(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2.0)
        try:
            self._srv.close()
        except OSError:
            pass
        for conn in self._held:
            try:
                conn.close()
            except OSError:
                pass
        self._held.clear()


class QuarantineAndOpenGateFailClosedNegativeContractTest(unittest.TestCase):
    def test_zero_network_calls_spdx_and_json_rs_parity(self) -> None:
        q_text = QUARANTINE_PATH.read_text(encoding="utf-8")
        g_text = OPEN_GATE_PATH.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", q_text[:200])
        self.assertIn("SPDX-License-Identifier:", g_text[:200])

        q_imports = _imported_top_modules(QUARANTINE_PATH)
        self.assertEqual(q_imports & (FORBIDDEN_NET_MODULES | {"socket"}), set())

        g_imports = _imported_top_modules(OPEN_GATE_PATH)
        self.assertEqual(g_imports & FORBIDDEN_NET_MODULES, set())
        # wcos_open_gate.py may only use local AF_UNIX sockets, never IP/DNS networking.
        for forbidden_tok in ("AF_INET", "AF_INET6", "create_connection", "getaddrinfo"):
            self.assertNotIn(forbidden_tok, g_text)

        self.assertEqual(SEC_JSON_RS.read_bytes(), SHELL_JSON_RS.read_bytes())

    def test_quarantine_symlink_traversal_and_tampered_vault_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store = root / "vault"
            src_dir = root / "src"
            src_dir.mkdir()

            sample_data = b"clean-room-quarantine-sample-payload-v1\n"
            sample_sha = hashlib.sha256(sample_data).hexdigest()
            sample = src_dir / "sample.bin"
            sample.write_bytes(sample_data)

            # 1. Symlink source, symlink parent, traversal, forbidden roots, control chars, symlink store.
            sym_src = src_dir / "sym_sample.bin"
            sym_src.symlink_to(sample)
            with self.assertRaises(quarantine.QuarantineError):
                quarantine.quarantine_file(str(sym_src), str(store))
            self.assertTrue(sample.exists())
            self.assertEqual(sample.read_bytes(), sample_data)

            sym_dir = root / "sym_src_dir"
            sym_dir.symlink_to(src_dir)
            with self.assertRaises(quarantine.QuarantineError):
                quarantine.quarantine_file(str(sym_dir / "sample.bin"), str(store))
            self.assertTrue(sample.exists())

            for bad_src in (
                str(src_dir / ".." / "src" / "sample.bin"),
                "/proc/self/cmdline",
                "/sys/kernel/notes",
                "/dev/null",
                str(src_dir / "bad\x00name.bin"),
                str(src_dir / "bad\nname.bin"),
                "   ",
            ):
                with self.assertRaises(quarantine.QuarantineError, msg=f"bad_src={bad_src!r}"):
                    quarantine.quarantine_file(bad_src, str(store))

            real_store = root / "real_vault"
            real_store.mkdir()
            sym_store = root / "sym_vault"
            sym_store.symlink_to(real_store)
            with self.assertRaises(quarantine.QuarantineError):
                quarantine.quarantine_file(str(sample), str(sym_store))
            self.assertTrue(sample.exists())
            self.assertEqual(list(real_store.iterdir()), [])

            with self.assertRaises(quarantine.QuarantineError):
                quarantine.quarantine_file(str(sample), str(root / ".." / "vault"))
            self.assertTrue(sample.exists())

            # Non-regular file (directory) & expect_sha256 mismatch fail closed.
            with self.assertRaises(quarantine.QuarantineError):
                quarantine.quarantine_file(str(src_dir), str(store))
            with self.assertRaises(quarantine.QuarantineError):
                quarantine.quarantine_file(str(sample), str(store), expect_sha256="0" * 64)
            self.assertTrue(sample.exists())
            self.assertEqual(quarantine.list_quarantine(str(store)), [])

            # 2. Quarantine a valid file, then test tampered/corrupted vault metadata & blobs.
            os.chmod(sample, 0o640)
            rec = quarantine.quarantine_file(str(sample), str(store), expect_sha256=sample_sha)
            qid = rec["id"]
            self.assertFalse(sample.exists())
            self.assertEqual(len(quarantine.list_quarantine(str(store))), 1)

            meta_path = store / f"{qid}.json"
            blob_path = store / f"{qid}.qbin"
            orig_meta_bytes = meta_path.read_bytes()
            orig_blob_bytes = blob_path.read_bytes()
            orig_meta = json.loads(orig_meta_bytes.decode("utf-8"))

            restore_dir = root / "restore_out"
            restore_dir.mkdir()
            safe_dest = restore_dir / "restored.bin"

            # Invalid qid formats fail closed.
            for bad_qid in ("../escape", "a/b", "", ".hidden", "bad\x00id"):
                with self.assertRaises(quarantine.QuarantineError, msg=f"bad_qid={bad_qid!r}"):
                    quarantine.restore_file(str(store), bad_qid, dest=str(safe_dest))
                self.assertFalse(safe_dest.exists())

            # Corrupt/tampered metadata cases.
            bad_meta_payloads = [
                b"{truncated json",
                b'{"id": "' + qid.encode() + b'", "id": "' + qid.encode() + b'"}',
                orig_meta_bytes.replace(b'"size": ' + str(len(sample_data)).encode(), b'"size": NaN'),
                json.dumps({**orig_meta, "id": "wrong-id-9999"}).encode("utf-8"),
                json.dumps({**orig_meta, "original_path": str(root / ".." / "escape.bin")}).encode("utf-8"),
                json.dumps({**orig_meta, "original_path": "relative/path.bin"}).encode("utf-8"),
                json.dumps({**orig_meta, "original_path": "/tmp/bad\x00path.bin"}).encode("utf-8"),
                json.dumps({**orig_meta, "sha256": "not-hex"}).encode("utf-8"),
                json.dumps({**orig_meta, "mode": True}).encode("utf-8"),
            ]
            for idx, bad_bytes in enumerate(bad_meta_payloads):
                meta_path.write_bytes(bad_bytes)
                listed = quarantine.list_quarantine(str(store))
                self.assertEqual(len(listed), 1, msg=f"case={idx}")
                self.assertTrue(listed[0].get("corrupt"), msg=f"case={idx}")
                with self.assertRaises(quarantine.QuarantineError, msg=f"case={idx}"):
                    quarantine.restore_file(str(store), qid, dest=str(safe_dest))
                self.assertFalse(safe_dest.exists(), msg=f"case={idx}")

            # Restore valid metadata; tamper .qbin blob (SHA-256 mismatch).
            meta_path.write_bytes(orig_meta_bytes)
            tampered_blob = bytes([orig_blob_bytes[0] ^ 0x01]) + orig_blob_bytes[1:]
            blob_path.write_bytes(tampered_blob)
            with self.assertRaises(quarantine.QuarantineError):
                quarantine.restore_file(str(store), qid, dest=str(safe_dest))
            self.assertFalse(safe_dest.exists())
            self.assertTrue(meta_path.exists())
            self.assertTrue(blob_path.exists())

            # Symlink .qbin inside store fails closed.
            decoy_blob = root / "decoy.qbin"
            decoy_blob.write_bytes(orig_blob_bytes)
            blob_path.unlink()
            blob_path.symlink_to(decoy_blob)
            with self.assertRaises(quarantine.QuarantineError):
                quarantine.restore_file(str(store), qid, dest=str(safe_dest))
            self.assertFalse(safe_dest.exists())

            # Restore genuine blob for restore-target negative checks.
            blob_path.unlink()
            blob_path.write_bytes(orig_blob_bytes)

            # 3. Restore target traversal, symlink final/ancestor, store-internal, no-clobber, system roots.
            victim = root / "victim.txt"
            victim.write_bytes(b"do-not-overwrite")
            sym_dest = restore_dir / "sym_dest.bin"
            sym_dest.symlink_to(victim)
            sym_restore_dir = root / "sym_restore_dir"
            sym_restore_dir.symlink_to(restore_dir)
            existing = restore_dir / "existing.bin"
            existing.write_bytes(b"existing-content")

            for bad_dest, overwrite in (
                (str(restore_dir / ".." / "escaped.bin"), False),
                (str(restore_dir / ".." / "escaped.bin"), True),
                (str(sym_dest), False),
                (str(sym_restore_dir / "nested.bin"), False),
                (str(sym_restore_dir / "nested.bin"), True),
                (str(store / "into_store.bin"), False),
                (str(store / "sub" / "into_store.bin"), True),
                (str(existing), False),
                ("/proc/self/cmdline", True),
                ("/dev/null", True),
                (str(restore_dir / "nul\x00dest.bin"), False),
                ("", False),
            ):
                with self.assertRaises(
                    quarantine.QuarantineError,
                    msg=f"bad_dest={bad_dest!r} overwrite={overwrite}",
                ):
                    quarantine.restore_file(str(store), qid, dest=bad_dest, overwrite=overwrite)
                self.assertTrue(meta_path.exists())
                self.assertTrue(blob_path.exists())

            self.assertEqual(victim.read_bytes(), b"do-not-overwrite")
            self.assertEqual(existing.read_bytes(), b"existing-content")
            self.assertFalse((root / "escaped.bin").exists())

            # 4. Valid restore succeeds, strips special bits (0o777 mask), and removes store entry.
            meta_with_suid = {**orig_meta, "mode": 0o4755}
            meta_path.write_bytes(json.dumps(meta_with_suid).encode("utf-8"))
            restored = quarantine.restore_file(str(store), qid, dest=str(safe_dest))
            self.assertEqual(Path(restored), safe_dest)
            self.assertEqual(safe_dest.read_bytes(), sample_data)
            self.assertEqual(os.stat(safe_dest).st_mode & 0o7000, 0)
            self.assertEqual(quarantine.list_quarantine(str(store)), [])

    def test_open_gate_config_and_blocked_verdicts_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            # 1. GateConfig.parse fail-closed checks.
            bad_configs = [
                b"[]",
                b"{not json",
                b'{"unknown_key": true}',
                b'{"enabled": false, "enabled": true}',
                b'{"deadline_s": NaN}',
                b'{"deadline_s": Infinity}',
                b'{"deadline_s": 0}',
                b'{"deadline_s": -1.5}',
                b'{"cache_entries": -1}',
                b'{"cache_entries": true}',
                b'{"mark_paths": ["relative/path"]}',
                b'{"mark_paths": ["/var/../etc"]}',
                b'{"mark_paths": ["/proc"]}',
                b'{"mark_paths": ["/sys/fs"]}',
                b'{"broker_socket": "/tmp/../escape.sock"}',
                b'{"broker_socket": "/tmp/bad\\u0000.sock"}',
                b'{"pending_file": "/proc/self/pending"}',
                b'{"deny_log": "/tmp/../deny.log"}',
                b" " * ((1 << 20) + 16),
            ]
            for raw in bad_configs:
                with self.assertRaises(ValueError, msg=f"raw={raw[:80]!r}"):
                    wcos_open_gate.GateConfig.parse(raw)

            # GateConfig.load rejects symlink, traversal, /proc, and directories.
            valid_cfg = root / "gate.json"
            valid_cfg.write_text(json.dumps({"enabled": False}), encoding="utf-8")
            sym_cfg = root / "sym_gate.json"
            sym_cfg.symlink_to(valid_cfg)
            for bad_path in (
                str(sym_cfg),
                str(root / ".." / root.name / "gate.json"),
                "/proc/self/cmdline",
                str(root),
            ):
                with self.assertRaises((ValueError, OSError), msg=f"bad_path={bad_path!r}"):
                    wcos_open_gate.GateConfig.load(bad_path)

            # 2. CLI fail-closed checks under HOME=/nonexistent env -u PYTHONPATH.
            env = _clean_env()
            disabled_res = subprocess.run(
                [sys.executable, str(OPEN_GATE_PATH), "run", "--config", str(valid_cfg)],
                capture_output=True,
                text=True,
                env=env,
                timeout=10,
                check=False,
            )
            self.assertEqual(disabled_res.returncode, 0, msg=disabled_res.stderr)
            self.assertIn("disabled", disabled_res.stderr.lower())

            for bad_cli in (
                ["run", "--config", str(root / "missing.json")],
                ["run", "--config", str(sym_cfg)],
                ["run", "--config", str(valid_cfg), "--deadline", "0"],
                ["run", "--config", str(valid_cfg), "--deadline", "-5"],
                ["run", "--config", str(valid_cfg), "--deadline", "nan"],
            ):
                res = subprocess.run(
                    [sys.executable, str(OPEN_GATE_PATH), *bad_cli],
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(res.returncode, 2, msg=f"cli={bad_cli} stderr={res.stderr!r}")

            # 3. Functional OpenGate verdict checks (offline, non-root, AF_UNIX mock broker).
            fake_pid = 42424
            proc_root = root / "proc"
            pid_dir = proc_root / str(fake_pid)
            pid_dir.mkdir(parents=True)
            (pid_dir / "cgroup").write_text("0::/wcos.slice/app.scope\n", encoding="utf-8")

            pe_file = root / "app.exe"
            pe_file.write_bytes(b"MZ" + b"\x00" * 62)

            def run_gate_case(
                *,
                broker_mode: str | None,
                broker_payload: dict | bytes | None = None,
                advance_deadline: bool = False,
            ) -> tuple[list[tuple[int, int]], dict, int]:
                sock_path = str(root / f"broker_{os.urandom(4).hex()}.sock")
                broker = (
                    _MockUnixBroker(sock_path, broker_mode, broker_payload)
                    if broker_mode is not None
                    else None
                )
                r_fd, w_fd = os.pipe()
                os.set_blocking(r_fd, False)
                now = [100.0]
                responses: list[bytes] = []
                cfg = wcos_open_gate.GateConfig(
                    enabled=True,
                    broker_socket=sock_path,
                    deadline_s=0.5,
                    cache_entries=16,
                )
                gate = wcos_open_gate.OpenGate(
                    cfg,
                    r_fd,
                    system_dev=None,
                    clock=lambda: now[0],
                    proc_root=str(proc_root),
                    fs_type_fn=lambda _fd: 0xEF53,  # ext4 (cacheable)
                    lease_fn=lambda _fd: True,
                    write_response_fn=lambda _fan_fd, payload: responses.append(payload),
                )
                try:
                    ev_fd = os.open(str(pe_file), os.O_RDONLY)
                    ev = wcos_open_gate.FanEvent(
                        mask=wcos_open_gate.FAN_OPEN_PERM,
                        fd=ev_fd,
                        pid=fake_pid,
                        pidfd=wcos_open_gate.FAN_NOPIDFD,
                    )
                    gate._handle_event(ev)
                    if advance_deadline:
                        now[0] += 1.0
                        gate._check_deadlines()
                    else:
                        for _ in range(20):
                            if responses:
                                break
                            gate.step(timeout=0.05)
                    return _decode_responses(responses), dict(gate.stats), len(gate.cache)
                finally:
                    gate.close()
                    os.close(r_fd)
                    os.close(w_fd)
                    if broker is not None:
                        broker.close()
                    if os.path.exists(sock_path):
                        os.unlink(sock_path)

            # 3a. Broker down (no socket listening) -> FAN_DENY.
            resps, stats, cache_len = run_gate_case(broker_mode=None)
            self.assertEqual(len(resps), 1)
            self.assertEqual(resps[0][1], wcos_open_gate.FAN_DENY)
            self.assertEqual(stats.get("deny_scanner_down"), 1)
            self.assertEqual(cache_len, 0)

            # 3b. Malicious verdict -> FAN_DENY, never cached.
            resps, stats, cache_len = run_gate_case(
                broker_mode="json",
                broker_payload={
                    "verdict": "malicious",
                    "defs_version": "2026.12.26",
                    "detections": [{"name": "Test.Blocked.PE"}],
                },
            )
            self.assertEqual(len(resps), 1)
            self.assertEqual(resps[0][1], wcos_open_gate.FAN_DENY)
            self.assertEqual(stats.get("deny_malicious"), 1)
            self.assertEqual(cache_len, 0)

            # 3c. Unsigned / blocked / unknown / missing-verdict / malformed-JSON / EOF / oversized -> FAN_DENY.
            non_clean_cases: list[tuple[str, dict | bytes | None]] = [
                ("json", {"verdict": "unsigned", "defs_version": "2026.12.26"}),
                ("json", {"verdict": "blocked", "defs_version": "2026.12.26"}),
                ("json", {"verdict": "error", "defs_version": "2026.12.26"}),
                ("json", {"defs_version": "2026.12.26"}),
                ("raw", struct.pack(">I", 7) + b"{badjsn"),
                ("raw", struct.pack(">I", 0)),
                ("raw", struct.pack(">I", ipc.MAX_MSG + 1024)),
                ("eof", None),
            ]
            for mode, payload in non_clean_cases:
                resps, _stats, cache_len = run_gate_case(broker_mode=mode, broker_payload=payload)
                self.assertEqual(len(resps), 1, msg=f"mode={mode} payload={payload!r}")
                self.assertEqual(
                    resps[0][1],
                    wcos_open_gate.FAN_DENY,
                    msg=f"expected FAN_DENY for mode={mode} payload={payload!r}",
                )
                self.assertEqual(cache_len, 0, msg=f"mode={mode} payload={payload!r}")

            # 3d. Deadline passed -> FAN_DENY.
            resps, stats, cache_len = run_gate_case(broker_mode="hold", advance_deadline=True)
            self.assertEqual(len(resps), 1)
            self.assertEqual(resps[0][1], wcos_open_gate.FAN_DENY)
            self.assertEqual(stats.get("deny_deadline_passed"), 1)
            self.assertEqual(cache_len, 0)

            # 3e. Positive control: valid clean verdict -> FAN_ALLOW.
            resps, stats, cache_len = run_gate_case(
                broker_mode="json",
                broker_payload={"verdict": "clean", "defs_version": "2026.12.26"},
            )
            self.assertEqual(len(resps), 1)
            self.assertEqual(resps[0][1], wcos_open_gate.FAN_ALLOW)
            self.assertEqual(stats.get("allow_scanned"), 1)
            self.assertEqual(cache_len, 1)


if __name__ == "__main__":
    unittest.main()
