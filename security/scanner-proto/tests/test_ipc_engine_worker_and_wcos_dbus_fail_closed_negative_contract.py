#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract tests for
ipc.py, engine_worker.py, and wcos_dbus.py.

Standalone executable (0755, zero PYTHONPATH, HOME=/nonexistent, temp dirs only).
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
PROTO = REPO / "security" / "scanner-proto"
IPC_PY = PROTO / "ipc.py"
ENGINE_WORKER_PY = PROTO / "engine_worker.py"
WCOS_DBUS_PY = PROTO / "wcos_dbus.py"


def _load_mod(name: str, path: Path):
    if str(PROTO) not in sys.path:
        sys.path.insert(0, str(PROTO))
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _clean_env() -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C.UTF-8",
        "LANG": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    env.pop("PYTHONPATH", None)
    return env


def _run_cli(script: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=str(REPO),
        env=_clean_env(),
        capture_output=True,
        text=True,
        timeout=30,
    )


class IpcFailClosedNegativeContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_mod("wcos_ipc_neg_contract", IPC_PY)

    def test_encode_send_and_recv_fail_closed(self) -> None:
        m = self.mod
        # encode rejects non-dict, NaN/Infinity, oversized
        for bad_obj in ([], "hello", None, {"x": float("nan")}, {"x": float("inf")}):
            with self.assertRaises(m.IpcError):
                m.encode(bad_obj)
        with self.assertRaises(m.IpcError):
            m.encode({"pad": "a" * (m.MAX_MSG + 16)})

        # send_msg / recv_msg reject None socket and bad fds / expect_fds types
        with self.assertRaises(m.IpcError):
            m.send_msg(None, {"v": 1})
        with self.assertRaises(m.IpcError):
            m.recv_msg(None)

        s1, s2 = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            for bad_fds in (123, None, "0", b"0", [True], [-1], [0, 1], [999999]):
                with self.assertRaises(m.IpcError):
                    m.send_msg(s1, {"v": 1}, fds=bad_fds)
            for bad_exp in (True, None, "0", b"0", (), (-1,), (m.MAX_FDS + 1,), (True,)):
                with self.assertRaises(m.IpcError):
                    m.recv_msg(s2, expect_fds=bad_exp)

            # Directory fd rejected
            with tempfile.TemporaryDirectory(prefix="wcos-ipc-neg-") as td:
                dir_fd = os.open(td, os.O_RDONLY)
                try:
                    with self.assertRaises(m.IpcError):
                        m.send_msg(s1, {"v": 1}, fds=(dir_fd,))
                finally:
                    os.close(dir_fd)

            # Framing & JSON attacks over live socketpair
            bad_frames = (
                struct.pack(">I", 0),
                struct.pack(">I", m.MAX_MSG + 1),
                struct.pack(">I", 2) + b"\xff\xfe",
                struct.pack(">I", 2) + b"[]",
                struct.pack(">I", 15) + b'{"a":1,"a":2}  ',
                struct.pack(">I", 11) + b'{"a": NaN} ',
            )
            for raw in bad_frames:
                a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    a.sendall(raw)
                    a.shutdown(socket.SHUT_WR)
                    with self.assertRaises(m.IpcError):
                        m.recv_msg(b, expect_fds=(0,))
                finally:
                    a.close()
                    b.close()
        finally:
            s1.close()
            s2.close()


class EngineWorkerFailClosedNegativeContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_mod("wcos_engine_worker_neg_contract", ENGINE_WORKER_PY)

    def test_validate_path_read_fd_and_cli_fail_closed(self) -> None:
        m = self.mod
        self.assertNotIn("alice", m._scrub_user_path("/users/" + "alice/rules.yar"))
        self.assertNotIn("bob", m._scrub_user_path("c:\\users\\" + "bob\\rules.yar"))

        with tempfile.TemporaryDirectory(prefix="wcos-ew-neg-") as td:
            root = Path(td)
            reg = root / "plain.txt"
            reg.write_bytes(b"0123456789")
            sym = root / "link.yar"
            sym.symlink_to(reg)
            fifo = root / "pipe"
            os.mkfifo(fifo)

            for bad in (
                "",
                "   ",
                "a\x00b",
                "a\x07b",
                str(root / ".." / "x"),
                "/proc/self",
                str(sym),
                str(fifo),
                str(reg / "nested" / "leaf"),
            ):
                with self.assertRaises(ValueError):
                    m._validate_worker_path(bad, "rules")

            # read_fd rejects invalid fd, bool/zero max_bytes, directory fd, oversized
            self.assertEqual(m.read_fd(True, 100)[0], None)
            self.assertEqual(m.read_fd(-1, 100)[0], None)
            self.assertEqual(m.read_fd(999999, 100)[0], None)
            dir_fd = os.open(td, os.O_RDONLY)
            try:
                data, why = m.read_fd(dir_fd, 100)
                self.assertIsNone(data)
                self.assertIn("regular", why)
            finally:
                os.close(dir_fd)

            reg_fd = os.open(str(reg), os.O_RDONLY)
            try:
                self.assertEqual(m.read_fd(reg_fd, False)[0], None)
                self.assertEqual(m.read_fd(reg_fd, 0)[0], None)
                data, why = m.read_fd(reg_fd, 4)
                self.assertIsNone(data)
                self.assertIn("size limit", why)
            finally:
                os.close(reg_fd)

            # CLI rejects bad bounds, symlink, /proc, and scrubs user path in stderr
            for cli_args in (
                ["--fd", "-1"],
                ["--fd", "3", "--max-file-mb", "0"],
                ["--fd", "3", "--as-mb", "32"],
                ["--fd", "3", "--compiled-fd", "3"],
                ["--fd", "3", "--hashes", str(sym)],
                ["--fd", "3", "--rules", "/proc/self"],
            ):
                cp = _run_cli(ENGINE_WORKER_PY, cli_args)
                self.assertEqual(cp.returncode, 2)

            fake_hashes = "/users/" + "carol/../hashes.txt"
            cp_scrub = _run_cli(ENGINE_WORKER_PY, ["--fd", "3", "--hashes", fake_hashes])
            self.assertEqual(cp_scrub.returncode, 2)
            self.assertNotIn("carol", cp_scrub.stderr)


class WcosDbusFailClosedNegativeContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_mod("wcos_dbus_neg_contract", WCOS_DBUS_PY)

    def test_safe_path_config_exclusions_and_cli_fail_closed(self) -> None:
        m = self.mod
        with tempfile.TemporaryDirectory(prefix="wcos-dbus-neg-") as td:
            root = Path(td)
            reg = root / "file.json"
            reg.write_text("{}", encoding="utf-8")
            sym = root / "link.json"
            sym.symlink_to(reg)
            fifo = root / "pipe"
            os.mkfifo(fifo)

            for bad in (
                "",
                "   ",
                "a\x00b",
                "a\x07b",
                str(root / ".." / "x"),
                "/proc/self",
                str(sym),
                str(fifo),
                str(reg / "nested" / "leaf"),
            ):
                with self.assertRaises(ValueError):
                    m._check_safe_path(bad, "config", check_final_symlink=True)

            # Config.parse rejects non-object, unknown key, dup key, NaN, unsafe rules/hashes
            for payload in (
                b"[]",
                b'{"unknown_key": 1}',
                b'{"max_pending": 1, "max_pending": 2}',
                b'{"queue_timeout": NaN}',
                b'{"rules": ["/proc/self/environ"]}',
                b'{"rules": ["/tmp/../etc/passwd"]}',
                f'{{"rules": ["{sym}"]}}'.encode("utf-8"),
                f'{{"hashes": "{sym}"}}'.encode("utf-8"),
                b'{"hashes": "/proc/self/environ"}',
            ):
                with self.assertRaises(ValueError):
                    m.Config.parse(payload)

            # read_config rejects symlink, FIFO, and oversized file
            with self.assertRaises(ValueError):
                m.read_config(str(sym))
            with self.assertRaises(ValueError):
                m.read_config(str(fifo))
            big = root / "big.json"
            big.write_bytes(b"{" + b" " * (m.CONFIG_MAX + 32) + b"}")
            with self.assertRaises(ValueError):
                m.read_config(str(big))

            # normalize_exclusions rejects control chars, backslash traversal, root, and scrubs user paths
            with self.assertRaises(ValueError) as cm_ctrl:
                m.normalize_exclusions({"paths": ["/users/" + "dana/bad\npath"]})
            self.assertNotIn("dana", str(cm_ctrl.exception))
            with self.assertRaises(ValueError) as cm_bs:
                m.normalize_exclusions({"paths": ["/users/" + "erin\\..\\secret"]})
            self.assertNotIn("erin", str(cm_bs.exception))
            with self.assertRaises(ValueError):
                m.normalize_exclusions({"paths": ["/"]})

            # CLI fails closed on bad --address, symlink --config, /proc --config, and scrubs stderr
            for cli_args in (
                ["serve", "--address", "unix:path=/tmp/a\x07b"],
                ["serve", "--config", str(sym)],
                ["serve", "--config", "/proc/self"],
            ):
                cp = _run_cli(WCOS_DBUS_PY, cli_args)
                self.assertEqual(cp.returncode, 2)

            fake_cfg = "/users/" + "frank/../broker.json"
            cp_scrub = _run_cli(WCOS_DBUS_PY, ["serve", "--config", fake_cfg])
            self.assertEqual(cp_scrub.returncode, 2)
            self.assertNotIn("frank", cp_scrub.stderr)


class StaticHygieneAndModeContractTests(unittest.TestCase):
    def test_spdx_zero_network_and_0644_modes(self) -> None:
        for path in (IPC_PY, ENGINE_WORKER_PY, WCOS_DBUS_PY):
            text = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", text, f"missing SPDX in {path.name}")
            self.assertNotIn("shell=True", text, f"shell=True forbidden in {path.name}")
            for net_tok in ("import urllib", "import requests", "import http.client"):
                self.assertNotIn(net_tok, text, f"network import {net_tok!r} in {path.name}")
            mode = stat.S_IMODE(os.lstat(path).st_mode)
            self.assertEqual(mode, 0o644, f"{path.name} mode drifted to {oct(mode)}")


if __name__ == "__main__":
    unittest.main()
