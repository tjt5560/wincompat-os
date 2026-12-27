#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone host-only contract for the broker's optional command-line receipts."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
PROTO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROTO))


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, PROTO / filename)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def eicar():
    return b"".join([
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
        b"EICAR-STANDARD-",
        b"ANTIVIRUS-TEST-FILE!",
        b"$H+H*",
    ])


class BrokerCliReceiptsContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.wb = load("wcos_broker_cli_receipts_subject", "wcos_broker.py")
        cls.ar = load("broker_cli_receipts_schema", "app_receipts.py")

    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-bcli-")
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name).resolve()
        self.inputs = self.tmp / "inputs"
        self.inputs.mkdir()
        self.store = self.tmp / "quarantine"
        self.receipts = self.tmp / "receipts" / "receipts.jsonl"
        self.sample = self.inputs / "confidential-sample.com"
        self.sample.write_bytes(eicar())
        self.env = dict(os.environ)
        self.env.pop("PYTHONPATH", None)
        self.env.update(HOME=str(self.tmp / "home"), PYTHONDONTWRITEBYTECODE="1",
                        XDG_STATE_HOME=str(self.tmp / "state"))

    def args(self, cmd="scan"):
        base = [cmd, "--store", str(self.store)]
        if cmd == "scan":
            return base + ["--quarantine", "--json", str(self.sample)]
        return base + ["--socket", str(self.tmp / "b.sock")]

    def run_cli(self, args):
        return subprocess.run([sys.executable, "-B", str(PROTO / "wcos_broker.py"), *args],
                              cwd=self.tmp, env=self.env, capture_output=True, text=True, timeout=30)

    def records(self):
        return [json.loads(line) for line in self.receipts.read_text().splitlines()]

    def assert_redacted(self):
        records = self.records()
        self.assertEqual([(r["resource"], r["outcome"]) for r in records],
                         [("quarantine-quarantine", "quarantined")])
        self.assertEqual(self.ar.validate_receipt(records[0]), [])
        text = self.receipts.read_text()
        for secret in (str(self.tmp), self.sample.name, "confidential", eicar().decode()):
            self.assertNotIn(secret, text)

    def test_default_scan_writes_no_receipts(self):
        with mock.patch.object(self.wb, "Engine"), mock.patch.object(self.wb, "Broker") as broker:
            broker.return_value.scan_path.return_value = {"verdict": "clean"}
            self.wb.Engine.return_value.status = {}
            with contextlib.redirect_stdout(io.StringIO()):
                old = os.umask(0o077)
                try:
                    self.assertEqual(self.wb.main(self.args()), 0)
                finally:
                    os.umask(old)
            self.assertEqual(broker.call_args.kwargs, {})

        result = self.run_cli(self.args())
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("quarantined_as", json.loads(result.stdout)["results"][0])
        self.assertFalse(self.receipts.parent.exists())
        self.assertEqual(list(self.tmp.rglob("*.jsonl")), [])
        guest = json.loads((PROTO / "dbus/broker.guest.json").read_text())
        self.assertFalse(guest.get("receipts_store"))

    def test_scan_records_and_appends_redacted_receipts(self):
        result = self.run_cli(self.args() + ["--receipts-store", str(self.receipts)])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertFalse(self.sample.exists())
        self.assert_redacted()

        self.sample.write_bytes(eicar())
        result = self.run_cli(self.args() + ["--receipts-store=" + str(self.receipts)])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(len(self.records()), 2)

    def start_server(self, extra):
        sock = self.tmp / "b.sock"
        proc = subprocess.Popen(
            [sys.executable, "-B", str(PROTO / "wcos_broker.py"), *self.args("serve"), *extra],
            cwd=self.tmp, env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        def stop():
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
            if sock.exists():
                sock.unlink()

        self.addCleanup(stop)
        deadline = time.monotonic() + 15
        while not sock.exists():
            if proc.poll() is not None:
                out, err = proc.communicate()
                self.fail(f"broker exited before serving: {out} {err}")
            if time.monotonic() > deadline:
                self.fail("broker did not start serving")
            time.sleep(0.05)
        return sock, stop

    def test_serve_records_only_when_enabled(self):
        sock, stop = self.start_server([])
        reply = self.wb.client_request(str(sock), "scan_path", path=str(self.sample), quarantine=True)
        self.assertIn("quarantined_as", reply["result"])
        self.assertFalse(self.receipts.parent.exists())
        stop()

        self.sample.write_bytes(eicar())
        sock, _ = self.start_server(["--receipts-store", str(self.receipts)])
        reply = self.wb.client_request(str(sock), "scan_path", path=str(self.sample), quarantine=True)
        self.assertIn("quarantined_as", reply["result"])
        self.assert_redacted()

    def assert_rejected(self, args):
        with mock.patch.object(self.wb, "Engine") as engine, \
             mock.patch.object(self.wb, "serve") as serve, \
             contextlib.redirect_stderr(io.StringIO()) as err:
            old = os.umask(0o077)
            try:
                code = self.wb.main(args)
            finally:
                os.umask(old)
        self.assertEqual(code, 2, err.getvalue())
        self.assertIn("--receipts-store", err.getvalue())
        engine.assert_not_called()
        serve.assert_not_called()

    def test_unsafe_paths_rejected_before_start(self):
        directory = self.tmp / "directory"
        directory.mkdir()
        link = self.tmp / "link"
        link.symlink_to(directory, target_is_directory=True)
        file_link = self.tmp / "file-link"
        file_link.symlink_to(self.tmp / "missing")
        corrupt = self.tmp / "corrupt.jsonl"
        corrupt.write_bytes(b"unrelated content\n")
        hard = self.tmp / "hard.jsonl"
        os.link(self.sample, hard)
        fifo = self.tmp / "fifo"
        os.mkfifo(fifo)
        readonly = self.tmp / "readonly"
        readonly.mkdir()
        readonly.chmod(0o555)
        self.addCleanup(readonly.chmod, 0o755)

        unsafe = [
            "", "relative.jsonl", str(self.tmp) + "/../escape.jsonl",
            "/dev/receipts.jsonl", "/proc/receipts.jsonl", "/sys/receipts.jsonl",
            str(self.tmp / "bad\nname"), str(directory), str(directory) + "/",
            str(link / "r.jsonl"), str(file_link), str(corrupt), str(hard), str(fifo),
            str(readonly / "r.jsonl"), str(corrupt / "child.jsonl"),
            str(self.store), str(self.store / "r.jsonl"),
            str(PROTO / "wcos_broker.py"), str(PROTO / "app_receipts.py"),
            str(PROTO / "new-receipts.jsonl"),
        ]
        for cmd in ("scan", "serve"):
            for path in unsafe:
                with self.subTest(cmd=cmd, path=path):
                    self.assert_rejected(self.args(cmd) + ["--receipts-store=" + path])
        self.assertEqual(corrupt.read_bytes(), b"unrelated content\n")
        self.assertEqual(self.sample.read_bytes(), eicar())
        self.assertFalse(self.store.exists())
        self.assertEqual(list(directory.iterdir()), [])

    def test_broker_inputs_and_socket_are_protected(self):
        rules = self.tmp / "rules.yar"
        rules.write_text("")
        rules_dir = self.tmp / "rules"
        rules_dir.mkdir()
        hashes = self.tmp / "hashes.json"
        hashes.write_text("{}")
        for cmd in ("scan", "serve"):
            for extra, path in (
                (["--rules", str(rules)], rules),
                (["--rules", str(rules_dir)], rules_dir / "r.jsonl"),
                (["--hashes", str(hashes)], hashes),
            ):
                with self.subTest(cmd=cmd, path=str(path)):
                    self.assert_rejected(self.args(cmd) + extra + ["--receipts-store", str(path)])
        self.assert_rejected(self.args("serve") + ["--receipts-store", str(self.tmp / "b.sock")])
        self.assert_rejected(self.args("scan") + ["--receipts-store", str(self.sample)])
        self.assert_rejected(["scan", "--store", str(self.store), str(self.inputs),
                              "--receipts-store", str(self.inputs / "new.jsonl")])

        meta = self.wb.qmod.quarantine_file(str(self.sample), str(self.store))
        self.assertIn("id", meta)
        for cmd in ("scan", "serve"):
            self.assert_rejected(self.args(cmd) + ["--receipts-store", str(self.sample)])
        self.assertFalse(self.sample.exists())

        result = self.run_cli(self.args("serve") + ["--receipts-store", str(self.store)])
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertFalse((self.tmp / "b.sock").exists())

        status = self.run_cli(["status", "--receipts-store", str(self.receipts)])
        self.assertEqual(status.returncode, 2)
        self.assertFalse(self.receipts.exists())


if __name__ == "__main__":
    unittest.main()
