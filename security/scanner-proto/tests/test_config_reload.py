#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""SIGHUP re-reads broker.json (Dec 16, 2026): a valid file replaces the running config, an invalid or
unreadable one is rejected and the previous config stays in force (fail closed). Unit tests on the
reader and on SecurityService.reload_config, then the real broker process on a private bus."""
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
import wcos_dbus as wd  # noqa: E402
import private_bus  # noqa: E402

ME, OTHER = os.getuid(), os.getuid() + 4242
AVAILABLE, WHY = private_bus.available()
BUS = None


def setUpModule():
    global BUS
    if AVAILABLE:
        BUS = private_bus.PrivateBus()
        BUS.start()


def tearDownModule():
    if BUS is not None:
        BUS.stop()


class Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wcos-cfg-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def write(self, name, data):
        p = os.path.join(self.tmp, name)
        with open(p, "wb") as f:
            f.write(data if isinstance(data, bytes) else json.dumps(data).encode())
        return p


class Reader(Tmp):
    def test_valid(self):
        c = wd.read_config(self.write("c.json", {"allow_uids": [ME], "max_pending": 3}))
        self.assertEqual((c.allow_uids, c.max_pending), ({ME}, 3))

    def test_invalid_inputs_raise(self):
        bad = {
            "not json": b"{",
            "array": b"[]",
            "unknown key": b'{"allow_uid": [1]}',
            "wrong type": b'{"max_pending": "8"}',
            "bool": b'{"max_pending": true}',
            "negative": b'{"cache_entries": -1}',
            "duplicate key": b'{"allow_uids": [], "allow_uids": [0]}',
            "not utf8": b'{"defs_version": "\xff"}',
            "too large": b'{"allow_uids": [' + b" " * wd.CONFIG_MAX + b"]}",
            "empty": b"",
            "nan": b'{"queue_timeout": NaN}',
            "inf": b'{"ready_wait": Infinity}',
            "neg inf": b'{"engine_timeout": -Infinity}',
            "float overflow": b'{"queue_timeout": ' + b"9" * 400 + b"}",
            "broker_uid overflow": b'{"broker_uid": 4294967296}',
            "nul in rules": rb'{"rules": ["/tmp/a\u0000b.yar"]}',
            "nul in hashes": rb'{"hashes": "/tmp/h\u0000.json"}',
            "nul in defs_version": rb'{"defs_version": "v1\u0000"}',
            "deeply nested": b'{"allow_uids": ' + b"[" * 2000 + b"]" * 2000 + b"}",
        }
        for label, data in bad.items():
            with self.subTest(label), self.assertRaises((ValueError, OSError)):
                wd.read_config(self.write("b.json", data))

    def test_missing_and_non_regular_files_raise(self):
        with self.assertRaises(OSError):
            wd.read_config(os.path.join(self.tmp, "missing.json"))
        with self.assertRaises(ValueError):
            wd.read_config(self.tmp)                       # a directory
        fifo = os.path.join(self.tmp, "fifo")
        os.mkfifo(fifo)
        with self.assertRaises(ValueError):                # must not block waiting for a writer
            wd.read_config(fifo)


class Engine:
    """Stands in for wb.Engine: records what the reload copied into it."""
    def __init__(self):
        self.rules, self.hashes, self.timeout, self.max_file_mb = [], None, 20.0, 256

    def close(self):
        pass

    def start(self):
        pass


class Service(Tmp):
    def svc(self, cfg_path, **kw):
        s = wd.SecurityService(wd.Config.load(cfg_path) if cfg_path else wd.Config(**kw), engine=Engine())
        s.config_path = cfg_path
        return s

    def test_valid_reload_applies_every_key_group(self):
        p = self.write("c.json", {"allow_uids": [ME], "max_file_size": 1 << 20})
        s = self.svc(p)
        s.cache.put(("k",), {"verdict": "clean"}) if hasattr(s.cache, "put") else None
        self.write("c.json", {"allow_uids": [ME, OTHER], "max_file_size": 4 << 20, "engine_timeout": 7,
                              "cache_entries": 10, "queue_timeout": 2})
        status, detail = s.reload_config()
        self.assertEqual(status, "reloaded")
        self.assertEqual(detail.split(","), ["allow_uids", "cache_entries", "engine_timeout", "max_file_size",
                                             "queue_timeout"])
        self.assertEqual(s.cfg.allow_uids, {ME, OTHER})
        self.assertEqual((s.engine.timeout, s.engine.max_file_mb, s.cache.entries), (7, 4, 10))

    def test_invalid_reload_keeps_the_previous_config_object(self):
        p = self.write("c.json", {"allow_uids": [ME], "broker_uid": OTHER})
        s = self.svc(p)
        before, cache = s.cfg, s.cache
        for data in (b"{", b'{"allow_uids": [0], "typo": 1}', b'{"max_pending": -5}'):
            self.write("c.json", data)
            status, detail = s.reload_config()
            self.assertEqual(status, "rejected", detail)
            self.assertIs(s.cfg, before)
            self.assertIs(s.cache, cache)
        os.remove(p)
        self.assertEqual(s.reload_config()[0], "rejected")
        self.assertIs(s.cfg, before)

    def test_without_config_file_nothing_changes(self):
        s = self.svc(None, allow_uids=[ME])
        self.assertEqual(s.reload_config(), ("unchanged", ""))
        self.assertEqual(s.cfg.allow_uids, {ME})

    def test_test_hook_override_survives_a_reload(self):
        p = self.write("c.json", {"ready_wait": 20})
        s = self.svc(p)
        s.ready_wait_override = 0.5
        self.write("c.json", {"ready_wait": 9})
        self.assertEqual(s.reload_config()[0], "reloaded")
        self.assertEqual(s.cfg.ready_wait, 0.5)


@unittest.skipUnless(AVAILABLE, WHY)
class Cli(Tmp):
    def start(self, cfg):
        env = {"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1", "LANG": "C.UTF-8"}
        p = subprocess.Popen([sys.executable, os.path.join(ROOT, "wcos_dbus.py"), "serve", "--address",
                              BUS.address, "--config", cfg], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             stdin=subprocess.DEVNULL, env=env)
        self.addCleanup(lambda: p.poll() is None and p.kill())
        line = p.stdout.readline().decode()
        self.assertTrue(line.startswith("READY state=ok"), line)
        import dbus_helpers as dh
        c = dh.Client(BUS.address)
        self.addCleanup(c.close)
        return p, c

    def hup(self, p):
        p.send_signal(signal.SIGHUP)
        return [p.stdout.readline().decode().strip()]

    def stop(self, p):
        p.send_signal(signal.SIGTERM)
        self.assertEqual(p.wait(10), 0)
        p.stdout.close()
        p.stderr.close()

    def state(self, c):
        return c.get("State")

    def test_sighup_rereads_config_and_rejects_bad_ones(self):
        from dbus_next import MessageType
        cfg = self.write("broker.json", {"allow_uids": [OTHER], "broker_uid": OTHER})
        p, c = self.start(cfg)
        self.assertEqual(self.state(c).message_type, MessageType.ERROR)      # not allowed yet

        self.write("broker.json", {"allow_uids": [ME], "broker_uid": OTHER})
        line = self.hup(p)[0]
        self.assertRegex(line, r"^RELOAD signal=HUP defs_version=\S+ state=ok config=reloaded changed=allow_uids$")
        rep = self.state(c)
        self.assertEqual(rep.message_type, MessageType.METHOD_RETURN, rep.body)

        # broken file: rejected, the reloaded allow-list stays
        self.write("broker.json", b'{"allow_uids": [')
        lines = self.hup(p)
        self.assertIn("config=rejected", lines[0])
        self.assertIn("kept=previous reason=", lines[0])
        self.assertEqual(self.state(c).message_type, MessageType.METHOD_RETURN)

        # a typo in a key name must not be ignored, and must not drop ME either
        self.write("broker.json", {"allow_uid": [OTHER], "broker_uid": OTHER})
        self.assertIn("config=rejected", self.hup(p)[0])
        self.assertEqual(self.state(c).message_type, MessageType.METHOD_RETURN)

        # missing file
        os.remove(cfg)
        self.assertIn("config=rejected", self.hup(p)[0])
        self.assertEqual(self.state(c).message_type, MessageType.METHOD_RETURN)

        # valid again: ME removed, access closed
        self.write("broker.json", {"allow_uids": [OTHER], "broker_uid": OTHER})
        self.assertIn("config=reloaded changed=allow_uids", self.hup(p)[0])
        self.assertEqual(self.state(c).message_type, MessageType.ERROR)
        self.assertIsNone(p.poll())
        self.stop(p)


if __name__ == "__main__":
    unittest.main()
