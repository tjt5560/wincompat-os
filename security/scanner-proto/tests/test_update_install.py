#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Download, install and undo, end to end: the real check and install programs, a throwaway key, a stand-in
HTTPS server on 127.0.0.1, the real sandboxed engine and the real broker on a private bus."""
import json
import os
import re
import signal
import subprocess
import sys
import unittest

import test_update_check as tu  # first: it sets sys.path
import dbus_helpers as dh
import private_bus
import definitions as d
import defs_fixtures as fx
import wcos_dbus as wd
import wcos_update_check as u
import wcos_update_install as i

SP = tu.SP
AVAILABLE, WHY = private_bus.available()
MARK = b"wcos-e2e-marker-%d"


def rule(n):
    """Rules that also detect a marker of their own, so a test can tell which set the engine really uses."""
    return fx.base_rules()[0] + '\nrule WCOS_E2E_%d { strings: $a = "%s" condition: $a }\n' % (n, (MARK % n).decode())


class Base(tu.Base):
    def setUp(self):
        super().setUp()
        self.down = os.path.join(self.dir, "down")
        os.mkdir(self.down)
        self.mirror()

    def run_check(self, state="downloaded"):
        rc, out = self.cli("run", "--download-dir", self.down)
        self.assertEqual(out["state"], state, out)
        return out

    def install(self):
        p = subprocess.run([sys.executable, "-I", "-B", os.path.join(SP, "wcos_update_install.py"), "--download-dir", self.down,
                            "--store", self.store, "--keys", self.keys], capture_output=True, text=True, timeout=120)
        self.assertIn(p.returncode, (0, 2), p.stderr)
        return p.returncode, json.loads(p.stdout)

    def active(self):
        s = d.DefinitionStore(self.store, d.load_keys(self.keys)).loadable()
        return s and s["manifest"]["sequence"]


class TestDownload(Base):
    def test_fetches_every_file_with_the_fixed_text(self):
        self.publish(6)
        self.run_check()
        names = ["manifest.sig", "manifest.json", "rules/wcos-test.yar", "hashes.json"]
        self.assertEqual(self.server.requests, [
            (f"GET /defs/{n} HTTP/1.1\r\nHost: localhost:{self.server.port}\r\nUser-Agent: WCOS-Update-Check\r\n"
             "Connection: close\r\n\r\n").encode() for n in names])
        self.assertTrue(os.path.exists(os.path.join(self.down, "ready")))
        self.assertIsNone(self.active())                    # the downloader installs nothing

    def test_a_bad_file_leaves_nothing_to_install(self):
        good = {}
        for n in ("manifest.sig", "manifest.json", "rules/wcos-test.yar", "hashes.json"):
            with open(os.path.join(self.www, n), "rb") as f:
                good[n] = f.read()

        def reply(body, claim=None):
            return b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % (len(body) if claim is None else claim) + body
        h = good["hashes.json"]
        for bad in (reply(h[:-1] + b"X"), reply(h[:-5]), reply(h[:-5], len(h)), reply(h + b"x"), b"HTTP/1.1 404 No\r\n\r\n"):
            self.server.answer = lambda n, bad=bad: bad if n == "hashes.json" else reply(good[n])
            self.assertEqual(self.cli("run", "--download-dir", self.down)[1]["state"], "failed", bad[:60])
            self.assertEqual(os.listdir(self.down), [])
            self.assertEqual(self.install()[1]["state"], "nothing_to_install")

    def test_full_disk_is_seen_before_any_file_is_asked_for(self):
        self.addCleanup(setattr, u, "KEEP_FREE", u.KEEP_FREE)
        u.KEEP_FREE = 1 << 60
        asked = []

        def get(source, name, limit):
            asked.append(name)
            with open(os.path.join(self.www, name), "rb") as f:
                return f.read()
        with self.assertRaises(u.CheckError) as e:
            u.check(self.setting, self.store, self.keys, get=get, download_dir=self.down)
        self.assertEqual((e.exception.code, asked), ("no_space", ["manifest.sig", "manifest.json"]))

    def test_turning_checks_off_stops_the_download(self):
        asked = []

        def get(source, name, limit):
            asked.append(name)
            if name.startswith("rules/"):
                u.change_setting(self.setting, "off")
            with open(os.path.join(self.www, name), "rb") as f:
                return f.read()
        out = u.check(self.setting, self.store, self.keys, get=get, download_dir=self.down)
        self.assertEqual((out["state"], asked[-1], len(asked)), ("setting_changed", "rules/wcos-test.yar", 3))
        self.assertEqual(os.listdir(self.down), [])

    def test_update_now(self):
        self.cli("manual")
        self.run_check("manual")
        self.assertSilent()
        self.assertEqual(self.cli("install"), (0, {"state": "requested"}))
        self.assertEqual(self.net, [])                      # the button itself contacts nothing
        self.run_check()
        self.run_check("manual")                            # one press, one check
        self.cli("install"), self.cli("off")
        del self.server.requests[:]
        self.run_check("off")
        self.assertEqual((self.server.requests, self.cli("install")[1]["state"]), ([], "off"))
        self.assertNotIn(u.REQUEST_NAME, os.listdir(self.setting))


class TestInstall(Base):
    def test_download_changed_afterwards_is_refused(self):
        """The download folder belongs to an unprivileged account; root must not trust it."""
        self.publish(6)
        self.run_check()
        self.assertEqual(self.install()[1]["state"], "installed")
        self.publish(7)
        self.run_check()
        with open(os.path.join(self.down, "set", "hashes.json"), "ab") as f:
            f.write(b" ")
        rc, out = self.install()
        self.assertEqual((rc, out["state"], self.active()), (2, "failed", 6), out)
        self.run_check()
        p = os.path.join(self.down, "set", "hashes.json")
        os.remove(p)
        os.symlink(os.path.join(self.www, "hashes.json"), p)    # right content, but a link
        self.assertEqual((self.install()[1]["state"], self.active()), ("failed", 6))
        self.assertEqual(os.listdir(self.down), [])
        self.run_check()
        self.assertEqual((self.install()[1]["state"], self.active()), ("installed", 7))
        self.run_check("up_to_date")

    def test_set_that_fails_its_test_is_undone_and_not_fetched_again(self):
        blind = "rule WCOS_blind { condition: false }\n"
        # No earlier set: back to the image's own rules.
        self.publish(6, rules=blind, hashes='{"sha256": {}}')
        self.run_check()
        rc, out = self.install()
        self.assertEqual((rc, out.get("code"), self.active()), (2, "health_check_failed", None), out)
        del self.server.requests[:]
        self.run_check("waiting_for_fixed_update")
        self.assertEqual(len(self.server.requests), 2)
        # With one: back to it.
        self.publish(7)
        self.run_check()
        self.assertEqual(self.install()[1]["state"], "installed")
        self.publish(8, rules=blind, hashes='{"sha256": {}}')
        self.run_check()
        self.assertEqual((self.install()[1].get("code"), self.active()), ("health_check_failed", 7))
        self.run_check("waiting_for_fixed_update")

    def test_replay_of_an_older_set_is_refused(self):
        self.publish(6)
        self.run_check()
        self.install()
        self.publish(5)
        self.assertEqual(self.cli("run", "--download-dir", self.down)[1]["code"], "rollback")
        self.assertEqual((os.listdir(self.down), self.active()), ([], 6))


@unittest.skipUnless(AVAILABLE, WHY)
class TestBroker(Base):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.bus = private_bus.PrivateBus()
        cls.bus.start()
        cls.addClassCleanup(cls.bus.stop)

    def start(self):
        cfg = os.path.join(self.dir, "broker.json")
        with open(cfg, "w") as f:
            json.dump({"allow_uids": [os.getuid()], "broker_uid": os.getuid(), "status_gids": [os.getgid()], "defs_store_dir": self.store,
                       "defs_keys_dir": self.keys, "status_dir": os.path.join(self.dir, "status")}, f)
        os.makedirs(os.path.join(self.dir, "status"), mode=0o700, exist_ok=True)
        self.log = open(os.path.join(self.dir, "broker.log"), "ab")
        self.addCleanup(self.log.close)
        p = subprocess.Popen([sys.executable, "-B", os.path.join(SP, "wcos_dbus.py"), "serve", "--address", self.bus.address,
                              "--config", cfg], stdout=subprocess.PIPE, stderr=self.log, env={"PATH": "/usr/bin:/bin"})

        def end():
            if p.poll() is None:
                p.send_signal(signal.SIGTERM)
                p.wait(20)
            p.stdout.close()
        self.addCleanup(end)
        self.assertTrue(p.stdout.readline().startswith(b"READY"))
        c = dh.Client(self.bus.address)
        self.addCleanup(c.close)
        return p, c, end

    def hup(self, p):
        p.send_signal(signal.SIGHUP)
        while True:
            line = p.stdout.readline().decode()
            self.assertTrue(line, "the broker ended")
            if line.startswith("RELOAD"):
                return re.search(r"defs_version=(\S+)", line)[1]

    def test_broker_uses_the_installed_set(self):
        p, c, end = self.start()
        self.assertEqual(self.status(c)["defs_source"], "builtin")
        self.assertEqual(self.verdicts(c), {6: "clean", 7: "clean"})
        for seq, want in ((6, {6: "malicious", 7: "clean"}), (7, {6: "clean", 7: "malicious"})):
            self.publish(seq, rules=rule(seq))
            self.run_check()
            self.assertEqual(self.install()[1]["state"], "installed")
            self.assertEqual(self.hup(p), f"2026.12.{seq}")
            st = self.status(c)
            self.assertEqual((st["defs_source"], st["defs_version"]), ("signed", f"2026.12.{seq}"))
            self.assertEqual(self.verdicts(c), want)
        end()
        p, c, end = self.start()                            # and after a restart
        self.assertEqual(self.verdicts(c), {6: "clean", 7: "malicious"})
        end()
        # Installed files damaged on disk: the earlier set, then the image's own rules. Never "no rules".
        for slot, want in (("B", {6: "malicious", 7: "clean"}), ("A", {6: "clean", 7: "clean"})):
            with open(os.path.join(self.store, "slots", slot, "rules", "wcos-test.yar"), "ab") as f:
                f.write(b" ")
            p, c, end = self.start()
            self.assertEqual(self.verdicts(c), want)
            self.assertEqual(self.scan(c, fx_eicar()), "malicious")
            end()

    def status(self, c):
        rep = c.call("GetStatus")
        self.assertIsInstance(rep.body[0], dict, rep.body)
        return {k: v.value for k, v in rep.body[0].items()}

    def verdicts(self, c):
        return {n: self.scan(c, MARK % n) for n in (6, 7)}

    def scan(self, c, data):
        path = os.path.join(self.dir, "sample.bin")
        with open(path, "wb") as f:
            f.write(data)
        return dh.verdict(c.scan_path(path))["verdict"]


def fx_eicar():
    return b"".join((b"X5O!P%@AP[4\\PZX54(P^)7CC)7}", b"$EICAR-STANDARD-", b"ANTIVIRUS-TEST-FILE!$H+H*"))


class TestCrashLoop(Base):
    """The engine can't start on a set that passed its test: undone during the reload itself."""

    class Engine:
        def __init__(self, bad):
            self.rules, self.hashes, self.bad = [], None, bad

        def start(self):
            if any(self.bad in r for r in self.rules):
                raise wd.wb.BrokerError("simulated start failure")

        def close(self):
            pass

    def reload(self, bad):
        import asyncio
        cfg = wd.Config(defs_store_dir=self.store, defs_keys_dir=self.keys, defs_version="image")
        svc = wd.SecurityService(cfg, engine=self.Engine(bad), crash_guard=wd.build_crash_guard(cfg))
        self.assertEqual(asyncio.run(svc.reload_definitions()), svc.defs_version)
        return svc

    def test_back_to_the_last_good_set_then_to_the_image(self):
        for seq in (6, 7):
            self.publish(seq, rules=rule(seq))
            self.run_check()
            self.install()
        svc = self.reload("/slots/B")
        self.assertEqual((svc.defs_version, svc.state, self.active()), ("2026.12.6", "ok", 6))
        self.assertIn("/slots/A/", svc.engine.hashes)       # hashes go back with the rules
        svc = self.reload("/slots/A")
        self.assertEqual((svc.defs_version, svc.state, self.active()), ("image", "ok", None))
        self.assertEqual((svc.engine.rules, svc.engine.hashes), (svc.cfg.rules, svc.cfg.hashes))

    def test_no_key_in_the_image_leaves_its_own_rules(self):
        for f in os.listdir(self.keys):
            os.remove(os.path.join(self.keys, f))
        self.assertEqual(self.reload("none").defs_version, "image")



class TestInstallEdgeCases(Base):
    def test_symlinked_set_ready_or_download_dir_is_refused_and_cleaned_up(self):
        self.publish(6)
        self.run_check()
        self.assertEqual(self.install()[1]["state"], "installed")

        # 1. Symlinked download_dir/set pointing to a victim dir must fail closed and never delete victim
        victim = os.path.join(self.dir, "victim")
        os.mkdir(victim)
        sentinel = os.path.join(victim, "keep.txt")
        with open(sentinel, "w", encoding="utf-8") as f:
            f.write("untouched")
        with open(os.path.join(self.down, "ready"), "w", encoding="utf-8") as f:
            f.write("1")
        os.symlink(victim, os.path.join(self.down, "set"))
        rc, out = self.install()
        self.assertEqual((rc, out["state"], out.get("code"), self.active()), (2, "failed", "bad_source", 6), out)
        self.assertTrue(os.path.isfile(sentinel), "symlink target must not be deleted")
        self.assertEqual(os.listdir(self.down), [], "ready and symlinked set must be cleaned up")

        # 2. Symlinked ready marker is refused and cleaned up
        other = os.path.join(self.dir, "other_ready")
        with open(other, "w", encoding="utf-8") as f:
            f.write("1")
        os.symlink(other, os.path.join(self.down, "ready"))
        os.mkdir(os.path.join(self.down, "set"))
        rc, out = self.install()
        self.assertEqual((rc, out["state"], out.get("code"), self.active()), (2, "failed", "bad_source", 6), out)
        self.assertTrue(os.path.isfile(other), "ready symlink target must remain untouched")
        self.assertEqual(os.listdir(self.down), [])

        # 3. Symlinked download_dir itself is refused
        link_down = os.path.join(self.dir, "down_link")
        os.symlink(self.down, link_down)
        p = subprocess.run(
            [sys.executable, "-I", "-B", os.path.join(SP, "wcos_update_install.py"),
             "--download-dir", link_down, "--store", self.store, "--keys", self.keys],
            capture_output=True, text=True, timeout=60,
        )
        out = json.loads(p.stdout)
        self.assertEqual((p.returncode, out["state"], out.get("code")), (2, "failed", "bad_source"), out)

    def test_corrupt_truncated_missing_set_and_empty_keys_preserve_active_slot(self):
        self.publish(6)
        self.run_check()
        self.assertEqual(self.install()[1]["state"], "installed")

        # 1. Missing set directory with ready present
        with open(os.path.join(self.down, "ready"), "w", encoding="utf-8") as f:
            f.write("1")
        rc, out = self.install()
        self.assertEqual((rc, out["state"], out.get("code"), self.active()), (2, "failed", "bad_source", 6), out)

        # 2. Truncated manifest.json
        self.publish(7)
        self.run_check()
        with open(os.path.join(self.down, "set", "manifest.json"), "wb") as f:
            f.write(b'{"sequence": 7')
        rc, out = self.install()
        self.assertEqual((rc, out["state"], self.active()), (2, "failed", 6), out)
        self.assertEqual(os.listdir(self.down), [])

        # 3. Corrupt / truncated manifest.sig
        self.run_check()
        with open(os.path.join(self.down, "set", "manifest.sig"), "wb") as f:
            f.write(b"not-a-valid-signature")
        rc, out = self.install()
        self.assertEqual((rc, out["state"], self.active()), (2, "failed", 6), out)
        self.assertEqual(os.listdir(self.down), [])

        # 4. Empty keys_dir fails closed and cleans up download set
        empty_keys = os.path.join(self.dir, "empty_keys")
        os.mkdir(empty_keys)
        self.run_check()
        p = subprocess.run(
            [sys.executable, "-I", "-B", os.path.join(SP, "wcos_update_install.py"),
             "--download-dir", self.down, "--store", self.store, "--keys", empty_keys],
            capture_output=True, text=True, timeout=60,
        )
        out = json.loads(p.stdout)
        self.assertEqual((p.returncode, out["state"], self.active()), (2, "failed", 6), out)
        self.assertEqual(os.listdir(self.down), [])

    def test_unwritable_status_file_warns_without_failing_install(self):
        self.publish(6)
        self.run_check()
        bad_status = os.path.join(self.dir, "no_such_dir", "sub", "status.json")
        # Create a file blocking parent directory creation
        blocker = os.path.join(self.dir, "no_such_dir")
        with open(blocker, "w", encoding="utf-8") as f:
            f.write("x")
        p = subprocess.run(
            [sys.executable, "-I", "-B", os.path.join(SP, "wcos_update_install.py"),
             "--download-dir", self.down, "--store", self.store, "--keys", self.keys,
             "--status-file", bad_status],
            capture_output=True, text=True, timeout=120,
        )
        out = json.loads(p.stdout)
        self.assertEqual((p.returncode, out["state"], self.active()), (0, "installed", 6), p.stderr)
        self.assertIn("cannot save the result", p.stderr)

if __name__ == "__main__":
    unittest.main()
