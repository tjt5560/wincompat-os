#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Update check against a stand-in HTTPS server on this machine (127.0.0.1). No other host is contacted.

The stand-in keeps the raw bytes of every request. The program runs as a real child process; an audit
hook inside it reports every socket call, so "no request" means no socket and no name lookup either."""
import http.client
import json
import os
import re
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SP = os.path.dirname(HERE)
sys.path[:0] = [SP, HERE]
import definitions as d  # noqa: E402
import defs_fixtures as fx  # noqa: E402
import wcos_update_check as u  # noqa: E402
import wcos_update_install as i  # noqa: E402

PROG = os.path.join(SP, "wcos_update_check.py")
HOOKED = """import runpy, sys
def hook(event, args):
    if event.startswith("socket."): sys.stderr.write("NET " + event + "\\n")
sys.addaudithook(hook)
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
"""


class StandIn:
    def __init__(self, root, cert, key):
        self.root, self.requests, self.hellos, self.connections = root, [], [], 0
        self.answer = None                  # callable(name) -> raw response bytes, or None for the real file
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(cert, key)
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            self.connections += 1
            try:
                c.settimeout(10)
                self.hellos.append(c.recv(65536, socket.MSG_PEEK))
                with self.ctx.wrap_socket(c, server_side=True) as t:
                    raw = b""
                    while b"\r\n\r\n" not in raw:
                        part = t.recv(65536)
                        if not part:
                            break
                        raw += part
                    self.requests.append(raw)
                    name = raw.split(b" ")[1].decode().removeprefix("/defs/") if raw else ""
                    if self.answer:
                        t.sendall(self.answer(name))
                    else:
                        with open(os.path.join(self.root, name), "rb") as f:
                            body = f.read()
                        t.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nSet-Cookie: id=abc123\r\n"
                                  b"ETag: \"track-me\"\r\n\r\n" % len(body) + body)
            except OSError:
                pass
            finally:
                c.close()

    def close(self):
        self.sock.close()


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.top = tempfile.mkdtemp(prefix="wcos-update-check-")
        cls.addClassCleanup(shutil.rmtree, cls.top, ignore_errors=True)
        cls.cert, cls.certkey = (os.path.join(cls.top, n) for n in ("cert.pem", "cert.key"))
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-keyout", cls.certkey, "-out", cls.cert, "-days", "2", "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=DNS:localhost"], check=True, capture_output=True)
        cls.key = fx.TestKey()

    def setUp(self):
        self.dir = tempfile.mkdtemp(dir=self.top)
        self.setting, self.keys, self.www, self.store = (os.path.join(self.dir, n) for n in ("setting", "keys", "www", "store"))
        for p in (self.setting, self.www, self.store):
            os.mkdir(p)
        self.key.write_pub(self.keys)
        self.publish(5)
        self.server = StandIn(self.www, self.cert, self.certkey)
        self.addCleanup(self.server.close)
        self.url = f"https://localhost:{self.server.port}/defs"

    def publish(self, seq, **kw):
        now = int(time.time())
        kw = {"created": now - 3600, "expires": now + 30 * fx.DAY, **kw}
        fx.make_set(self.www, kw.pop("key", self.key), sequence=seq, **kw)

    def installed(self, seq):
        with open(os.path.join(self.store, "state.json"), "w") as f:
            json.dump({"v": 1, "active": "A", "previous": None, "highest_sequence": seq, "last_time": 0,
                       "slots": {"A": {"sequence": seq}}}, f)

    def cli(self, *args, env=None, trust=True):
        e = {"PATH": os.environ["PATH"], "PYTHONDONTWRITEBYTECODE": "1", **(env or {})}
        if trust:
            e["SSL_CERT_FILE"] = self.cert
        p = subprocess.run([sys.executable, "-c", HOOKED, PROG, *args, "--setting-dir", self.setting, "--store", self.store,
                            "--keys", self.keys], env=e, capture_output=True, text=True, timeout=90)
        self.assertIn(p.returncode, (0, 2), p.stderr)
        self.net = [x for x in p.stderr.splitlines() if x.startswith("NET ")]
        return p.returncode, json.loads(p.stdout)

    def mirror(self):
        self.assertEqual(self.cli("mirror", self.url)[0], 0)

    def put(self, text):
        with open(os.path.join(self.setting, u.SETTING_NAME), "w") as f:
            f.write(text)

    def assertSilent(self):
        self.assertEqual(self.net, [])
        time.sleep(0.05)
        self.assertEqual((self.server.connections, self.server.requests), (0, []))


class TestRequest(Base):
    def expected(self):
        return [(f"GET /defs/{n} HTTP/1.1\r\nHost: localhost:{self.server.port}\r\nUser-Agent: WCOS-Update-Check\r\n"
                 "Connection: close\r\n\r\n").encode() for n in ("manifest.sig", "manifest.json")]

    def test_whole_request_is_the_fixed_text(self):
        self.mirror()
        rc, out = self.cli("run")
        self.assertEqual((rc, out["state"], out["version"]), (0, "update_available", "2026.12.5"))
        self.assertEqual(self.server.requests, self.expected())
        self.assertEqual(self.server.connections, 2)
        self.assertIn("NET socket.connect", self.net)       # proves the hook would see a request

    def test_different_people_send_identical_bytes(self):
        self.mirror()
        seen = []
        for who, tz, seq in (("alice-canary", "Asia/Tokyo", 0), ("bob-canary", "America/Toronto", 4)):
            self.installed(seq)
            home = os.path.join(self.dir, who)
            os.mkdir(home)
            with open(os.path.join(home, ".netrc"), "w") as f:
                f.write(f"machine localhost login {who} password {who}\n")
            os.chmod(f.name, 0o600)
            del self.server.requests[:], self.server.hellos[:]
            env = {"HOME": home, "USER": who, "LOGNAME": who, "HOSTNAME": who, "TZ": tz, "LANG": "ja_JP.UTF-8",
                   "https_proxy": "http://127.0.0.1:9", "HTTPS_PROXY": "http://127.0.0.1:9"}
            self.assertEqual(self.cli("run", env=env)[1]["state"], "update_available")
            seen.append(list(self.server.requests))
            hello = b"".join(self.server.hellos)
            self.assertIn(b"localhost", hello)              # the server name is the only name in it
            for word in (who, socket.gethostname()):
                self.assertNotIn(word.encode(), hello)
        self.assertEqual(seen[0], seen[1])
        self.assertEqual(seen[0], self.expected())

    def test_nothing_from_an_earlier_answer_comes_back(self):
        """The stand-in sets a cookie and an ETag every time; the next check must not repeat either."""
        self.mirror()
        self.cli("run"), self.cli("run")
        self.assertEqual(self.server.requests, self.expected() * 2)
        self.assertEqual(os.listdir(self.setting), [u.SETTING_NAME])

    def test_redirect_is_not_followed(self):
        self.mirror()
        other = StandIn(self.www, self.cert, self.certkey)
        self.addCleanup(other.close)
        self.server.answer = lambda n: (f"HTTP/1.1 302 Found\r\nLocation: https://localhost:{other.port}/x?id=1\r\n"
                                        "Content-Length: 0\r\n\r\n").encode()
        rc, out = self.cli("run")
        self.assertEqual((rc, out["code"], other.connections, self.server.connections), (2, "server_answer", 0, 1))


class TestOff(Base):
    def test_default_is_on(self):
        self.assertEqual(self.cli("settings"), (0, {"mode": "automatic", "mirror": None}))

    def test_off_means_no_request_at_all(self):
        self.mirror()
        self.assertEqual(self.cli("off")[1], {"mode": "off", "mirror": self.url})
        self.assertEqual(self.net, [])
        for command in ("run", "now"):
            rc, out = self.cli(command)
            self.assertEqual((rc, out["state"]), (0, "off"))
            self.assertSilent()
        self.cli("automatic")
        self.assertEqual(self.cli("run")[1]["state"], "update_available")
        self.assertEqual(self.server.connections, 2)

    def test_manual_asks_only_when_pressed(self):
        self.mirror()
        self.cli("manual")
        self.assertEqual(self.cli("run")[1]["state"], "manual")
        self.assertSilent()
        self.assertEqual(self.cli("now")[1]["state"], "update_available")

    def test_turning_off_between_the_two_requests_stops_the_second(self):
        self.mirror()
        asked = []

        def get(source, name, limit):
            asked.append(name)
            u.change_setting(self.setting, "off")
            return b""
        self.assertEqual(u.check(self.setting, self.store, self.keys, get=get)["state"], "setting_changed")
        self.assertEqual(asked, ["manifest.sig"])

    def test_damaged_setting_means_no_request_and_off_repairs_it(self):
        good = json.dumps({"mode": "automatic", "mirror": self.url})
        for text in ("", "{", "[]", "null", good[:-1], '{"mode":"on","mirror":null}', '{"mode":["off"],"mirror":null}',
                     good.replace("}", ',"x":1}'), '{"mode":"off","mode":"automatic","mirror":null}', "[" * 4000,
                     good + " " * 5000, good.replace("https", "http")):
            self.put(text)
            rc, out = self.cli("run")
            self.assertEqual((rc, out["code"]), (2, "setting_unreadable"), text[:60])
            self.assertSilent()
        self.assertEqual(self.cli("off"), (0, {"mode": "off", "mirror": None}))
        os.remove(os.path.join(self.setting, u.SETTING_NAME))
        for make in (lambda p: os.symlink("/dev/null", p), os.mkfifo, os.mkdir):
            p = os.path.join(self.setting, u.SETTING_NAME)
            make(p)
            self.assertEqual(self.cli("run")[1]["code"], "setting_unreadable")
            self.assertSilent()
            os.rmdir(p) if os.path.isdir(p) else os.remove(p)
        os.rmdir(self.setting)
        self.assertEqual(self.cli("run")[1]["code"], "setting_unreadable")
        self.assertSilent()

    def test_as_shipped_there_is_no_server(self):
        self.assertEqual(u.OFFICIAL_SOURCE, "")
        self.assertEqual(self.cli("run")[1]["state"], "no_server_chosen")
        self.assertSilent()

    def test_no_key_or_unreadable_store_means_no_request(self):
        self.mirror()
        with open(os.path.join(self.store, "state.json"), "w") as f:
            f.write("{")
        self.assertEqual(self.cli("run")[1]["code"], "corrupt")
        self.assertSilent()
        shutil.rmtree(self.keys)
        os.mkdir(self.keys)
        self.assertEqual(self.cli("run")[1]["code"], "unknown_key")
        self.assertSilent()

    def test_addresses_that_could_carry_an_id_are_refused(self):
        for bad in ("http://localhost/", "https://me:pw@localhost/", "https://localhost/?id=7", "https://localhost/#7",
                    "https://localhost/a/../b", "https://localhost:0/", "https://localhost:99999/", "https://", "ftp://x/",
                    "https://localhost/a\r\nCookie:x", "https://localhost/a\n", "https://localhost/%41", "https://a b/"):
            self.assertEqual(self.cli("mirror", bad)[1].get("code"), "bad_source", bad)
            self.assertEqual(self.net, [])
        self.assertEqual(os.listdir(self.setting), [])


class TestAnswer(Base):
    def setUp(self):
        super().setUp()
        self.mirror()

    def fails(self, code, **kw):
        rc, out = self.cli("run", **kw)
        self.assertEqual((rc, out["state"], out["code"]), (2, "failed", code), out)

    def test_compare_with_installed(self):
        self.installed(5)
        self.assertEqual(self.cli("run")[1]["state"], "up_to_date")
        self.installed(6)
        self.fails("rollback")

    def test_untrusted_answers(self):
        now = int(time.time())
        self.fails("not_secure", trust=False)
        self.assertEqual(self.server.requests, [b""] if self.server.requests else [])   # nothing was said to it
        self.publish(6, sign=False)
        self.fails("bad_signature")
        self.publish(6, key=fx.TestKey())
        self.fails("unknown_key")
        self.publish(6, created=now - 40 * fx.DAY, expires=now - 60)
        self.fails("expired")
        self.publish(6, created=now + 3 * fx.DAY, expires=now + 9 * fx.DAY)
        self.fails("not_yet_valid")

    def test_bad_server_answers(self):
        ok = b"HTTP/1.1 200 OK\r\n"
        for raw, code in ((b"HTTP/1.1 404 No\r\nContent-Length: 0\r\n\r\n", "server_answer"),
                          (ok + b"Content-Length: 9000\r\n\r\n" + b"x" * 9000, "server_answer"),
                          (ok + b"Content-Length: 200\r\n\r\nshort", "server_answer"),
                          (ok + b"Transfer-Encoding: chunked\r\n\r\nzz\r\n", "unreachable"),
                          (b"rubbish\r\n\r\n", "unreachable"), (b"", "unreachable")):
            self.server.answer = lambda n, raw=raw: raw
            rc, out = self.cli("run")
            self.assertEqual((rc, out.get("code")), (2, code), raw[:60])
        self.server.close()
        self.fails("unreachable")

    def test_endless_answer_is_cut_off(self):
        def drip(name):
            time.sleep(3)
            return b""
        self.server.answer = drip
        p = subprocess.run([sys.executable, "-B", "-c", "import sys; sys.path.insert(0, sys.argv.pop(1)); import wcos_update_check as u; "
                            "u.TOTAL_TIMEOUT = 1; sys.exit(u.main(sys.argv[1:]))", SP, "run", "--setting-dir", self.setting,
                            "--store", self.store, "--keys", self.keys], env={"PATH": os.environ["PATH"], "SSL_CERT_FILE": self.cert},
                           capture_output=True, text=True, timeout=30)
        self.assertEqual((p.returncode, json.loads(p.stdout)["message"]), (2, "the server took too long"), p.stderr)

    def test_status_file(self):
        f = os.path.join(self.dir, "status.json")
        self.assertEqual(self.cli("run", "--status-file", f)[0], 0)
        with open(f) as h:
            s = json.load(h)
        self.assertEqual((s["state"], set(s)), ("update_available", {"state", "version", "checked_at"}))
        self.assertEqual(stat.S_IMODE(os.stat(f).st_mode) & 0o007, 0)


class TestUnits(unittest.TestCase):
    def read(self, n):
        with open(os.path.join(SP, "systemd", "wcos-update-check." + n)) as f:
            return f.read()

    def test_units(self):
        s, t = self.read("service"), self.read("timer")
        self.assertRegex(s, r"(?m)^User=wcos-update$")
        self.assertRegex(s, r"(?m)^ExecStart=/usr/bin/python3 -I -B /usr/lib/wcos/security/wcos_update_check\.py run ")
        self.assertRegex(s, r"(?m)^ProtectSystem=strict$")
        self.assertEqual(re.findall(r"(?m)^ReadWritePaths=(.*)$", s), ["-" + u.SETTING_DIR])
        self.assertIn(f"--download-dir {i.DOWNLOAD_DIR}\n", s)
        self.assertIn(f"PathExists={u.SETTING_DIR}/{u.REQUEST_NAME}\n", self.read("path"))
        self.assertRegex(t, r"(?m)^RandomizedDelaySec=1h$")
        self.assertIn(f"d {u.SETTING_DIR} 2770 root wcos-users", self.read("tmpfiles.conf"))
        self.assertRegex(self.read("sysusers.conf"), r"(?m)^u wcos-update ")
        limit = int(re.search(r"TimeoutStartSec=(\d+)s", s)[1])
        self.assertGreater(limit, u.TOTAL_TIMEOUT + u.DOWNLOAD_TIMEOUT)

    @unittest.skipUnless(shutil.which("systemd-analyze"), "no systemd-analyze")
    def test_systemd_accepts_them(self):
        paths = [os.path.join(SP, "systemd", "wcos-update-check." + n) for n in ("service", "timer", "path")]
        paths += [os.path.join(SP, "systemd", "wcos-update-install." + n) for n in ("service", "path")]
        p = subprocess.run(["systemd-analyze", "verify", "--man=no", *paths], capture_output=True, text=True)
        self.assertNotIn("wcos-update-", p.stderr)



class TestZeroPiiAndOptOutEdgeCases(Base):
    """Hardening tests for opt-out/install-request races, mid-download opt-out, and zero-PII downloads."""

    def test_install_command_in_off_mode_and_stale_request_file_stay_silent(self):
        self.mirror()
        self.assertEqual(self.cli("off")[0], 0)
        rc, out = self.cli("install")
        self.assertEqual((rc, out["state"]), (0, "off"))
        self.assertFalse(os.path.exists(os.path.join(self.setting, u.REQUEST_NAME)))
        self.assertSilent()

        # Even if a stale 'requested' marker exists when mode is 'off', run must make zero network calls.
        with open(os.path.join(self.setting, u.REQUEST_NAME), "w", encoding="utf-8") as f:
            f.write("")
        rc, out = self.cli("run")
        self.assertEqual((rc, out["state"]), (0, "off"))
        self.assertFalse(os.path.exists(os.path.join(self.setting, u.REQUEST_NAME)))
        self.assertSilent()

    def test_manual_install_request_runs_once_then_returns_silent(self):
        self.mirror()
        self.assertEqual(self.cli("manual")[0], 0)
        rc, out = self.cli("install")
        self.assertEqual((rc, out["state"]), (0, "requested"))
        self.assertSilent()
        rc, out = self.cli("run")
        self.assertEqual((rc, out["state"]), (0, "update_available"))
        self.assertEqual(self.server.connections, 2)
        # Second run with no new request must be silent.
        del self.server.requests[:]
        self.server.connections = 0
        rc, out = self.cli("run")
        self.assertEqual((rc, out["state"]), (0, "manual"))
        self.assertSilent()

    def test_opt_out_mid_download_aborts_and_cleans_staging(self):
        self.mirror()
        dl_dir = os.path.join(self.dir, "dl")
        os.mkdir(dl_dir)
        fetched = []

        def fake_get(source, name, limit):
            fetched.append(name)
            with open(os.path.join(self.www, name), "rb") as f:
                data = f.read()
            # Flip setting to 'off' right after manifest.json is fetched, before downloading rule files.
            if name == "manifest.json":
                u.change_setting(self.setting, "off")
            return data

        out = u.check(self.setting, self.store, self.keys, get=fake_get, download_dir=dl_dir)
        self.assertEqual(out["state"], "setting_changed")
        self.assertEqual(fetched, ["manifest.sig", "manifest.json"])
        self.assertFalse(os.path.exists(os.path.join(dl_dir, "ready")))
        self.assertFalse(os.path.exists(os.path.join(dl_dir, "set")))

    def test_download_requests_are_identical_zero_pii_and_reject_overlong_or_non_ascii_urls(self):
        self.mirror()
        dl_a = os.path.join(self.dir, "dl_a")
        dl_b = os.path.join(self.dir, "dl_b")
        os.mkdir(dl_a)
        os.mkdir(dl_b)

        seen = []
        for who, tz, seq, dl in (
            ("canary-user-one", "Pacific/Auckland", 0, dl_a),
            ("canary-user-two", "America/Toronto", 4, dl_b),
        ):
            self.installed(seq)
            del self.server.requests[:]
            env = {
                "USER": who,
                "LOGNAME": who,
                "HOSTNAME": f"{who}-host",
                "TZ": tz,
                "LANG": "fr_CA.UTF-8",
                "https_proxy": "http://127.0.0.1:9",
            }
            rc, out = self.cli("run", "--download-dir", dl, env=env)
            self.assertEqual((rc, out["state"]), (0, "downloaded"))
            self.assertTrue(os.path.exists(os.path.join(dl, "ready")))
            seen.append(list(self.server.requests))
            for req in self.server.requests:
                self.assertNotIn(who.encode(), req)
                self.assertNotIn(b"Cookie:", req)
                self.assertNotIn(b"If-None-Match:", req)
                self.assertIn(b"User-Agent: WCOS-Update-Check\r\n", req)
        # All requests (manifest + every definition file) are byte-for-byte identical across users & installed versions.
        self.assertEqual(seen[0], seen[1])
        self.assertGreater(len(seen[0]), 2)

        # Overlong (>512 chars), non-ASCII, and bracketed/query URLs are rejected without network calls.
        for bad in (
            "https://localhost/" + "a" * 510,
            "https://localhöst/defs",
            "https://[::1]/defs",
            "https://localhost/defs?token=1",
        ):
            rc, out = self.cli("mirror", bad)
            self.assertEqual((rc, out.get("code")), (2, "bad_source"), bad)
            self.assertEqual(self.net, [])

if __name__ == "__main__":
    unittest.main()
