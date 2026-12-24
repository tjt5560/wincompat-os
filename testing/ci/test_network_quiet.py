# SPDX-License-Identifier: MPL-2.0
"""Unit tests for testing/smoke/network_quiet.py on made-up recordings. No guest is booted."""
import json
import pathlib
import re
import struct
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "smoke"))
import network_quiet as n  # noqa: E402

g = n.g
ME = bytes.fromhex(g.MAC.replace(":", ""))
LOG = "".join(f"[  9.1] NETWORK-GUEST: CHECK {c} PASS - fine\r\n" for c in g.CHECKS) + "WCOS-SYSTEMD-OK\r\n"


def eth(kind, body, src=ME):
    return b"\xff" * 6 + src + struct.pack("!H", kind) + body


def ip4(proto, to, body, **kw):
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 0, 0, 64, proto, 0, bytes([10, 0, 2, 15]),
                       bytes(map(int, to.split("."))))
    return eth(0x0800, head + body, **kw)


def ip6(proto, body):
    return eth(0x86DD, struct.pack("!IHBB", 6 << 28, len(body), proto, 255) + b"\0" * 16 + b"\xff\x02" + b"\0" * 14 + body)


def udp(to, port, data, **kw):
    return ip4(17, to, struct.pack("!HHHH", 4000, port, 8 + len(data), 0) + data, **kw)


def tcp(to, port, **kw):
    return ip4(6, to, struct.pack("!HH", 4000, port) + b"\0" * 16, **kw)


def lookup(name):
    q = b"\0" * 12 + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0\0\1\0\1"
    return udp("192.0.2.53", 53, q)


def mark(name):
    return udp(g.HOST, g.MARK_PORT, g.MARK + name.encode())


def pcap(packets):
    return struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65536, 1) + b"".join(
        struct.pack("<IIII", 0, 0, len(p), len(p)) + p for p in packets)


ARP, ROUTER = eth(0x0806, b"\0" * 28), ip6(58, b"\x85" + b"\0" * 7)
GROUPS = ip6(0, b"\x3a\0\x05\x02\0\0\1\0" + b"\x8f" + b"\0" * 7)
GOOD = {"early": [ARP, ROUTER, GROUPS], "off": [ARP], "default": [], "manual": [],
        "control-name": [lookup(g.SERVER_NAME)], "control-address": [tcp(g.HOST, 4443)], "end": []}


def recording(**change):
    packets = []
    for name, sent in GOOD.items():
        packets += ([] if name == "early" else [mark(name)] * 3) + change.get(name.replace("-", "_"), sent)
    return pcap(packets)


class Judge(unittest.TestCase):
    def bad(self, text, log=LOG, data=None):
        problems = n.judge(log, recording() if data is None else data)
        self.assertTrue(any(text in p for p in problems), problems)

    def test_quiet_system_passes(self):
        self.assertEqual(n.judge(LOG, recording()), [])

    def test_anything_sent_in_a_quiet_phase_fails(self):
        for name in ("early", "off", "default", "manual", "end"):
            for packet, text in ((lookup("example.com"), "example.com"), (tcp("192.0.2.1", 443), "port 443"),
                                 (udp("192.0.2.1", 123, b"x" * 48), "UDP to 192.0.2.1 port 123"),
                                 (ip4(1, "192.0.2.1", b"\x08" + b"\0" * 7), "protocol 1"),
                                 (ip6(58, b"\x80" + b"\0" * 7), "protocol 58"), (eth(0x88CC, b"\0" * 20), "0x88cc")):
                with self.subTest(phase=name, what=text):
                    self.bad(f"({name}): ", data=recording(**{name: [packet]}))
                    self.bad(text, data=recording(**{name: [packet]}))

    def test_packets_to_the_guest_do_not_count(self):
        self.assertEqual(n.judge(LOG, recording(off=[tcp("10.0.2.15", 443, src=b"\x52" * 6)])), [])

    def test_a_deaf_recording_fails(self):
        self.bad("name lookup isn't", data=recording(control_name=[]))
        self.bad("name lookup isn't", data=recording(control_name=[lookup("other.invalid")]))
        self.bad("connection isn't", data=recording(control_address=[]))

    def test_missing_or_damaged_recording_fails(self):
        self.assertIn("no recording", n.judge(LOG, None))
        self.bad("not a pcap", data=b"")
        self.bad("cut short", data=recording()[:-5])
        self.bad("phases in the recording", data=pcap([mark("off"), mark("end")]))

    def test_guest_checks_must_all_run_once_and_pass(self):
        self.bad("off-timer: did not run", log=LOG.replace("CHECK off-timer", "CHECKED"))
        self.bad("off-timer: fine", log=LOG.replace("off-timer PASS", "off-timer FAIL"))
        self.bad("more than once", log=LOG + LOG)
        self.bad("self-test", log=LOG.replace("WCOS-SYSTEMD-OK", ""))


class Wiring(unittest.TestCase):
    def test_guest_reports_every_check_it_promises(self):
        source = (n.GUEST / "guest_network.py").read_text()
        self.assertEqual(set(re.findall(r'(?:report|expect)\("([a-z-]+)"', source)), set(g.CHECKS))
        self.assertEqual(set(re.findall(r'\bphase\("([a-z-]+)"\)', source)), {*g.QUIET, *g.CONTROL, "end"})

    def test_the_real_program_accepts_the_setting_and_key(self):
        with tempfile.TemporaryDirectory() as t:
            t = pathlib.Path(t)
            n.payload(t)
            prog = [sys.executable, "-B", str(n.ROOT / "security/scanner-proto/wcos_update_check.py")]
            args = ["--setting-dir", str((t / str(g.SETTING)[1:]).parent), "--keys", str(t / "usr/lib/wcos/security/keys"),
                    "--store", str(t / "none")]

            def ask(*cmd):
                return json.loads(subprocess.run(prog + [*cmd, *args], capture_output=True, text=True).stdout)
            self.assertEqual(ask("run")["state"], "off")
            self.assertEqual(ask("now")["state"], "off")
            ask("automatic")
            ask("mirror", "https://127.0.0.1:1/defs")
            self.assertEqual(ask("run")["code"], "unreachable")     # it got past the key and tried

    def test_skips_without_an_image(self):
        r = subprocess.run([sys.executable, "-B", n.__file__], capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"})
        self.assertEqual((r.returncode, r.stdout[:5]), (77, "SKIP:"))



    def test_run_to_file_does_not_hang_on_background_child_stdio(self):
        rc, out, err = g.run_to_file(
            sys.executable, "-c",
            "import subprocess, sys; subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(10)']); print('done')",
            limit=5,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(out, "done")



    def test_windows_app_expects_hello_min_exit_42(self):
        src = (n.ROOT / "testing/smoke/network/guest_network.py").read_text()
        self.assertIn("report(\"windows-app\", rc == 42", src)


if __name__ == "__main__":
    unittest.main()
