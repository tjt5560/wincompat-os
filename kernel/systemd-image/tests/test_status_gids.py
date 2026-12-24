#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""The image build gives wcos-users, and only that group, access to the security status. No root, no image."""
import json
import pathlib
import sys
import tempfile
import unittest

IMG = pathlib.Path(__file__).resolve().parents[1]
ROOT = IMG.parents[1]
sys.path.insert(0, str(IMG))
import set_status_gids as s  # noqa: E402

GROUP = "root:x:0:\nwcos-app:x:1001:\nwcos-users:x:991:wcos-user\n"
PASSWD = "root:x:0:0::/root:/bin/sh\nwcos-app:x:1001:1001::/var/lib/wcos-app:/usr/sbin/nologin\n"
SHIPPED = (ROOT / "security/scanner-proto/dbus/broker.guest.json").read_text()


class StatusGids(unittest.TestCase):
    def run_on(self, group=GROUP, passwd=PASSWD, config=SHIPPED):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        d = pathlib.Path(t.name)
        (d / "etc/wcos/security").mkdir(parents=True)
        (d / "etc/group").write_text(group)
        (d / "etc/passwd").write_text(passwd)
        path = d / "etc/wcos/security/broker.json"
        path.write_text(config)
        return s.main([str(d)]), path.read_text()

    def test_writes_the_looked_up_number_and_keeps_the_rest(self):
        for number in ("991", "987"):
            rc, out = self.run_on(GROUP.replace("991", number))
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out), {**json.loads(SHIPPED), "status_gids": [int(number)]})

    def test_broker_accepts_the_result(self):
        sys.path.insert(0, str(ROOT / "security/scanner-proto"))
        try:
            import wcos_dbus
        except ImportError as e:
            self.skipTest(f"broker module not importable here: {e}")
        cfg = wcos_dbus.Config.parse(self.run_on()[1].encode())
        self.assertEqual(cfg.status_gids, {991})

    def test_doubt_stops_the_build_and_leaves_the_config_alone(self):
        bad = {
            "missing group": dict(group="root:x:0:\n"),
            "listed twice": dict(group=GROUP + "wcos-users:x:990:\n"),
            "number not a number": dict(group=GROUP.replace("991", "x")),
            "root's number": dict(group="wcos-users:x:0:\n"),
            "shared number": dict(group=GROUP + "other:x:991:\n"),
            "app account is a member": dict(group=GROUP.replace("wcos-user\n", "wcos-user,wcos-app\n")),
            "app account's main group": dict(passwd=PASSWD.replace("1001:1001", "1001:991")),
            "broken config": dict(config="{"),
            "config not an object": dict(config="[]"),
        }
        for name, change in bad.items():
            with self.subTest(name):
                rc, out = self.run_on(**change)
                self.assertEqual(rc, 1)
                self.assertEqual(out, change.get("config", SHIPPED))

    def test_build_order_and_group_in_both_images(self):
        b = (IMG / "build-image.sh").read_text()
        step = b.index('set_status_gids.py" "$DIR"')
        self.assertLess(b.index('chroot "$DIR" systemd-sysusers'), step)
        self.assertLess(b.index('kernel/boot/install-security.sh" "$DIR"'), step)
        self.assertLess(step, b.index("mkfs.ext4 -q"))
        self.assertRegex(b, r"(?m)^set -[a-z]*e")
        self.assertIn('"$S/wcos-users.sysusers.conf"', b)
        for f in ("guest", "wine"):
            self.assertRegex((IMG / f / "wcos-users.sysusers.conf").read_text(), r"(?m)^g wcos-users -$")


    def test_preserves_gate_socket_settings_in_broker_config(self):
        cfg = {**json.loads(SHIPPED), "gate_socket": "/run/wcos-sec/gate.sock", "gate_allow_uids": [0]}
        rc, out = self.run_on(config=json.dumps(cfg, indent=2) + "\n")
        self.assertEqual(rc, 0)
        parsed = json.loads(out)
        self.assertEqual(parsed["status_gids"], [991])
        self.assertEqual(parsed["gate_socket"], "/run/wcos-sec/gate.sock")
        self.assertEqual(parsed["gate_allow_uids"], [0])

if __name__ == "__main__":
    unittest.main()
