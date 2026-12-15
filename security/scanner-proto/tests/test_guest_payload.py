#!/usr/bin/env python3
"""Cheap offline check of the slot-3 guest payload (guest/sec3-units): files, modes, script syntax,
and no contiguous EICAR string (it must be assembled at boot). No QEMU, no root."""
import os
import stat
import subprocess
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
GUEST = os.path.join(os.path.dirname(HERE), "guest")
UNITS = os.path.join(GUEST, "sec3-units")
SCRIPT = os.path.join(UNITS, "usr", "local", "sbin", "wcos-sec3")
SERVICE = os.path.join(UNITS, "etc", "systemd", "system", "wcos-sec3.service")
# Built from pieces so this test file holds no raw EICAR string either.
EICAR = b"".join((b"X5O!P%@AP[4\\PZX54(P^)7CC)7}", b"$EICAR-STANDARD-", b"ANTIVIRUS-TEST-FILE!$H+H*"))


class GuestPayload(unittest.TestCase):
    def test_files_and_modes(self):
        self.assertTrue(os.path.isfile(SCRIPT), SCRIPT)
        self.assertTrue(os.path.isfile(SERVICE), SERVICE)
        self.assertEqual(stat.S_IMODE(os.stat(SCRIPT).st_mode), 0o755)
        self.assertEqual(stat.S_IMODE(os.stat(SERVICE).st_mode), 0o644)
        self.assertTrue(os.path.isfile(os.path.join(GUEST, "README.md")))

    def test_script_and_unit(self):
        with open(SCRIPT) as f:
            self.assertTrue(f.readline().startswith("#!/bin/sh"))
        self.assertEqual(subprocess.run(["sh", "-n", SCRIPT], capture_output=True).returncode, 0)
        with open(SERVICE) as f:
            unit = f.read()
        self.assertIn("Type=oneshot", unit)
        self.assertIn("ExecStart=/usr/local/sbin/wcos-sec3", unit)
        self.assertIn("Before=wcos-selftest.service", unit)

    def test_no_raw_eicar_and_built_from_pieces(self):
        found = []
        for root, _, files in os.walk(GUEST):
            for name in files:
                p = os.path.join(root, name)
                with open(p, "rb") as f:
                    if EICAR in f.read():
                        found.append(p)
        self.assertEqual(found, [])
        with open(SCRIPT, "rb") as f:
            body = f.read()
        self.assertIn(b"printf '%s%s%s'", body)          # assembled at runtime in the guest
        self.assertIn(b"> $D/eicar.com", body)


if __name__ == "__main__":
    unittest.main(verbosity=1)
