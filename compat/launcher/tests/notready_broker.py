#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Test double for Security's fake broker that can also answer org.wcos.Security1.Error.NotReady (Compat, test only).

Security's security/scanner-proto/tests/fake_broker.py has no NotReady mode and is not edited here. This wrapper imports
it, adds the mode "not-ready" (the Scan call gets the NotReady error, matching the broker's NotReady startup behavior while its engine
loads) and otherwise behaves like the fake. Same command line as fake_broker.py:
  notready_broker.py --spawn-bus --mode not-ready,not-ready,clean
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FAKE_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(HERE))), "security", "scanner-proto", "tests")
sys.path.insert(0, FAKE_DIR)

import fake_broker as fb  # noqa: E402
from dbus_next import Message  # noqa: E402

fb.MODES = tuple(fb.MODES) + ("not-ready",)
_orig_scan = fb.FakeBroker._scan


def _scan(self, msg, fds):
    if self.modes[0] == "not-ready":
        mode = self.next_mode()
        self._record({"member": "Scan", "mode": mode, "signature": msg.signature})
        return Message.new_error(msg, fb.ERR + "NotReady", "fake broker: the scan engine is still loading")
    return _orig_scan(self, msg, fds)


fb.FakeBroker._scan = _scan

if __name__ == "__main__":
    sys.exit(fb.main())
