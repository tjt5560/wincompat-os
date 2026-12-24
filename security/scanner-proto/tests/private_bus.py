#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""A throwaway private D-Bus daemon for tests: no system bus, no session bus, nothing left behind.

  bus = PrivateBus(); bus.start(); ... bus.address ...; bus.stop()

The daemon listens on a socket in a fresh temp dir and allows everything (it is only reachable by
this user). Tests that need the real system-bus policy include that file explicitly (extra_config).
"""
from __future__ import annotations

import os
import select
import shutil
import subprocess
import tempfile

CONFIG = """<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:path={sock}</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
{extra}
</busconfig>
"""


def available():
    """-> (True, "") or (False, why). Tests skip cleanly when this is False."""
    if not shutil.which("dbus-daemon"):
        return False, "dbus-daemon not installed"
    try:
        import dbus_next  # noqa: F401
    except ImportError:
        return False, "python3-dbus-next not installed"
    return True, ""


class PrivateBus:
    def __init__(self, extra_config: str = ""):
        self.extra = extra_config
        self.dir = self.proc = self.address = None

    def start(self, timeout: float = 10.0) -> str:
        self.dir = tempfile.mkdtemp(prefix="wcos-bus-")
        cfg = os.path.join(self.dir, "bus.conf")
        with open(cfg, "w") as f:
            f.write(CONFIG.format(sock=os.path.join(self.dir, "bus"), extra=self.extra))
        self.proc = subprocess.Popen(["dbus-daemon", "--config-file=" + cfg, "--nofork", "--nopidfile",
                                      "--print-address=1"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")})
        r, _, _ = select.select([self.proc.stdout], [], [], timeout)
        line = self.proc.stdout.readline().decode().strip() if r else ""
        if not line:
            err = b""
            if self.proc.poll() is not None:
                err = self.proc.stderr.read()
            self.stop()
            raise RuntimeError("private dbus-daemon did not start: " + err.decode(errors="replace")[:300])
        self.address = line
        return line

    def stop(self) -> None:
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait()
            for s in (self.proc.stdout, self.proc.stderr):
                if s:
                    s.close()
            self.proc = None
        if self.dir:
            shutil.rmtree(self.dir, True)
            self.dir = None

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc):
        self.stop()
