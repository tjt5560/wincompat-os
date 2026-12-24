#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Measure how long the broker takes from process start to (1) owning the bus name and (2) its first real
verdict, on a private bus with the real sandboxed engine (no QEMU, no root). The broker's own timing log lines
(BUS-NAME owned ms=, ENGINE ready ms=) are printed too when the code under test has them.

  measure_broker_start.py [--dir DIR] [--runs N]     DIR holds the broker modules (default: the tree this file is in)
"""
import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import dbus_helpers as dh  # noqa: E402
import private_bus  # noqa: E402
from dbus_next import MessageType  # noqa: E402


def once(code_dir, bus, target):
    cfg = os.path.join(target, "cfg.json")
    with open(cfg, "w") as f:
        json.dump({"allow_uids": [os.getuid()]}, f)
    f1 = os.path.join(target, "f.txt")
    with open(f1, "w") as f:
        f.write("harmless\n")
    env = {"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1", "LANG": "C.UTF-8"}
    t0 = time.monotonic()
    p = subprocess.Popen([sys.executable, os.path.join(code_dir, "wcos_dbus.py"), "serve", "--address", bus.address,
                          "--config", cfg], stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, env=env)
    c = dh.Client(bus.address)
    try:
        name = verdict = None
        fd = os.open(f1, os.O_RDONLY)
        while time.monotonic() - t0 < 120:
            if name is None:
                r = c.get("State")
                if r.message_type == MessageType.METHOD_RETURN:
                    name = time.monotonic() - t0
            else:
                r = c.scan(fd, {"exe_path": f1}, timeout=60)
                if r.message_type == MessageType.METHOD_RETURN:
                    verdict = time.monotonic() - t0
                    break
                time.sleep(0.02)
            if name is None:
                time.sleep(0.005)
        os.close(fd)
        ready = p.stdout.readline().decode().startswith("READY")
        p.send_signal(signal.SIGTERM)
        p.wait(20)
        err = p.stderr.read().decode()
        m1, m2 = re.search(r"BUS-NAME owned ms=(\d+)", err), re.search(r"ENGINE ready ms=(\d+)", err)
        return {"name_ms": round(name * 1000), "verdict_ms": round(verdict * 1000), "ready_line": ready,
                "log_name_ms": int(m1.group(1)) if m1 else None, "log_engine_ms": int(m2.group(1)) if m2 else None}
    finally:
        c.close()
        if p.poll() is None:
            p.kill()
        p.stdout.close()
        p.stderr.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=os.path.dirname(HERE))
    ap.add_argument("--runs", type=int, default=5)
    a = ap.parse_args()
    with private_bus.PrivateBus() as bus:
        tmp = tempfile.mkdtemp(prefix="wcos-measure-")
        try:
            rows = [once(a.dir, bus, tmp) for _ in range(a.runs)]
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    for r in rows:
        print(json.dumps(r))
    for k in ("name_ms", "verdict_ms"):
        v = sorted(r[k] for r in rows)
        print(f"{k}: min={v[0]} median={v[len(v) // 2]} max={v[-1]}")


if __name__ == "__main__":
    main()
