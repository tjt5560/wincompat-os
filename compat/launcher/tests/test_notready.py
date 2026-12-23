#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Host tests for the NotReady retry of the scan-hook client (compat/launcher/wcos_scan.py, used by wcos-scan-step).

NotReady (org.wcos.Security1.Error.NotReady, Security's startup-not-ready error) means the engine is still loading. The client waits and
retries for at most 5 s in total, then blocks with "scan engine starting". It never allows.
Uses the Compat test double notready_broker.py (Security's fake broker plus a not-ready mode) on a private dbus-daemon.
Cases SKIP with a reason if dbus-daemon or dbus-next is missing. Ends with "test_notready: OK" or "FAILED (n)".
"""
import importlib.machinery, importlib.util, os, queue, shutil, subprocess, sys, tempfile, threading, time
import pathlib

HERE = os.path.dirname(os.path.abspath(__file__))
LAUNCHER = os.path.dirname(HERE)
DOUBLE = os.path.join(HERE, "notready_broker.py")
STEP = os.path.join(LAUNCHER, "wcos-scan-step")
failures, skips = [], []
tmp = tempfile.mkdtemp(prefix="wcos-notready-test-")


def case(name, ok, detail=""):
    print("NOTREADY-CASE %s: %s" % (name, "PASS" if ok else "FAIL (%s)" % detail))
    if not ok:
        failures.append(name)


loader = importlib.machinery.SourceFileLoader("wcos_scan", os.path.join(LAUNCHER, "wcos_scan.py"))
spec = importlib.util.spec_from_loader("wcos_scan", loader)
SC = importlib.util.module_from_spec(spec)
loader.exec_module(SC)

exe = os.path.join(tmp, "a.exe")
with open(exe, "wb") as f:
    f.write(b"MZ" + b"\0" * 126)


class Double:
    def __init__(self, mode):
        self.log = os.path.join(tmp, "log-%d.jsonl" % len(os.listdir(tmp)))
        self.p = subprocess.Popen([sys.executable, DOUBLE, "--spawn-bus", "--mode", mode, "--log", self.log],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.q = queue.Queue()
        threading.Thread(target=lambda: [self.q.put(l.rstrip("\n")) for l in self.p.stdout], daemon=True).start()
        first, ready = self.q.get(timeout=15), self.q.get(timeout=15)
        assert first.startswith("WCOS_SECURITY_BUS_ADDRESS=") and ready == "READY", (first, ready)
        self.address = first.split("=", 1)[1]

    def scans(self):
        if not os.path.exists(self.log):
            return 0
        with open(self.log) as f:
            return sum(1 for l in f if '"Scan"' in l)

    def stop(self):
        self.p.terminate()
        try:
            self.p.wait(10)
        except subprocess.TimeoutExpired:
            self.p.kill()
            self.p.wait()
        for stream in (self.p.stdin, self.p.stdout, self.p.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass


def prescan(address):
    hook = SC.ScanHook(exe, {"exe_path": exe, "purpose": SC.PURPOSE}, address, 10)
    t0 = time.monotonic()
    try:
        hook.prescan()
        return "clean", hook.calls, time.monotonic() - t0, ""
    except SC.Blocked as b:
        return "blocked", hook.calls, time.monotonic() - t0, b.reason
    finally:
        hook.close()


why = None
if not shutil.which("dbus-daemon"):
    why = "dbus-daemon not installed"
else:
    try:
        import dbus_next  # noqa: F401
    except ImportError:
        why = "dbus-next not importable"

case("budget-is-5s", SC.NOTREADY_BUDGET == 5.0, repr(SC.NOTREADY_BUDGET))
if why:
    for n in ("notready-then-clean", "notready-forever-blocks", "notready-then-malicious-blocks", "step-notready-forever-blocks"):
        print("NOTREADY-CASE %s: SKIP (%s)" % (n, why))
        skips.append(n)
else:
    d = Double("not-ready,not-ready,not-ready,clean")
    try:
        res, calls, dt, reason = prescan(d.address)
        case("notready-then-clean", res == "clean" and calls == 4 and dt < 5.0, "res=%s calls=%d dt=%.2f %s" % (res, calls, dt, reason))
    finally:
        d.stop()
    d = Double("not-ready")
    try:
        res, calls, dt, reason = prescan(d.address)
        case("notready-forever-blocks", res == "blocked" and reason == "scan engine starting" and 4.5 <= dt <= 7.5 and calls >= 5,
             "res=%s reason=%s calls=%d dt=%.2f" % (res, reason, calls, dt))
    finally:
        d.stop()
    d = Double("not-ready,malicious")
    try:
        res, calls, dt, reason = prescan(d.address)
        case("notready-then-malicious-blocks", res == "blocked" and reason.startswith("detected ("), "res=%s reason=%s" % (res, reason))
    finally:
        d.stop()
    # the scan step: outside a scope it blocks before scanning, so drive its hook path in-process with a fake scope file
    d = Double("not-ready")
    try:
        cg = os.path.join(tmp, "cg")
        pathlib.Path(cg).write_text("0::/wcos.slice/app-abc123.scope\n")
        l2 = importlib.machinery.SourceFileLoader("wcos_scan_step", STEP)
        ST = importlib.util.module_from_spec(importlib.util.spec_from_loader("wcos_scan_step", l2))
        l2.exec_module(ST)
        import io, contextlib
        err = io.StringIO()
        ran = []
        t0 = time.monotonic()
        with contextlib.redirect_stderr(err):
            rc = ST.run(["abc123", exe, "--", "/bin/true"], execv=lambda p, a: ran.append(p), cgroup_file=cg,
                        bus=(d.address, 10), environ={}, S=SC)
        dt = time.monotonic() - t0
        case("step-notready-forever-blocks", rc == 126 and not ran and "scan engine starting" in err.getvalue() and 4.5 <= dt <= 7.5,
             "rc=%s ran=%s dt=%.2f err=%r" % (rc, ran, dt, err.getvalue()[-200:]))
    finally:
        d.stop()

shutil.rmtree(tmp, ignore_errors=True)
print("test_notready: OK" if not failures else "test_notready: FAILED (%d)" % len(failures))
sys.exit(1 if failures else 0)
