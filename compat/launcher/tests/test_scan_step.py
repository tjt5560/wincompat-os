#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Tests for the launch scan inside the app scope (compat/launcher/wcos-scan-step and its use by wcos-run-helper).

Host only: no QEMU, no systemd, no root, no Wine. Uses Security's fake broker on a private dbus-daemon (the cases that
need it SKIP with a reason when dbus-daemon, dbus-next or the fake is missing; no case is faked as a pass).
step-no-bus-blocks needs the dbus-next client too (without it the step still blocks, but with reason scan failed),
so it SKIPs when dbus-next is missing. If any case skipped, the test exits 77 (smoke SKIP) instead of 0.
With WCOS_REQUIRE_DBUS=1 (set where dbus-next must be installed) a missing dbus-next FAILs those cases instead,
and the test exits 1.
The "scope" is faked in two ways: the step takes the cgroup file as a parameter (in-process cases), and a stub
systemd-run creates a fake cgroup tree (helper chain cases). What this CANNOT show: that the broker derives the app id
from a real /proc/<pid>/cgroup; that is the guest check (compat/launcher/tests/launch-scan-test.sh).

Prints one "STEP-CASE name: PASS|FAIL|SKIP" line per case and ends with "test_scan_step: OK" or "FAILED (n)".
"""
import importlib.machinery, importlib.util, json, os, queue, shutil, stat, subprocess, sys, tempfile, textwrap, threading, time
import pathlib

HERE = os.path.dirname(os.path.abspath(__file__))
LAUNCHER = os.path.dirname(HERE)
REPO = os.path.dirname(os.path.dirname(LAUNCHER))
STEP = os.path.join(LAUNCHER, "wcos-scan-step")
HELPER = os.path.join(LAUNCHER, "wcos-run-helper")
GATE = os.path.join(LAUNCHER, "wcos-gate")
FAKE = os.path.join(REPO, "security", "scanner-proto", "tests", "fake_broker.py")
failures, skips, cases = [], [], []
tmp = tempfile.mkdtemp(prefix="wcos-step-test-")
os.chmod(tmp, 0o700)


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, path)
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    loader.exec_module(mod)
    return mod


SC = load("wcos_scan", os.path.join(LAUNCHER, "wcos_scan.py"))
ST = load("wcos_scan_step", STEP)


def case(name, ok, detail=""):
    cases.append((name, "PASS" if ok else "FAIL"))
    print("STEP-CASE %s: %s" % (name, "PASS" if ok else "FAIL (%s)" % detail))
    if not ok:
        failures.append(name)


def skip(name, why):
    cases.append((name, "SKIP"))
    skips.append("%s: %s" % (name, why))
    print("STEP-CASE %s: SKIP (%s)" % (name, why))


def mkexe(name, content=b"MZ" + b"\0" * 126, mode=0o755):
    p = os.path.join(tmp, name)
    with open(p, "wb") as f:
        f.write(content)
    os.chmod(p, mode)
    return p


def mkscript(name, text):
    p = os.path.join(tmp, name)
    with open(p, "w") as f:
        f.write(text)
    os.chmod(p, 0o755)
    return p


def cgfile(app_id, text=None):
    p = os.path.join(tmp, "cg-%s-%d" % (app_id, len(os.listdir(tmp))))
    with open(p, "w") as f:
        f.write(text if text is not None else "0::/wcos.slice/app-%s.scope\n" % app_id)
    return p


def fake_unavailable():
    if not os.path.isfile(FAKE):
        return "fake broker not found at security/scanner-proto/tests/fake_broker.py"
    if not shutil.which("dbus-daemon"):
        return "dbus-daemon not installed"
    try:
        import dbus_next  # noqa: F401
    except ImportError:
        return "python3 dbus-next not importable"
    return None


class Fake:
    """Security's fake broker on a private bus; modes are switched over its stdin."""
    def __init__(self, mode="clean", state="ok"):
        self.log = os.path.join(tmp, "fake-%d.jsonl" % len(os.listdir(tmp)))
        self.p = subprocess.Popen([sys.executable, FAKE, "--spawn-bus", "--mode", mode, "--state", state, "--log", self.log],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                                  env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
        self.q = queue.Queue()
        threading.Thread(target=lambda: [self.q.put(l.rstrip("\n")) for l in self.p.stdout], daemon=True).start()
        first, ready = self.line(15), self.line(15)
        if not (first and first.startswith("WCOS_SECURITY_BUS_ADDRESS=") and ready == "READY"):
            self.stop()
            raise RuntimeError("fake broker did not start: %r %r" % (first, ready))
        self.address = first.split("=", 1)[1]

    def line(self, timeout=10):
        try:
            return self.q.get(timeout=timeout)
        except queue.Empty:
            return None

    def set(self, mode, state="ok"):
        for c in ("mode " + mode, "state " + state):
            self.p.stdin.write(c + "\n")
            self.p.stdin.flush()
            if self.line() != "OK " + c.split()[0]:
                raise RuntimeError("fake: %r" % c)
        return len(self.entries())

    def entries(self, start=0):
        if not os.path.exists(self.log):
            return []
        with open(self.log) as f:
            return [json.loads(l) for l in f if l.strip()][start:]

    def scans(self, start=0):
        return [e for e in self.entries(start) if e.get("member") == "Scan"]

    def stop(self):
        if self.p.poll() is None:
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


def run_step(address, argv, cgroup_file, bus_timeout=5, environ=None):
    """In-process run() against the fake. -> (rc, exec_calls, stderr text)."""
    calls = []
    import io, contextlib
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        rc = ST.run(argv, execv=lambda p, a: calls.append((p, list(a))), cgroup_file=cgroup_file,
                    bus=(address, bus_timeout), environ=environ if environ is not None else {}, S=SC)
    return rc, calls, err.getvalue()


# ---- 1. the client no longer sends an app_id, and the identity includes ctime ----------------------------------------
case("context-has-no-app-id", SC.CONTEXT_KEYS == ("exe_path", "purpose"), repr(SC.CONTEXT_KEYS))
ctx = SC.ScanHook("/x", {"app_id": "evil", "exe_path": "/x", "purpose": "p"}).context
case("app-id-in-context-is-dropped", "app_id" not in ctx, repr(ctx))
f = mkexe("ctime.exe")
fd, ident = SC.open_exe(f)
case("identity-has-5-fields-incl-ctime", len(ident) == 5 and ident[4] == os.fstat(fd).st_ctime_ns, repr(ident))
st0 = os.stat(f)
time.sleep(0.02)
os.utime(f, ns=(st0.st_atime_ns, st0.st_mtime_ns))     # restores mtime; only ctime moves
try:
    SC.recheck(f, fd, ident)
    case("ctime-only-change-blocks", False, "recheck passed after a ctime change")
except SC.Blocked as b:
    case("ctime-only-change-blocks", b.reason == "file changed before start", b.reason)
os.close(fd)

# ---- 2. CLI without a scope: blocked, nothing runs, no bus needed ----------------------------------------------------
marker = os.path.join(tmp, "cli-marker")
exe = mkexe("cli.exe")
mk = mkscript("touch-marker.sh", "#!/bin/sh\necho ran > %s\n" % marker)
p = subprocess.run([sys.executable, STEP, "abc123", exe, "--", mk], capture_output=True, text=True, timeout=60,
                   env={"PATH": "/usr/bin:/bin"}, stdin=subprocess.DEVNULL)
case("cli-outside-scope-blocks-126", p.returncode == 126 and ("wcos-run: blocked: %s: scan failed" % exe) in p.stderr
     and "not inside /wcos.slice/app-abc123.scope" in p.stderr and not os.path.exists(marker), "rc=%d %r" % (p.returncode, p.stderr[-200:]))
p = subprocess.run([sys.executable, STEP, "abc123", exe, "--", mk], capture_output=True, text=True, timeout=60,
                   env={"PATH": "/usr/bin:/bin", "WCOS_SECURITY_BUS_ADDRESS": "unix:path=/nonexistent"}, stdin=subprocess.DEVNULL)
case("cli-refuses-test-variables", p.returncode == 126 and "WCOS_SECURITY_BUS_ADDRESS not allowed" in p.stderr
     and not os.path.exists(marker), "rc=%d %r" % (p.returncode, p.stderr[-200:]))
usage_bad = []
for bad in ([], ["abc"], ["abc", exe], ["abc", exe, "x", mk], ["ABC", exe, "--", mk], ["abc", "rel.exe", "--", mk],
            ["a/b", exe, "--", mk], ["abc", exe, "--"]):
    p = subprocess.run([sys.executable, STEP] + bad, capture_output=True, text=True, timeout=60, env={"PATH": "/usr/bin:/bin"},
                       stdin=subprocess.DEVNULL)
    if p.returncode != 2 or os.path.exists(marker):
        usage_bad.append((bad, p.returncode))
case("cli-usage-errors-exit-2", not usage_bad, repr(usage_bad))

# ---- 3. in-process cases against the fake broker ----------------------------------------------------------------------
why = fake_unavailable()
NAMES = ["step-clean-execs", "step-context-no-app-id", "step-malicious-no-exec", "step-not-in-scope-no-scan",
         "step-wrong-id-no-scan", "step-nested-cgroup-no-scan", "step-two-cgroup-lines-no-scan", "step-degraded-no-exec",
         "step-unscannable-no-exec", "step-error-no-exec", "step-dbus-access-denied-no-exec", "step-broker-timeout-no-exec",
         "step-unreadable-state-no-exec", "step-malformed-verdict-no-exec", "step-wrong-type-verdict-no-exec",
         "step-unknown-verdict-no-exec", "step-busy-twice-no-exec", "step-timeout-error-no-exec",
         "step-engine-unavailable-no-exec", "step-swap-during-scan-blocks", "step-real-exec-closes-fds",
         "step-broker-disconnect-no-exec"]
exe = mkexe("clean.exe")
cmd = ["/usr/bin/wine", exe, "x"]
REQUIRE_DBUS = os.environ.get("WCOS_REQUIRE_DBUS") == "1"
NO_DBUS_NEXT = "python3 dbus-next not importable"
if why and REQUIRE_DBUS and why == NO_DBUS_NEXT:
    for n in NAMES:
        case(n, False, "WCOS_REQUIRE_DBUS=1 but " + why)
elif why:
    for n in NAMES:
        skip(n, why)
else:
    fk = Fake()
    try:
        A = fk.address
        off = fk.set("clean")
        rc, calls, err = run_step(A, ["abc123", exe, "--"] + cmd, cgfile("abc123"))
        sc = fk.scans(off)
        case("step-clean-execs", rc == 0 and calls == [("/usr/bin/wine", cmd)] and len(sc) == 1 and sc[0].get("fd_passed"),
             "rc=%s calls=%s scans=%d err=%r" % (rc, calls, len(sc), err))
        case("step-context-no-app-id", bool(sc) and sc[0].get("context") == {"exe_path": exe, "purpose": "wine-preexec"}, repr(sc and sc[0].get("context")))

        off = fk.set("malicious")
        rc, calls, err = run_step(A, ["abc123", exe, "--"] + cmd, cgfile("abc123"))
        case("step-malicious-no-exec", rc == 126 and calls == [] and ("wcos-run: blocked: %s: detected (" % exe) in err, "rc=%s %r" % (rc, err))

        # not inside the scope: blocked BEFORE any Scan call (the broker would say unknown)
        off = fk.set("clean")
        rc, calls, err = run_step(A, ["abc123", exe, "--"] + cmd, cgfile("abc123", "0::/user.slice/user-0.slice/session-1.scope\n"))
        case("step-not-in-scope-no-scan", rc == 126 and calls == [] and fk.scans(off) == [], "rc=%s scans=%d" % (rc, len(fk.scans(off))))
        rc, calls, err = run_step(A, ["abc123", exe, "--"] + cmd, cgfile("other"))
        case("step-wrong-id-no-scan", rc == 126 and calls == [] and fk.scans(off) == [], "rc=%s" % rc)
        rc, calls, err = run_step(A, ["abc123", exe, "--"] + cmd, cgfile("x", "0::/wcos.slice/app-abc123.scope/sub\n"))
        case("step-nested-cgroup-no-scan", rc == 126 and calls == [] and fk.scans(off) == [], "rc=%s" % rc)
        rc, calls, err = run_step(A, ["abc123", exe, "--"] + cmd, cgfile("x", "0::/wcos.slice/app-abc123.scope\n0::/other\n"))
        case("step-two-cgroup-lines-no-scan", rc == 126 and calls == [] and fk.scans(off) == [], "rc=%s" % rc)

        off = fk.set("clean", "degraded")
        rc, calls, err = run_step(A, ["abc123", exe, "--"] + cmd, cgfile("abc123"))
        case("step-degraded-no-exec", rc == 126 and calls == [] and "scanner degraded" in err and fk.scans(off) == [], "rc=%s %r" % (rc, err))

        off = fk.set("unscannable", "ok")
        rc, calls, err = run_step(A, ["abc123", exe, "--"] + cmd, cgfile("abc123"))
        case("step-unscannable-no-exec", rc == 126 and calls == [] and "not fully scanned" in err, "rc=%s %r" % (rc, err))

        off = fk.set("error", "ok")
        rc, calls, err = run_step(A, ["abc123", exe, "--"] + cmd, cgfile("abc123"))
        case("step-error-no-exec", rc == 126 and calls == [] and "scan failed" in err, "rc=%s %r" % (rc, err))

        off = fk.set("access-denied", "ok")
        rc, calls, err = run_step(A, ["abc123", exe, "--"] + cmd, cgfile("abc123"))
        case("step-dbus-access-denied-no-exec", rc == 126 and calls == [] and "wcos-run: blocked:" in err, "rc=%s %r" % (rc, err))

        off = fk.set("no-reply", "ok")
        rc, calls, err = run_step(A, ["abc123", exe, "--"] + cmd, cgfile("abc123"), bus_timeout=1)
        case("step-broker-timeout-no-exec", rc == 126 and calls == [] and "wcos-run: blocked:" in err, "rc=%s %r" % (rc, err))

        off = fk.set("clean", "unreadable")
        rc, calls, err = run_step(A, ["abc123", exe, "--"] + cmd, cgfile("abc123"))
        case("step-unreadable-state-no-exec", rc == 126 and calls == [] and fk.scans(off) == [] and "wcos-run: blocked:" in err,
             "rc=%s scans=%d %r" % (rc, len(fk.scans(off)), err))

        off = fk.set("malformed", "ok")
        rc, calls, err = run_step(A, ["abc123", exe, "--"] + cmd, cgfile("abc123"))
        case("step-malformed-verdict-no-exec", rc == 126 and calls == [] and "wcos-run: blocked:" in err, "rc=%s %r" % (rc, err))

        off = fk.set("wrong-type", "ok")
        rc, calls, err = run_step(A, ["abc123", exe, "--"] + cmd, cgfile("abc123"))
        case("step-wrong-type-verdict-no-exec", rc == 126 and calls == [] and "wcos-run: blocked:" in err, "rc=%s %r" % (rc, err))

        off = fk.set("unknown-verdict", "ok")
        rc, calls, err = run_step(A, ["abc123", exe, "--"] + cmd, cgfile("abc123"))
        case("step-unknown-verdict-no-exec", rc == 126 and calls == [] and "wcos-run: blocked:" in err, "rc=%s %r" % (rc, err))

        off = fk.set("busy,busy", "ok")
        rc, calls, err = run_step(A, ["abc123", exe, "--"] + cmd, cgfile("abc123"))
        case("step-busy-twice-no-exec", rc == 126 and calls == [] and "wcos-run: blocked:" in err, "rc=%s %r" % (rc, err))

        off = fk.set("timeout", "ok")
        rc, calls, err = run_step(A, ["abc123", exe, "--"] + cmd, cgfile("abc123"))
        case("step-timeout-error-no-exec", rc == 126 and calls == [] and "wcos-run: blocked:" in err, "rc=%s %r" % (rc, err))

        off = fk.set("engine-unavailable", "ok")
        rc, calls, err = run_step(A, ["abc123", exe, "--"] + cmd, cgfile("abc123"))
        case("step-engine-unavailable-no-exec", rc == 126 and calls == [] and "wcos-run: blocked:" in err, "rc=%s %r" % (rc, err))

        # the file is swapped while the fake answers Busy: refused, no retry, not exec'd
        sw = mkexe("swap.exe")
        off = fk.set("busy,clean")

        def swap():
            end = time.monotonic() + 10
            while time.monotonic() < end and not fk.scans(off):
                time.sleep(0.01)
            new = sw + ".new"
            with open(new, "wb") as g:
                g.write(b"MZ" + b"\1" * 126)
            os.chmod(new, 0o755)
            os.replace(new, sw)
        t = threading.Thread(target=swap)
        t.start()
        rc, calls, err = run_step(A, ["abc123", sw, "--"] + cmd, cgfile("abc123"))
        t.join()
        case("step-swap-during-scan-blocks", rc == 126 and calls == [] and "file changed before start" in err and len(fk.scans(off)) == 2,
             "rc=%s scans=%d %r" % (rc, len(fk.scans(off)), err))

        # real exec path (fresh interpreter): the command runs, and the scan's fd and bus socket are not inherited
        off = fk.set("clean")
        drv = mkscript("driver.py", textwrap.dedent('''\
            import importlib.machinery, importlib.util, sys
            L = importlib.machinery.SourceFileLoader("st", %r); s = importlib.util.spec_from_loader("st", L)
            st = importlib.util.module_from_spec(s); L.exec_module(st)
            S = importlib.machinery.SourceFileLoader("sc", %r).load_module()
            sys.exit(st.run(["abc123", %r, "--", "/bin/ls", "/proc/self/fd"], cgroup_file=%r, bus=(%r, 5), environ={}, S=S))
            ''') % (STEP, os.path.join(LAUNCHER, "wcos_scan.py"), exe, cgfile("abc123"), A))
        p = subprocess.run([sys.executable, drv], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
        fds = [x for x in p.stdout.split() if x.isdigit()]
        case("step-real-exec-closes-fds", p.returncode == 0 and len(fk.scans(off)) == 1 and set(fds) <= {"0", "1", "2", "3"},
             "rc=%d fds=%s err=%r" % (p.returncode, fds, p.stderr[-200:]))

        # broker disconnects mid-scan without replying -> fail-closed exit 126, zero exec (run last as it stops fake)
        off = fk.set("disconnect", "ok")
        rc, calls, err = run_step(A, ["abc123", exe, "--"] + cmd, cgfile("abc123"), bus_timeout=3)
        case("step-broker-disconnect-no-exec", rc == 126 and calls == [] and "wcos-run: blocked:" in err, "rc=%s %r" % (rc, err))
    finally:
        fk.stop()
try:
    import dbus_next  # noqa: F401
    have_dbus_next = True
except ImportError:
    have_dbus_next = False
if not have_dbus_next and REQUIRE_DBUS:
    case("step-no-bus-blocks", False, "WCOS_REQUIRE_DBUS=1 but " + NO_DBUS_NEXT)
elif not have_dbus_next:
    skip("step-no-bus-blocks", NO_DBUS_NEXT + " (the step still blocks with exit 126, reason scan failed)")
else:
    rc, calls, err = run_step("unix:path=" + os.path.join(tmp, "no-such-bus"), ["abc123", exe, "--"] + cmd, cgfile("abc123"), bus_timeout=2)
    case("step-no-bus-blocks", rc == 126 and calls == [] and "scan unavailable" in err, "rc=%s %r" % (rc, err))

# ---- 4. the helper chain with stubs: helper -> systemd-run (stub) -> gate -> step -> app ---------------------------------
# A stub systemd-run builds a fake cgroup tree and runs the command, so this is the helper's real run_real code
# (state machine, FIFO, gate release, exit code) without systemd. The real step then sees it is NOT in a scope and blocks.
CG = os.path.join(tmp, "cgroot")
RUNDIR = os.path.join(tmp, "rundir")
os.makedirs(CG)
sysrun = mkscript("systemd-run-stub", textwrap.dedent('''\
    #!/bin/sh
    unit=
    while [ $# -gt 0 ]; do
      case "$1" in --unit=*) unit=$(printf %%s "$1" | cut -c8-);; --) shift; break;; esac
      shift
    done
    d=%s/wcos.slice/$unit.scope
    mkdir -p "$d"; echo $$ >> "$d/cgroup.procs"
    exec "$@"
    ''') % CG)
wine_marker = os.path.join(tmp, "wine-ran")
wine = mkscript("wine-stub", "#!/bin/sh\necho \"$@\" > %s\n" % wine_marker)
wineserver = mkscript("wineserver-stub", "#!/bin/sh\nexit 0\n")
uid = os.getuid()
fwstub = mkscript("wcos_fw_stub.py", "#!/usr/bin/python3\nimport json\nprint(json.dumps({'skipped_apps': [], 'wineserver_scopes': ['wcos.slice/wineserver-%d.scope']}))\n" % uid)
rec = os.path.join(tmp, "step-rec")
recstep = mkscript("step-recorder", "#!/bin/sh\necho \"$1 $2 $3\" > %s\nshift 3\nexec \"$@\"\n" % rec)
conf_base = {"run_as": "invoker", "allow_world_writable_dirs": True, "systemd_run": sysrun, "wine": wine, "wineserver": wineserver,
             "wcos_fw": fwstub, "gate": GATE, "run_dir": RUNDIR, "cgroup_root": CG}


def chain(exe, scan_step):
    conf = dict(conf_base, scan_step=scan_step)
    drv = mkscript("chain-driver.py", textwrap.dedent('''\
        import importlib.machinery, importlib.util, json, os, pwd, sys
        L = importlib.machinery.SourceFileLoader("wh", %r); s = importlib.util.spec_from_loader("wh", L)
        H = importlib.util.module_from_spec(s); sys.modules["wh"] = H; L.exec_module(H)
        conf = dict(H.DEFAULTS); conf.update(json.loads(%r)); conf["wineserver_scope"] = "wineserver-uid"
        pw = pwd.getpwuid(os.getuid()); S = H.scan_module()
        plan = H.make_plan(conf, pw, %r, "/", [], ["arg one", "two"], False)
        print("PLAN-SCAN-IN-SCOPE", plan["scan_in_scope"], "ID", plan["id"], flush=True)
        rc = H.run_real(plan, conf, pw, S, (S.SYSTEM_BUS, S.SCAN_TIMEOUT))
        print("RC", rc, flush=True)
        sys.exit(rc)
        ''') % (HELPER, json.dumps(conf), exe))
    for f in (wine_marker, rec):
        if os.path.exists(f):
            os.unlink(f)
    shutil.rmtree(CG)          # fresh fake cgroup tree: a left-over scope would make the helper take the join-scope path
    os.makedirs(CG)
    return subprocess.run([sys.executable, drv], capture_output=True, text=True, timeout=90, stdin=subprocess.DEVNULL,
                          env={"PATH": "/usr/bin:/bin", "HOME": tmp})


exe = mkexe("chain.exe")
p = chain(exe, recstep)
ident = next((l.split()[3] for l in p.stdout.splitlines() if l.startswith("PLAN-SCAN-IN-SCOPE")), "?")
recd = pathlib.Path(rec).read_text().split() if os.path.exists(rec) else []
case("helper-gate-step-app-chain-runs", p.returncode == 0 and recd == [ident, os.path.realpath(exe), "--"]
     and os.path.exists(wine_marker) and pathlib.Path(wine_marker).read_text().strip() == "%s arg one two" % os.path.realpath(exe),
     "rc=%d rec=%s out=%r err=%r" % (p.returncode, recd, p.stdout[-200:], p.stderr[-300:]))
case("helper-does-not-scan-itself", "scan" not in p.stderr.lower(), p.stderr[-200:])
p = chain(exe, STEP)
case("helper-real-step-outside-scope-blocks-126", p.returncode == 126 and not os.path.exists(wine_marker)
     and ("wcos-run: blocked: %s: scan failed" % os.path.realpath(exe)) in p.stderr, "rc=%d err=%r" % (p.returncode, p.stderr[-300:]))

bad = [c for c in cases if c[1] == "FAIL"]
print("test_scan_step cases: %d passed, %d skipped, %d failed" % (sum(1 for c in cases if c[1] == "PASS"), sum(1 for c in cases if c[1] == "SKIP"), len(bad)))
for s in skips:
    print("SKIP: " + s)
shutil.rmtree(tmp, ignore_errors=True)
if failures:
    print("test_scan_step: FAILED (%d)" % len(failures))
    sys.exit(1)
if skips:
    print("test_scan_step: SKIP (%d case(s) skipped)" % len(skips))
    sys.exit(77)
print("test_scan_step: OK")
sys.exit(0)
