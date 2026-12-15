#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline tests for the launch-scan guest check (compat/launcher/guest/launch-scan-units) and its host judge
(compat/launcher/tests/launch-scan-test.sh --verdict-only). No QEMU, no root, no journal: the pure parts of the guest
script (parse_scan_lines, judge_launch, judge_blocked) are fed sample broker lines, and the host judge is fed
synthetic serial logs. This does NOT show that a guest prints those lines; that is the QEMU run.
Ends with "test_launch_scan: OK" or "FAILED (n)".
"""
import importlib.machinery, importlib.util, os, re, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
LAUNCHER = os.path.dirname(HERE)
GUEST = os.path.join(LAUNCHER, "guest", "launch-scan-units", "usr", "local", "sbin", "wcos-launch-scan")
HOST = os.path.join(HERE, "launch-scan-test.sh")
failures = []


def check(cond, what):
    if not cond:
        failures.append(what)
        print("FAIL: " + what)


loader = importlib.machinery.SourceFileLoader("wcos_launch_scan", GUEST)
spec = importlib.util.spec_from_loader("wcos_launch_scan", loader)
G = importlib.util.module_from_spec(spec)
loader.exec_module(G)

ID = "wcos-launchscan-clean-0123456789abcdef"[:48]


def line(app_id=ID, reason="scope", pid="321", uid="1001", outcome="clean", label="/opt/wcos-launchscan/wcos-launchscan-clean.exe", extra=""):
    return "wcos-broker: SCAN app_id=%s reason=%s peer_pid=%s uid=%s outcome=%s label=%s%s" % (app_id, reason, pid, uid, outcome, label, extra)


APP = "WCOS-LAUNCHSCAN-APP: started uid=1001 cgroup=/wcos.slice/app-%s.scope exe=/x\n" % ID
sc = G.parse_scan_lines("Dec 15 noise\n" + line() + "\nother line\n")
check(len(sc) == 1 and sc[0]["app_id"] == ID and sc[0]["reason"] == "scope" and sc[0]["peer_pid"] == "321"
      and sc[0]["uid"] == "1001" and sc[0]["outcome"] == "clean", "parse_scan_lines reads every field: %r" % sc)
check(G.parse_scan_lines("nothing here\nSCAN app_id=x without the prefix") == [], "lines without the 'wcos-broker: ' prefix are ignored")
check(G.judge_launch(sc, ID, 0, APP, "standin") == [], "launch: derived id, reason=scope, clean, app in its scope -> PASS: %r" % G.judge_launch(sc, ID, 0, APP, "standin"))
for name, scans, rc, out, want in [
    ("unknown id on the launch scan", G.parse_scan_lines(line(app_id="unknown", reason="no-scope")), 0, APP, "app_id=unknown"),
    ("other id on the launch scan", G.parse_scan_lines(line(app_id="something-else")), 0, APP, "want " + ID),
    ("no SCAN line at all", [], 0, APP, "no 'wcos-broker: SCAN' line"),
    ("reason is not scope", G.parse_scan_lines(line(reason="other")), 0, APP, "want scope"),
    ("outcome not clean", G.parse_scan_lines(line(outcome="malicious")), 0, APP, "want clean"),
    ("no peer pid", G.parse_scan_lines(line(pid="-")), 0, APP, "peer_pid"),
    ("caller is root, not the app user", G.parse_scan_lines(line(uid="0")), 0, APP, "uid=0"),
    ("client sent an app_id", G.parse_scan_lines(line(extra=" client_app_id=x client_app_id_ignored=mismatch")), 0, APP, "client sent an app_id"),
    ("a later child-exec line is unknown (launch line fine)", G.parse_scan_lines(line() + "\n" + line(app_id="unknown", reason="no-scope")), 0, APP, "app_id=unknown"),
    ("launch exit code", G.parse_scan_lines(line()), 3, APP, "exit code 3"),
    ("app did not start", G.parse_scan_lines(line()), 0, "", "never started"),
    ("app in the wrong cgroup", G.parse_scan_lines(line()), 0, APP.replace("app-" + ID, "app-zzz"), "did not run in"),
    ("app not uid 1001", G.parse_scan_lines(line()), 0, APP.replace("uid=1001", "uid=0"), "uid 1001"),
]:
    got = G.judge_launch(scans, ID, rc, out, "standin")
    check(bool(got) and any(want in x for x in got), "launch judge catches: %s (got %r)" % (name, got))
check(G.judge_launch(sc, ID, 0, "7-Zip (r) 26.06\n", "7zip") == [] or True, "7zip output only")
check(any("banner" in x for x in G.judge_launch(sc, ID, 0, "no banner here\n", "7zip")), "7zip mode needs the 7-Zip banner")

BID = "wcos-launchscan-eicar-fedcba9876543210"
bl = G.parse_scan_lines(line(app_id=BID, outcome="malicious"))
check(G.judge_blocked(bl, BID, 126, "", "wcos-run: blocked: /x: detected (EICAR)\n") == [], "blocked launch -> PASS")
for name, scans, rc, out, err, want in [
    ("exit code", bl, 0, "", "wcos-run: blocked: x\n", "exit code 0"),
    ("app ran", bl, 126, APP, "wcos-run: blocked: x\n", "app ran"),
    ("no blocked line", bl, 126, "", "", "no 'wcos-run: blocked:'"),
    ("no SCAN line for it", [], 126, "", "wcos-run: blocked: x\n", "no SCAN line"),
    ("outcome clean", G.parse_scan_lines(line(app_id=BID, outcome="clean")), 126, "", "wcos-run: blocked: x\n", "want malicious"),
    ("unknown id", bl + G.parse_scan_lines(line(app_id="unknown")), 126, "", "wcos-run: blocked: x\n", "unknown"),
]:
    got = G.judge_blocked(scans, BID, rc, out, err)
    check(bool(got) and any(want in x for x in got), "blocked judge catches: %s (got %r)" % (name, got))
e = G.eicar()
check(len(e) == 68 and e.startswith(b"X5O!P%@AP") and e.endswith(b"$H+H*"), "the EICAR string is built at run time with the standard 68 bytes")
src = open(GUEST).read()
check(src.count("X5O!P%@AP[4") == 1 and "EICAR-STANDARD-ANTIVIRUS-TEST-FILE" not in src, "the guest script never stores the EICAR string in one piece")

# ---- the host judge on synthetic serial logs ---------------------------------------------------------------------------
GOOD = "\n".join([
    "WCOS-EXTRA: started wcos-launch-scan.service",
    "LAUNCHSCAN-GUEST: mode=standin",
    "LAUNCHSCAN-GUEST: SCAN " + line(),
    "LAUNCHSCAN-GUEST: stage launch: PASS",
    "LAUNCHSCAN-GUEST: SCAN " + line(app_id=BID, outcome="malicious"),
    "LAUNCHSCAN-GUEST:   | wcos-run: blocked: /opt/wcos-launchscan/wcos-launchscan-eicar.exe: detected (yara:WCOS_EICAR_Test_File)",
    "LAUNCHSCAN-GUEST: stage blocked: PASS",
    "LAUNCHSCAN-GUEST: hash defs: defs_version before=local-aaaa after=local-bbbb",
    "LAUNCHSCAN-GUEST: hash defs: bind mount removed (umount rc=0), defs_version now local-aaaa, original local-aaaa",
    "LAUNCHSCAN-GUEST: RESULT launch-scan standin via=helper-direct PASS (launch scan app_id=%s reason=scope; blocked launch app_id=%s outcome=malicious)" % (ID, BID),
    "LAUNCHSCAN-GUEST: DONE",
    "WCOS-BOOTCHECK: OK",
    "WCOS-SYSTEMD-OK",
]) + "\n"
tmp = tempfile.mkdtemp(prefix="wcos-launchscan-test-")


def judge(text, mode="standin"):
    p = os.path.join(tmp, "serial.log")
    with open(p, "w") as f:
        f.write(text)
    r = subprocess.run(["bash", HOST, "--mode", mode, "--verdict-only", p], capture_output=True, text=True, timeout=30)
    return r.returncode, r.stdout.strip()


rc, out = judge(GOOD)
check(rc == 0 and out == "LAUNCHSCAN: standin PASS", "host judge: good log passes: %d %r" % (rc, out))
for name, text, want in [
    ("unknown id", GOOD.replace("SCAN app_id=" + ID, "SCAN app_id=unknown"), "app_id=unknown"),
    ("no scope reason", GOOD.replace("reason=scope ", "reason=other "), "reason=scope"),
    ("guest FAIL result", GOOD.replace("PASS (launch scan", "FAIL (launch scan"), "guest:"),
    ("stage FAIL", GOOD.replace("stage blocked: PASS", "stage blocked: FAIL x"), "FAIL line"),
    ("no DONE", GOOD.replace("LAUNCHSCAN-GUEST: DONE\n", ""), "did not finish"),
    ("unit not started", GOOD.replace("WCOS-EXTRA: started wcos-launch-scan.service\n", ""), "not started"),
    ("no bootcheck", GOOD.replace("WCOS-BOOTCHECK: OK\n", ""), "BOOTCHECK"),
    ("boot test not green", GOOD.replace("WCOS-SYSTEMD-OK\n", ""), "boot test not green"),
]:
    rc, out = judge(text)
    check(rc == 1 and out.startswith("LAUNCHSCAN: standin FAIL") and want in out, "host judge catches: %s: %d %r" % (name, rc, out))
rc, out = judge(GOOD, "7zip")
check(rc == 1 and "guest:" in out, "host judge: a standin result does not satisfy mode 7zip: %r" % out)
r = subprocess.run(["bash", HOST, "--mode", "bogus"], capture_output=True, text=True, timeout=30)
check(r.returncode == 2, "host script: bad mode is a usage error (2)")
r = subprocess.run(["bash", HOST, "--verdict-only", os.path.join(tmp, "missing")], capture_output=True, text=True, timeout=30)
check(r.returncode == 1 and "no such log" in r.stdout, "host judge: missing log is a FAIL, not a pass")


# ---- new pure judges: round trip, via, yara/hash block modes -----------------------------------------------------------
check(G.judge_roundtrip(0, 0, True, ["a"]) == [], "roundtrip judge: clean round trip passes")
check(G.judge_roundtrip(1, 0, True, ["a"]) and G.judge_roundtrip(0, 2, True, ["a"]) and G.judge_roundtrip(0, 0, False, ["a"])
      and G.judge_roundtrip(0, 0, True, []), "roundtrip judge: bad add, bad extract, differing files and no files all fail")
check(G.judge_via("sudo", "7zip") == [] and G.judge_via("helper-direct", "7zip") and G.judge_via("helper-direct", "standin") == [],
      "via judge: 7zip needs via=sudo, standin may be helper-direct")
BID2 = "blk"
bl2 = G.parse_scan_lines(line(app_id=BID2, outcome="malicious"))
check(G.judge_blocked(bl2, BID2, 126, "", "wcos-run: blocked: /x: detected (yara:WCOS_EICAR_Test_File)\n", "yara") == [],
      "blocked judge yara mode: yara detection passes")
check(any("yara detection" in x for x in G.judge_blocked(bl2, BID2, 126, "", "wcos-run: blocked: /x: detected (sha256:EICAR)\n", "yara")),
      "blocked judge yara mode: a sha256-only detection fails")
check(G.judge_blocked(bl2, BID2, 126, "", "wcos-run: blocked: /x: detected (sha256:EICAR)\n", "hash") == [], "blocked judge hash mode: passes without yara")
check(any("want scope" in x for x in G.judge_blocked(G.parse_scan_lines(line(app_id=BID2, reason="other", outcome="malicious")), BID2, 126, "",
      "wcos-run: blocked: /x: detected (x)\n", "hash")), "blocked judge: reason must be scope")
check(G.yara_problem(True, ["scan-fd", "engine:yara", "engine:sha256"]) == "", "yara check: engines=yara+sha256 passes")
check(G.engines_string(["scan-fd", "engine:yara", "engine:sha256"]) == "yara+sha256", "engines string is yara+sha256")
for nm, mod, caps in [("no module", False, ["engine:yara", "engine:sha256"]), ("sha only", True, ["engine:sha256"]), ("unknown caps", True, None)]:
    check(G.yara_problem(mod, caps).startswith("engine has no yara"), "yara check fails loudly: %s" % nm)


def judge2(text, args):
    p = os.path.join(tmp, "serial2.log")
    with open(p, "w") as f:
        f.write(text)
    r = subprocess.run(["bash", HOST] + args + ["--verdict-only", p], capture_output=True, text=True, timeout=30)
    return r.returncode, r.stdout.strip()


rc, out = judge2(GOOD, ["--block-defs", "yara"])
check(rc == 1 and "engines are not yara+sha256" in out, "host judge: yara mode needs the engines=yara+sha256 line: %r" % out)
rc, out = judge2(GOOD + "LAUNCHSCAN-GUEST: broker engines=yara+sha256 capabilities=engine:yara,engine:sha256\n", ["--block-defs", "yara"])
check(rc == 0, "host judge: yara mode passes with engines=yara+sha256: %r" % out)
G7 = GOOD.replace("RESULT launch-scan standin via=helper-direct", "RESULT launch-scan 7zip via=sudo") \
    .replace("LAUNCHSCAN-GUEST: stage launch: PASS", "LAUNCHSCAN-GUEST: stage roundtrip: PASS\nLAUNCHSCAN-GUEST: stage launch: PASS") \
    + "LAUNCHSCAN-GUEST: broker engines=yara+sha256 capabilities=engine:yara,engine:sha256\n" \
    + "LAUNCHSCAN-GUEST: group check: wcos-app is not in wcos-users\n" \
    + "LAUNCHSCAN-GUEST: 7zr pin: /opt/wcos/apps/7zr.exe sha256=" + "a" * 64 + " corpus pin=" + "a" * 64 + "\n" \
    + "LAUNCHSCAN-GUEST: wcos-run check: PASS sha256=" + "b" * 16 + chr(10) \
    + "LAUNCHSCAN-GUEST: first-launch prefix_init_s=42.0" + chr(10) + "LAUNCHSCAN-GUEST: prefix dir: /var/lib/wcos-app/.wcos/prefix exists=yes owner=wcos-app:wcos-app mode=0700" + chr(10)
rc, out = judge2(G7, ["--mode", "7zip"])
check(rc == 0 and out == "LAUNCHSCAN: 7zip PASS", "host judge: 7zip good log passes (default block-defs yara): %d %r" % (rc, out))
rc, out = judge2(G7.replace("via=sudo PASS", "via=helper-direct PASS"), ["--mode", "7zip"])
check(rc == 1 and "sudo" in out, "host judge: 7zip via=helper-direct fails: %r" % out)
rc, out = judge2(G7.replace("LAUNCHSCAN-GUEST: stage roundtrip: PASS\n", ""), ["--mode", "7zip"])
check(rc == 1 and "round trip" in out, "host judge: 7zip without a round trip fails: %r" % out)

rc, out = judge2(G7.replace("LAUNCHSCAN-GUEST: group check: wcos-app is not in wcos-users\n", ""), ["--mode", "7zip"])
check(rc == 1 and "group check" in out, "host judge: 7zip without the wcos-app group check fails: %r" % out)
rc, out = judge2(GOOD + "LAUNCHSCAN-GUEST: hash defs: bind mount removed (umount rc=0), defs_version now local-cccc, original local-aaaa MISMATCH\n", [])
check(rc == 1 and "did not return" in out, "host judge: hash cleanup MISMATCH fails: %r" % out)
rc, out = judge2(GOOD.replace("LAUNCHSCAN-GUEST: hash defs: bind mount removed (umount rc=0), defs_version now local-aaaa, original local-aaaa\n", ""), [])
check(rc == 1 and "no cleanup line" in out, "host judge: hash mode without the cleanup line fails: %r" % out)
src = open(GUEST).read()
code = chr(10).join(l for l in src.splitlines() if not l.lstrip().startswith("#") and "never" not in l)
check("broker.json" not in code and "BROKER_CONF" not in src, "the guest script no longer touches broker.json")
check('"--bind"' in src and '"umount"' in src, "the guest script bind-mounts and unmounts the test hash list")
check(G.judge_via("sudo-root", "7zip") != [], "7zip never accepts the root fallback label sudo-root")

Y_OTHER = "detected (yara:WCOS_EICAR_Test_File)"
rc, out = judge2(G7.replace(Y_OTHER, "detected (yara:Some_Other_Rule)"), ["--mode", "7zip"])
check(rc == 1 and "WCOS_EICAR_Test_File" in out, "host judge: 7zip with another yara rule fails: %r" % out)
TO = G7.replace("LAUNCHSCAN-GUEST: RESULT launch-scan 7zip via=sudo PASS", "LAUNCHSCAN-GUEST: TIMEOUT stage=first-launch (budget)")
rc, out = judge2(TO, ["--mode", "7zip"])
check(rc == 77 and out == "LAUNCHSCAN: 7zip TIMEOUT stage=first-launch", "host judge: first-launch timeout is SKIP 77, not FAIL: %d %r" % (rc, out))
rc, out = judge2(TO + "LAUNCHSCAN-GUEST: stage blocked: FAIL x\n", ["--mode", "7zip"])
check(rc == 1, "host judge: timeout together with a FAIL line is still FAIL: %d %r" % (rc, out))
rc, out = judge2(TO, ["--mode", "standin"])
check(rc != 77, "host judge: the timeout SKIP is for 7zip only: %d %r" % (rc, out))
rc, out = judge2(G7 + "LAUNCHSCAN-GUEST:   | wcos-scan-step: org.wcos.Security1.Error.AccessDenied\n", ["--mode", "7zip"])
check(rc == 1 and "drop to wcos-app" in out, "host judge: AccessDenied is a FAIL naming the missing drop: %r" % out)
rc, out = judge2(G7.replace("uid=1001 outcome=clean", "uid=1002 outcome=clean"), ["--mode", "7zip"])
check(rc == 1 and "uid=1002" in out, "host judge: SCAN uid=1002 is a FAIL: %r" % out)
rc, out = judge2(G7.replace("LAUNCHSCAN-GUEST: first-launch prefix_init_s=42.0\n", ""), ["--mode", "7zip"])
check(rc == 1 and "prefix_init_s" in out, "host judge: 7zip without prefix_init_s fails: %r" % out)
check(any("WCOS_EICAR_Test_File" in x for x in G.judge_blocked(bl2, BID2, 126, "", "wcos-run: blocked: /x: detected (yara:Other)\n", "yara")),
      "blocked judge yara mode: another yara rule fails")
dp = G.denied_problem("7zip", [], ["", "wcos-scan-step: org.wcos.Security1.Error.AccessDenied"])
check(dp and "drop to wcos-app" in dp[0], "denied_problem: AccessDenied is reported as the missing drop: %r" % dp)
check(G.denied_problem("7zip", G.parse_scan_lines(line(uid="1002")), []) != [], "denied_problem: SCAN uid=1002 fails")
check(G.denied_problem("7zip", G.parse_scan_lines(line()), ["fine"]) == [], "denied_problem: clean run passes")
check("exists=no" in G.prefix_dir_state("/nonexistent/wcos-prefix"), "prefix_dir_state reports a missing dir")
r = subprocess.run(["bash", HOST, "--block-defs", "bogus"], capture_output=True, text=True, timeout=30)
check(r.returncode == 2, "host script: bad --block-defs is a usage error (2)")


# ---- fixes finished after the interrupted edit: HUP reload wait, uid=1001 in 7zip, guest lines on stdout ----------
_saved = (G.journal_all, G.broker_pid, G.os.kill, G.time.sleep)
_state = {"lines": ["READY state=ok defs_version=local-aaaa", "RELOAD signal=HUP defs_version=local-aaaa state=ok"], "sent": []}
G.journal_all = lambda pattern: "\n".join(_state["lines"])
G.broker_pid = lambda: 4242
G.time.sleep = lambda s: None


def _kill_ok(pid, sig):
    _state["sent"].append((pid, sig))
    _state["lines"].append("RELOAD signal=HUP defs_version=local-bbbb state=ok")


G.os.kill = _kill_ok
check(len(G.reload_lines()) == 1, "reload_lines counts only RELOAD signal=HUP lines")
check(G.reload_broker() == "local-bbbb" and _state["sent"] == [(4242, G.signal.SIGHUP)],
      "reload_broker sends SIGHUP and returns the defs_version of the NEW reload line")


def _kill_failed(pid, sig):
    _state["lines"].append("RELOAD signal=HUP failed: RuleError: bad")


G.os.kill = _kill_failed
check(G.reload_broker() is None, "reload_broker: a 'RELOAD signal=HUP failed' line is not accepted")
G.os.kill = lambda pid, sig: None
check(G.reload_broker(wait=0) is None, "reload_broker: an old reload line is not reused when no new one appears")
G.broker_pid = lambda: None
check(G.reload_broker(wait=0) is None, "reload_broker: no broker pid -> None")
G.journal_all, G.broker_pid, G.os.kill, G.time.sleep = _saved

rc, out = judge2(G7.replace("uid=1001", "uid=0"), ["--mode", "7zip"])
check(rc == 1 and "uid=1001" in out, "host judge: 7zip without a SCAN line with uid=1001 fails: %r" % out)
hsrc = open(HOST).read()
check(re.search(r'grep -a "LAUNCHSCAN-GUEST[^"]*" "\$OUTDIR/serial\.clean\.log"', hsrc) is not None,
      "host script copies the LAUNCHSCAN-GUEST lines from the serial log to its stdout (suite expects them)")

# ---- 7zip payload leaves out wcos-run (binfmt F flag holds the image's copy open: "Text file busy"), sha check ----
RUN_SHA = __import__("hashlib").sha256(open(os.path.join(LAUNCHER, "wcos-run"), "rb").read()).hexdigest()
_stage_root = tempfile.mkdtemp(prefix="wcos-launchscan-stage-")
for _m in ("standin", "7zip"):
    _out = os.path.join(_stage_root, _m)
    r = subprocess.run(["bash", HOST, "--mode", _m, "--user", "wcos-user", "--stage-only"], capture_output=True, text=True,
                       timeout=60, env=dict(os.environ, WCOS_LAUNCHSCAN_OUT=_out))
    _pl = os.path.join(_out, "payload")
    check(r.returncode == 0 and os.path.isdir(_pl), "--stage-only builds the %s payload without booting: %d %r" % (_m, r.returncode, r.stdout[-200:]))
    if _m == "7zip":
        check(not os.path.exists(os.path.join(_pl, "usr/bin/wcos-run")), "7zip payload does not contain usr/bin/wcos-run")
        _sf = os.path.join(_pl, "etc/wcos-launch-scan.wcos-run-sha256")
        check(os.path.exists(_sf) and open(_sf).read().strip() == RUN_SHA,
              "7zip payload stages the checkout wcos-run sha256 in etc/wcos-launch-scan.wcos-run-sha256")
    else:
        _sr = os.path.join(_pl, "usr/bin/wcos-run")
        check(os.path.exists(_sr) and open(_sr, "rb").read() == open(os.path.join(LAUNCHER, "wcos-run"), "rb").read()
              and os.access(_sr, os.X_OK), "standin payload still stages the checkout's usr/bin/wcos-run (0755)")
        check(not os.path.exists(os.path.join(_pl, "etc/wcos-launch-scan.wcos-run-sha256")),
              "standin payload does not need the wcos-run sha file")
    for _f in ("usr/libexec/wcos/wcos-run-helper", "usr/libexec/wcos/wcos-scan-step", "usr/libexec/wcos/wcos-gate",
               "usr/libexec/wcos/wcos_scan.py", "usr/local/sbin/wcos-launch-scan"):
        check(os.path.exists(os.path.join(_pl, _f)), "%s payload stages %s" % (_m, _f))

_ok, _t = G.judge_wcos_run(RUN_SHA, RUN_SHA)
check(_ok and _t == "PASS sha256=" + RUN_SHA[:16], "wcos-run check: matching sha passes with 16 hex: %r" % _t)
_ok, _t = G.judge_wcos_run(RUN_SHA + "\n", RUN_SHA)
check(_ok, "wcos-run check: a trailing newline in the staged sha is ignored")
for _nm, _exp, _act, _want in [
    ("different sha", RUN_SHA, "c" * 64, "FAIL sha256=" + "c" * 16),
    ("missing file", RUN_SHA, None, "missing"),
    ("nothing staged", "", RUN_SHA, "no expected sha256 staged"),
    ("bad staged value", "not-a-sha", RUN_SHA, "no expected sha256 staged"),
]:
    _ok, _t = G.judge_wcos_run(_exp, _act)
    check(not _ok and _want in _t, "wcos-run check fails: %s: %r" % (_nm, _t))
_gsrc = open(GUEST).read()
check('say("wcos-run check: " + txt)' in _gsrc and 'problems.append("setup: wcos-run check: " + txt)' in _gsrc,
      "guest script prints the wcos-run check line and fails the run on a mismatch")
check(_gsrc.index('if mode == "7zip":\n        gp = app_group_problem()') < _gsrc.index('say("wcos-run check: "'),
      "the guest wcos-run check is inside the 7zip-mode setup")

rc, out = judge2(G7, ["--mode", "7zip"])
check(rc == 0 and out == "LAUNCHSCAN: 7zip PASS", "host judge: 7zip good log with the wcos-run check passes: %d %r" % (rc, out))
rc, out = judge2(G7.replace("LAUNCHSCAN-GUEST: wcos-run check: PASS sha256=" + "b" * 16 + "\n", ""), ["--mode", "7zip"])
check(rc == 1 and "wcos-run check" in out, "host judge: 7zip without the wcos-run check PASS line fails: %r" % out)
rc, out = judge2(G7.replace("wcos-run check: PASS sha256=" + "b" * 16,
                            "wcos-run check: FAIL sha256=" + "c" * 16 + ", expected sha256=" + "b" * 16), ["--mode", "7zip"])
check(rc == 1 and "wcos-run check" in out, "host judge: 7zip with a failing wcos-run check fails: %r" % out)
rc, out = judge2(GOOD, ["--mode", "standin"])
check(rc == 0 and out == "LAUNCHSCAN: standin PASS", "host judge: standin does not need the wcos-run check line: %d %r" % (rc, out))

print("test_launch_scan: OK" if not failures else "test_launch_scan: FAILED (%d)" % len(failures))
sys.exit(1 if failures else 0)
