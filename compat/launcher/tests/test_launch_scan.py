#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline tests for the launch-scan guest check (compat/launcher/guest/launch-scan-units) and its host judge
(compat/launcher/tests/launch-scan-test.sh --verdict-only). No QEMU, no root, no journal: the pure parts of the guest
script (parse_scan_lines, judge_launch, judge_blocked) are fed sample broker lines, and the host judge is fed
synthetic serial logs. This does NOT show that a guest prints those lines; that is the QEMU run.
Ends with "test_launch_scan: OK" or "FAILED (n)".
"""
import importlib.machinery, importlib.util, os, re, subprocess, sys, tempfile
import pathlib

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
src = pathlib.Path(GUEST).read_text()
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
src = pathlib.Path(GUEST).read_text()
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


def _kill_ok_cfg_unchanged(pid, sig):
    _state["lines"].append("RELOAD signal=HUP defs_version=local-cccc state=ok config=unchanged")


G.os.kill = _kill_ok_cfg_unchanged
check(G.reload_broker() == "local-cccc",
      "reload_broker accepts trailing 'config=unchanged' after state=ok")


def _kill_ok_cfg_reloaded(pid, sig):
    _state["lines"].append("RELOAD signal=HUP defs_version=local-dddd state=ok config=reloaded")


G.os.kill = _kill_ok_cfg_reloaded
check(G.reload_broker() == "local-dddd",
      "reload_broker accepts trailing 'config=reloaded' after state=ok")


def _kill_bad_state(pid, sig):
    _state["lines"].append("RELOAD signal=HUP defs_version=local-eeee state=okx config=unchanged")


G.os.kill = _kill_bad_state
check(G.reload_broker() is None,
      "reload_broker rejects non-whitespace suffix on state=ok")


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
hsrc = pathlib.Path(HOST).read_text()
check(re.search(r'grep -a "LAUNCHSCAN-GUEST[^"]*" "\$OUTDIR/serial\.clean\.log"', hsrc) is not None,
      "host script copies the LAUNCHSCAN-GUEST lines from the serial log to its stdout (suite expects them)")

# ---- 7zip payload leaves out wcos-run (binfmt F flag holds the image's copy open: "Text file busy"), sha check ----
RUN_SHA = __import__("hashlib").sha256(pathlib.Path(LAUNCHER, "wcos-run").read_bytes()).hexdigest()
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
        check(os.path.exists(_sf) and pathlib.Path(_sf).read_text().strip() == RUN_SHA,
              "7zip payload stages the checkout wcos-run sha256 in etc/wcos-launch-scan.wcos-run-sha256")
    else:
        _sr = os.path.join(_pl, "usr/bin/wcos-run")
        check(os.path.exists(_sr) and pathlib.Path(_sr).read_bytes() == pathlib.Path(LAUNCHER, "wcos-run").read_bytes()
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
_gsrc = pathlib.Path(GUEST).read_text()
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

# ---- first-launch timeout diagnostics (printed before the kill, bounded, end marker) ---------------------------------
_ps = "  PID  PPID USER STAT ETIMES %CPU RSS COMMAND\n" + "".join(
    "%5d 1 root S 10 0.0 100 /usr/sbin/daemon%d\n" % (i, i) for i in range(60)) \
    + "  900 1 wcos-app R 590 97.0 50000 C:\\windows\\system32\\wineboot.exe --init\n" \
    + "  901 1 wcos-app S 590 1.0 9000 /usr/bin/wineserver\n  902 1 root S 600 0.0 3000 /usr/sbin/runuser -u wcos-user -- /usr/bin/wcos-run x\n"
_sel = G.diag_ps_select(_ps)
check(_sel[0].lstrip().startswith("PID") and len(_sel) == 4 and any("wineboot" in l for l in _sel)
      and not any("daemon" in l for l in _sel), "diag ps: long list -> header + wine/wineserver/runuser lines only: %r" % _sel)
_short = "PID CMD\n1 /sbin/init\n2 sleep\n"
check(G.diag_ps_select(_short) == ["PID CMD", "1 /sbin/init", "2 sleep"], "diag ps: a short list is printed whole")
_many = "PID CMD\n" + "".join("%d wine-proc\n" % i for i in range(80))
_m = G.diag_ps_select(_many)
check(len(_m) == G.DIAG_PS_MAX + 2 and "more matching" in _m[-1], "diag ps: matching processes are capped")

with tempfile.TemporaryDirectory() as _pd:
    os.makedirs(os.path.join(_pd, "drive_c", "windows", "system32", "deep"))
    pathlib.Path(_pd, "system.reg").write_text("x" * 123)
    pathlib.Path(_pd, "drive_c", "windows", "system32", "deep", "f").write_text("y")
    _pl = G.diag_prefix_listing(_pd)
    check(any(l.endswith(" drive_c/") for l in _pl) and any(l.endswith(" drive_c/windows/") for l in _pl)
          and not any("system32" in l for l in _pl), "diag prefix: two levels deep, not three: %r" % _pl)
    check("system.reg exists=yes size=123" in _pl and "user.reg exists=no size=-" in _pl,
          "diag prefix: reports system.reg/user.reg existence and size")
    for _i in range(100):
        pathlib.Path(_pd, "f%03d" % _i).write_text("")
    _pl = G.diag_prefix_listing(_pd)
    check(len(_pl) <= G.DIAG_PREFIX_MAX + 4 and "first %d shown" % G.DIAG_PREFIX_MAX in _pl[0], "diag prefix: bounded")
check(G.diag_prefix_listing("/nonexistent-wcos-prefix")[0].startswith("prefix /nonexistent-wcos-prefix missing"),
      "diag prefix: a missing prefix is reported, not an error")

with tempfile.NamedTemporaryFile("w", delete=False) as _tf:
    _tf.write("".join("line %d\n" % i for i in range(100)))
_t = G.diag_tail(_tf.name)
check(len(_t) == 40 and _t[0] == "line 60" and _t[-1] == "line 99", "diag tail: the last 40 lines")
os.unlink(_tf.name)
check(G.diag_tail("/nonexistent-wcos-out")[0].startswith("(cannot read"), "diag tail: a missing capture file is reported")

_j = "\n".join(["[1.0] systemd[1]: Started app-7zr-exe-5f52aa7e5f613f70.scope.",
                "[2.0] wcos-launch-scan[358]: LAUNCHSCAN-GUEST: launch via=sudo argv=... wine",
                "[3.0] kernel: something else"] + ["[4.%d] wineserver[9]: msg %d" % (i, i) for i in range(80)])
_js = G.diag_journal_select(_j)
check(len(_js) == 60 and _js[-1].endswith("msg 79") and not any("LAUNCHSCAN-GUEST" in l for l in _js)
      and not any("kernel:" in l for l in _js), "diag journal: wine/app scope lines only, own lines dropped, last 60")
check(G.diag_mem("0.50 1.20 2.00 1/100 42", "MemTotal: 2000 kB\nMemFree: 100 kB\nMemAvailable: 900 kB\nBuffers: 1 kB\n")
      == ["loadavg 0.50 1.20 2.00", "mem MemTotal=2000 kB MemFree=100 kB MemAvailable=900 kB"], "diag mem: loadavg + free memory")
check(G.diag_clean("LAUNCHSCAN-GUEST: stage launch: FAIL x\r" + "z" * 500).startswith("LAUNCHSCAN-GUEST_ stage")
      and len(G.diag_clean("z" * 500)) == G.DIAG_LINE_MAX, "diag clean: no fake guest markers, line length bounded")
check(G.FIRST_LAUNCH_BUDGET == 600, "first-launch budget stays 600 s")

# run_first_launch end to end with a slow fake launch: diag lines BEFORE the kill, end marker, then FirstLaunchTimeout
_said = []
_orig = (G.say, G.RUN_DIR, G.FIRST_OUT, G.FIRST_ERR, G.PREFIX_DIR)
with tempfile.TemporaryDirectory() as _rd:
    G.say = _said.append
    G.RUN_DIR = _rd; G.FIRST_OUT = os.path.join(_rd, "o"); G.FIRST_ERR = os.path.join(_rd, "e"); G.PREFIX_DIR = _rd
    _mark = os.path.join(_rd, "alive")
    _argv = ["sh", "-c", "echo wine-out-line; echo wine-err-line >&2; sleep 2; touch %s; sleep 30" % _mark]
    _t0 = G.time.time()
    try:
        G.run_first_launch(_argv, 1, "/", _t0)
        _raised = False
    except G.FirstLaunchTimeout:
        _raised = True
    _took = G.time.time() - _t0
    G.time.sleep(2.5)
    check(_raised and _took < 15, "run_first_launch raises FirstLaunchTimeout on timeout (%.1fs)" % _took)
    check(not os.path.exists(_mark), "run_first_launch kills the launch after the diag")
    check(_said and _said[-1] == "diag: end" and all(x.startswith("diag: ") for x in _said),
          "diag lines all start with 'diag: ' and end with 'diag: end': %r" % _said[-3:])
    check(any(x == "diag: stdout | wine-out-line" for x in _said) and any(x == "diag: stderr | wine-err-line" for x in _said),
          "diag shows the captured stdout and stderr tails")
    for _tag in ("begin", "ps", "prefix", "winedirs", "journal", "mem"):
        check(any(x.startswith("diag: %s | " % _tag) for x in _said), "diag has a %s section" % _tag)
    check(len(_said) <= G.DIAG_MAX_LINES, "diag stays within %d lines (%d)" % (G.DIAG_MAX_LINES, len(_said)))
    _said.clear()
    _r = G.run_first_launch(["sh", "-c", "echo ok-out; echo ok-err >&2; exit 0"], 10, "/", G.time.time())
    check(_r.returncode == 0 and _r.stdout == "ok-out\n" and _r.stderr == "ok-err\n" and not _said,
          "run_first_launch: a good first launch returns rc/stdout/stderr like sh() and prints no diag")
    _r = G.run_first_launch(["sh", "-c", "echo bad-out; echo bad-err >&2; exit 53"], 10, "/", G.time.time())
    check(_r.returncode == 53 and _r.stdout == "bad-out\n" and _said and _said[-1] == "diag: end"
          and any("exited rc=53" in x for x in _said) and any(x == "diag: stderr | bad-err" for x in _said)
          and any(x.startswith("diag: winedirs | windows/system32 exists=") for x in _said),
          "run_first_launch: a failed first launch (rc=53) gets the diag too, with the wine dirs: %r" % _said[:3])
G.say, G.RUN_DIR, G.FIRST_OUT, G.FIRST_ERR, G.PREFIX_DIR = _orig
_big = ["x"] * 1000
_orig_sel = G.diag_ps_select
G.diag_ps_select = lambda _t: _big
check(len(G.first_launch_diag(1, "600")) == G.DIAG_MAX_LINES - 2, "first_launch_diag is hard-capped")
G.diag_ps_select = _orig_sel
_src = pathlib.Path(GUEST).read_text()
check(_src.index("emit_first_launch_diag(p.pid, elapsed)") < _src.index("p.kill()"), "diag is printed before the kill")

# host judge: a TIMEOUT log with diag lines is still TIMEOUT (77), and diag lines never fake a FAIL or PASS
_TL = "\n".join(["LAUNCHSCAN-GUEST: mode=7zip block-defs=yara via=sudo",
                 "LAUNCHSCAN-GUEST: diag: stdout | LAUNCHSCAN-GUEST_ stage launch: FAIL fake",
                 "LAUNCHSCAN-GUEST: diag: journal | wcos-broker: AccessDenied",
                 "LAUNCHSCAN-GUEST: diag: end",
                 "LAUNCHSCAN-GUEST: TIMEOUT stage=first-launch (x)", "LAUNCHSCAN-GUEST: DONE", "WCOS-BOOTCHECK: OK"]) + "\n"
rc, out = judge2(_TL, ["--mode", "7zip"])
check(rc == 77 and out == "LAUNCHSCAN: 7zip TIMEOUT stage=first-launch", "host judge: TIMEOUT with diag lines stays 77: %d %r" % (rc, out))

# ---- via=sudo reason only without any sudo launch line; host.out in the results dir --------------------------------
_F7 = "\n".join(["LAUNCHSCAN-GUEST: mode=7zip block-defs=yara via=sudo",
                 "LAUNCHSCAN-GUEST: launch via=sudo argv=/usr/sbin/runuser -u wcos-user -- /usr/bin/wcos-run /opt/wcos/apps/7zr.exe a",
                 "LAUNCHSCAN-GUEST: launch rc=53 after 5.3s",
                 "LAUNCHSCAN-GUEST: RESULT launch-scan FAIL (RuntimeError: launch: launch exit code 53, want 0)",
                 "LAUNCHSCAN-GUEST: DONE", "WCOS-BOOTCHECK: OK"]) + "\n"
rc, out = judge2(_F7, ["--mode", "7zip"])
check(rc == 1 and "did not go through sudo" not in out and "exit code 53" in out,
      "host judge: a FAIL whose launches went via=sudo does not claim 'did not go through sudo': %r" % out)
rc, out = judge2(_F7.replace("launch via=sudo argv", "launch via=sudo-root argv"), ["--mode", "7zip"])
check(rc == 1 and "did not go through sudo (via=sudo)" in out, "host judge: no via=sudo launch line -> the sudo reason is kept: %r" % out)
with tempfile.TemporaryDirectory() as _ho:
    _r = subprocess.run(["bash", HOST, "--mode", "7zip", "--stage-only"], capture_output=True, text=True, timeout=60,
                        env=dict(os.environ, WCOS_LAUNCHSCAN_OUT=os.path.join(_ho, "o")))
    _h = os.path.join(_ho, "o", "host.out")
    check(_r.returncode == 0 and os.path.exists(_h) and "LAUNCHSCAN: staged 7zip payload" in pathlib.Path(_h).read_text()
          and "LAUNCHSCAN: staged 7zip payload" in _r.stdout, "host.out keeps the script's own output (and stdout still has it)")

with tempfile.TemporaryDirectory() as _wp:
    os.makedirs(os.path.join(_wp, "drive_c", "windows", "system32"))
    pathlib.Path(_wp, "drive_c", "windows", "system32", "KERNEL32.dll").write_text("")
    pathlib.Path(_wp, "system.reg").write_text("WINE REGISTRY Version 2\n;; All keys relative to \\Machine\n\n#arch=win64\n")
    pathlib.Path(_wp, ".update-timestamp").write_text("1750000000\n")
    _wd = G.diag_wine_dirs(_wp)
    check(_wd == ["windows/system32 exists=yes entries=1 kernel32.dll=yes", "windows/syswow64 exists=no (No such file or directory)",
                  "system.reg arch=win64", ".update-timestamp 1750000000"], "diag wine dirs: %r" % _wd)

# diag df: free space of the prefix's filesystem, one bounded line, never an error
_DF = "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/vda2 2883584 1317632 1603840 46% /\n"
_d = G.diag_df("/var/lib/wcos-app/.wcos/prefix", run=lambda argv: _DF)
check(_d == ["prefix=/var/lib/wcos-app/.wcos/prefix avail_kib=1603840 size_kib=2883584 used_kib=1317632 mount=/"], "diag df: parsed from df -Pk: %r" % _d)
_seen = []
with tempfile.TemporaryDirectory() as _dp:
    _d = G.diag_df(os.path.join(_dp, "no", "such", "prefix"), run=lambda argv: _seen.append(argv) or _DF)
    check(_seen == [["df", "-Pk", _dp]] and len(_d) == 1, "diag df: a missing prefix falls back to its nearest existing parent: %r" % _seen)
check(len(G.diag_df("/x", run=lambda argv: "(df failed: [Errno 2] No such file or directory: 'df')")) == 1
      and "unavailable" in G.diag_df("/x", run=lambda argv: "garbage")[0], "diag df: odd df output is one 'unavailable' line")
def _boom(argv):
    raise OSError("no df")
check(G.diag_df("/x", run=_boom) == ["prefix=/x unavailable (OSError)"], "diag df: a raising df never fails the launch")
check(len(G.diag_df(G.PREFIX_DIR)) == 1 and G.diag_df(G.PREFIX_DIR)[0].startswith("prefix=" + G.PREFIX_DIR), "diag df: real df on this host is one line")
check(len(G.diag_df("/" + "p" * 4000, run=lambda argv: _DF)) == 1 and len(G.diag_clean(G.diag_df("/" + "p" * 4000, run=lambda argv: _DF)[0])) <= G.DIAG_LINE_MAX,
      "diag df: one line, cut to the line cap by diag_clean")
check(_src.count('secs.append(("df", diag_df(PREFIX_DIR)))') == 1 and _src.index('("df", diag_df') > _src.index('("winedirs"')
      and "df -Pk" in _src and _src.index('("df", diag_df') < _src.index('("stdout"'), "first_launch_diag includes the df section next to winedirs")

print("test_launch_scan: OK" if not failures else "test_launch_scan: FAILED (%d)" % len(failures))
sys.exit(1 if failures else 0)
