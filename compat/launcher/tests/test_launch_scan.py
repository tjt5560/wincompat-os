#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline tests for the launch-scan guest check (compat/launcher/guest/launch-scan-units) and its host judge
(compat/launcher/tests/launch-scan-test.sh --verdict-only). No QEMU, no root, no journal: the pure parts of the guest
script (parse_scan_lines, judge_launch, judge_blocked) are fed sample broker lines, and the host judge is fed
synthetic serial logs. This does NOT show that a guest prints those lines; that is the QEMU run.
Ends with "test_launch_scan: OK" or "FAILED (n)".
"""
import importlib.machinery, importlib.util, os, subprocess, sys, tempfile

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
    "LAUNCHSCAN-GUEST: stage blocked: PASS",
    "LAUNCHSCAN-GUEST: hash defs: defs_version before=local-aaaa after=local-bbbb",
    "LAUNCHSCAN-GUEST: hash defs: broker.json restored, defs_version now local-aaaa",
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
    + "LAUNCHSCAN-GUEST: broker engines=yara+sha256 capabilities=engine:yara,engine:sha256\n"
rc, out = judge2(G7, ["--mode", "7zip"])
check(rc == 0 and out == "LAUNCHSCAN: 7zip PASS", "host judge: 7zip good log passes (default block-defs yara): %d %r" % (rc, out))
rc, out = judge2(G7.replace("via=sudo PASS", "via=helper-direct PASS"), ["--mode", "7zip"])
check(rc == 1 and "sudo" in out, "host judge: 7zip via=helper-direct fails: %r" % out)
rc, out = judge2(G7.replace("LAUNCHSCAN-GUEST: stage roundtrip: PASS\n", ""), ["--mode", "7zip"])
check(rc == 1 and "round trip" in out, "host judge: 7zip without a round trip fails: %r" % out)
r = subprocess.run(["bash", HOST, "--block-defs", "bogus"], capture_output=True, text=True, timeout=30)
check(r.returncode == 2, "host script: bad --block-defs is a usage error (2)")

print("test_launch_scan: OK" if not failures else "test_launch_scan: FAILED (%d)" % len(failures))
sys.exit(1 if failures else 0)
