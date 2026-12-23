#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline checks for the Phase 1 exit 4 two-scope test. No QEMU, no root, no systemd.

  python3 compat/launcher/tests/test_two_scope.py   -> last line "test_two_scope: OK" (or FAILED)

Covers: syntax and layout of the host script and the guest payload, SKIP/77 without an image or QEMU,
the host verdict logic on synthetic serial logs (PASS and each FAIL reason), the guest checker's
parse/gather/judge against a fake /proc and cgroup tree, and the real launcher helper's --plan output
for the config shape the guest uses (as far as this box allows). Not covered: anything that needs the
guest (systemd-run --scope --uid, the real cgroup layout, the helper on the image's Python).
"""
import importlib.machinery, importlib.util, json, os, re, stat, subprocess, sys, tempfile, shutil
import pathlib

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
LAUNCHER = os.path.dirname(HERE)
REPO = os.path.dirname(os.path.dirname(LAUNCHER))
HOST = os.path.join(HERE, "two-scope-test.sh")
UNITS = os.path.join(LAUNCHER, "guest", "phase1-scopes-units")
GUEST = os.path.join(UNITS, "usr", "local", "sbin", "wcos-phase1-scopes")
UNIT = os.path.join(UNITS, "etc", "systemd", "system", "wcos-phase1-scopes.service")
STANDIN = os.path.join(UNITS, "usr", "libexec", "wcos-scopetest", "standin")
HELPER = os.path.join(LAUNCHER, "wcos-run-helper")

passed, failed = 0, []


def check(name, cond, detail=""):
    global passed
    if cond:
        passed += 1
        print("  ok   " + name)
    else:
        failed.append(name)
        print("  FAIL " + name + ((" -- " + detail) if detail else ""))


def run(cmd, **kw):
    kw.setdefault("capture_output", True)
    kw.setdefault("text", True)
    kw.setdefault("timeout", 60)
    return subprocess.run(cmd, **kw)


def mode(p):
    return stat.S_IMODE(os.stat(p).st_mode)


def is_exec_mode(m):
    # Git preserves only the executable bit and applies the checkout umask
    # (0022 -> 0755, 0002 -> 0775); reject missing exec or world-writable bits.
    return m in (0o755, 0o775)


def is_file_mode(m):
    # Non-executable tracked file under umask 0022 (0644) or 0002 (0664).
    return m in (0o644, 0o664)


def qemu_pids():
    return run(["pgrep", "-f", "qemu-system"]).stdout.split()


qemu_before = qemu_pids()

# ---- layout and syntax
check("mode helpers accept 0022/0002 umasks and reject world-write or wrong exec",
      is_exec_mode(0o755) and is_exec_mode(0o775)
      and not is_exec_mode(0o777) and not is_exec_mode(0o644) and not is_exec_mode(0o664)
      and is_file_mode(0o644) and is_file_mode(0o664)
      and not is_file_mode(0o666) and not is_file_mode(0o755) and not is_file_mode(0o775))
check("host script is executable", os.access(HOST, os.X_OK))
check("host script parses (bash -n)", run(["bash", "-n", HOST]).returncode == 0)
check("guest checker is executable (0755/0775)", is_exec_mode(mode(GUEST)), oct(mode(GUEST)))
check("guest checker compiles", run([sys.executable, "-B", "-c", "import pathlib, sys; compile(pathlib.Path(sys.argv[1]).read_text(), 'g', 'exec')", GUEST]).returncode == 0)
unit_text = pathlib.Path(UNIT).read_text()
check("guest unit is 0644/0664 and runs the checker before the selftest",
      is_file_mode(mode(UNIT)) and "ExecStart=/usr/local/sbin/wcos-phase1-scopes\n" in unit_text and "Before=wcos-selftest.service" in unit_text,
      oct(mode(UNIT)))
check("stand-in wine is 0755/0775 and parses (sh -n)",
      is_exec_mode(mode(STANDIN)) and run(["sh", "-n", STANDIN]).returncode == 0,
      oct(mode(STANDIN)))
check("stand-in only sleeps", "exec /bin/sleep" in pathlib.Path(STANDIN).read_text())
hs = pathlib.Path(HOST).read_text()
check("host script boots through systemd-boot-test.sh --extra-units with the staged payload",
      "systemd-image/systemd-boot-test.sh" in hs and '--extra-units "$STAGE"' in hs and "PAYLOAD=compat/launcher/guest/phase1-scopes-units" in hs)
check("host script installs the real helper into /usr/libexec/wcos", 'HELPER=compat/launcher/wcos-run-helper' in hs and 'usr/libexec/wcos/wcos-run-helper' in hs)
check("host script prints the exact PASS marker", 'echo "PHASE1-SCOPES: 2 apps, 2 scopes PASS"' in hs)
check("host script has FAIL (reason) and SKIP/77 paths", "2 apps, 2 scopes FAIL (" in hs and "PHASE1-SCOPES: SKIP" in hs and "exit 77" in hs)
check("pending.sh expects this hook path", "compat/launcher/tests/two-scope-test.sh" in pathlib.Path(REPO, "testing/smoke/phase1/pending.sh").read_text())
gs = pathlib.Path(GUEST).read_text()
check("guest never hard-codes a scope name (uses the helper plan)", re.search(r"--unit=app-[a-z0-9]", gs) is None and "app-scopeprobe" not in gs)
check("guest runs the helper in plan mode with the test switch", '"--plan"' in gs and 'WCOS_TEST_MODE' in gs and "--config" in gs)
check("guest turns every problem into FAIL, never SKIP", "exit(77)" not in gs and "PHASE1-SCOPES: SKIP" not in gs and "RESULT 2 apps, 2 scopes FAIL" in gs)
check("no raw EICAR string in the new files", "EICAR-STANDARD" not in gs + hs)

# ---- SKIP / 77 without an image or QEMU (never reaches the boot)
r = run([HOST], env=dict(os.environ, WCOS_SCOPES_IMAGE="/nonexistent/wcos.img"))
check("missing image: SKIP and exit 77", r.returncode == 77 and r.stdout.startswith("PHASE1-SCOPES: SKIP ") and "missing" in r.stdout, repr(r.stdout))
emptybin = tempfile.mkdtemp(prefix="wcos-nobin-")
img = os.path.join(emptybin, "fake.img"); pathlib.Path(img).write_text("x")
r = run(["/bin/bash", HOST], env={"PATH": emptybin, "WCOS_SCOPES_IMAGE": img, "HOME": emptybin})
check("missing qemu/OVMF: SKIP and exit 77, nothing booted", r.returncode == 77 and "PHASE1-SCOPES: SKIP" in r.stdout, repr((r.returncode, r.stdout, r.stderr)))
shutil.rmtree(emptybin, ignore_errors=True)
r = run([HOST, "--bogus"])
check("unknown option: usage, exit 2", r.returncode == 2)

# ---- host verdict on synthetic serial logs
tmp = tempfile.mkdtemp(prefix="wcos-twoscope-test-")
G = "PHASE1-SCOPES-GUEST: "
GOOD = "\r\n".join([
    "WCOS-BOOTCHECK: OK firewall=policy",
    "WCOS-EXTRA: started wcos-phase1-scopes.service",
    G + "begin slice=active uid=0 kernel=7.3.9",
    G + "plan app=wcos-scopeprobe-one.exe id=x unit=app-x.scope cgroup=wcos.slice/app-x.scope uid=1001",
    G + "RESULT 2 apps, 2 scopes PASS",
    G + "DONE",
    "WCOS-SYSTEMD-OK",
]) + "\r\n"
# judge() lifted out of the script so the boot exit code and the sha flag can be mutated without booting
JUDGE = hs.split('if [ "' + "$" + '{1:-}" = --verdict-only ]')[0].split("skip() {")[1].split("\n", 1)[1]


def verdict(text, bootrc=0, changed=0, name="log"):
    p = os.path.join(tmp, name)
    pathlib.Path(p).write_text(text)
    if bootrc == 0 and changed == 0:
        return run([HOST, "--verdict-only", p])
    return run(["bash", "-c", "set -u\n" + JUDGE + '\njudge "$1" "$2" "$3"\n', "x", p, str(bootrc), str(changed)])


r = verdict(GOOD)
check("synthetic good log: exact PASS line, exit 0", r.returncode == 0 and r.stdout == "PHASE1-SCOPES: 2 apps, 2 scopes PASS\n", repr(r.stdout))
bad_cases = {
    "guest RESULT FAIL": GOOD.replace("2 scopes PASS", "2 scopes FAIL (RuntimeError: x)"),
    "no RESULT line": GOOD.replace(G + "RESULT 2 apps, 2 scopes PASS\r\n", ""),
    "no DONE": GOOD.replace(G + "DONE\r\n", ""),
    "payload not started": GOOD.replace("WCOS-EXTRA: started wcos-phase1-scopes.service\r\n", ""),
    "no BOOTCHECK OK": GOOD.replace("WCOS-BOOTCHECK: OK firewall=policy\r\n", ""),
    "extra guest FAIL line": GOOD + G + "check FAIL something\r\n",
    "boot test not green": GOOD.replace("WCOS-SYSTEMD-OK\r\n", ""),
}
for name, text in bad_cases.items():
    r = verdict(text, name="bad-" + name.replace(" ", "-"))
    check("log with '%s': FAIL (reason), exit 1" % name,
          r.returncode == 1 and r.stdout.startswith("PHASE1-SCOPES: 2 apps, 2 scopes FAIL (") and r.stdout.count("PASS") <= 1 and not r.stdout.startswith("PHASE1-SCOPES: 2 apps, 2 scopes PASS"), repr(r.stdout))
r = verdict(GOOD, bootrc=1, name="rc1")
check("boot test exit 1 is a FAIL", r.returncode == 1 and "boot test exit 1" in r.stdout, repr(r.stdout))
r = verdict(GOOD, changed=1, name="sha")
check("image changed during the boot is a FAIL", r.returncode == 1 and "sha256 changed" in r.stdout, repr(r.stdout))
r = run([HOST, "--verdict-only", os.path.join(tmp, "nope")])
check("verdict-only on a missing log is a FAIL, not a SKIP", r.returncode == 1 and "FAIL" in r.stdout)

# ---- guest checker against a fake /proc and cgroup tree
G_MOD = importlib.util.module_from_spec(importlib.util.spec_from_loader("scopes_guest", importlib.machinery.SourceFileLoader("scopes_guest", GUEST)))
G_MOD.__spec__.loader.exec_module(G_MOD)

check("parse_cgroup reads the v2 line", G_MOD.parse_cgroup("12:cpu:/x\n0::/wcos.slice/app-a.scope\n") == "/wcos.slice/app-a.scope"
      and G_MOD.parse_cgroup("1:cpu:/x\n") is None)


def fake_tree(root, specs):
    """specs: {unit: [(pid, cgroup_path_in_proc, uid)]}. Returns (proc_root, cgroup_root)."""
    proc, cg = os.path.join(root, "proc"), os.path.join(root, "cg")
    for unit, procs in specs.items():
        d = os.path.join(cg, "wcos.slice", unit)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "cgroup.procs"), "w") as f:
            f.write("".join("%d\n" % p for p, _, _ in procs))
        for pid, path, uid in procs:
            pd = os.path.join(proc, str(pid))
            os.makedirs(pd, exist_ok=True)
            pathlib.Path(pd, "cgroup").write_text("0::%s\n" % path)
            pathlib.Path(pd, "status").write_text("Name:\tsleep\nUid:\t%d\t%d\t%d\t%d\nGid:\t1001\t1001\t1001\t1001\n" % (uid, uid, uid, uid))
    return proc, cg


def fake_systemctl(table):
    def f(args):
        if args[0] == "is-active":
            return table.get(args[-1], {}).get("active", "inactive") + "\n"
        return table.get(args[-1], {}).get(args[2], "") + "\n"   # show -p <Prop> --value <unit>
    return f


def observe(specs, apps, sysd, tag):
    proc, cg = fake_tree(os.path.join(tmp, tag), specs)
    rounds = [[G_MOD.gather(a, proc, cg, fake_systemctl(sysd)) for a in apps] for _ in range(2)]
    return G_MOD.judge(rounds)


A = {"name": "one.exe", "unit": "app-one-exe-0123456789abcdef.scope", "plan_cgroup": "wcos.slice/app-one-exe-0123456789abcdef.scope"}
B = {"name": "two.exe", "unit": "app-two-exe-fedcba9876543210.scope", "plan_cgroup": "wcos.slice/app-two-exe-fedcba9876543210.scope"}


def sysd_for(*apps, **over):
    d = {a["unit"]: {"active": "active", "Slice": "wcos.slice", "ControlGroup": "/wcos.slice/" + a["unit"]} for a in apps}
    for k, v in over.items():
        d[k].update(v)
    return d


def good_specs():
    return {A["unit"]: [(4101, "/wcos.slice/" + A["unit"], 1001)], B["unit"]: [(4102, "/wcos.slice/" + B["unit"], 1001)]}


check("guest judge: two apps, two scopes, uid 1001 -> PASS", observe(good_specs(), [A, B], sysd_for(A, B), "g1") == [])
s = good_specs(); s[B["unit"]] = [(4102, "/wcos.slice/nested.slice/" + B["unit"], 1001)]
check("guest judge: nested slice path -> FAIL", any("cgroup is" in x for x in observe(s, [A, B], sysd_for(A, B), "g2")))
s = good_specs(); s[B["unit"]] = [(4102, "/wcos.slice/" + A["unit"], 1001)]
check("guest judge: second app in the first app's scope -> FAIL", observe(s, [A, B], sysd_for(A, B), "g3") != [])
s = good_specs(); s[B["unit"]] = [(4102, "/system.slice/x.service", 1001)]
check("guest judge: app outside wcos.slice -> FAIL", observe(s, [A, B], sysd_for(A, B), "g4") != [])
s = good_specs(); s[B["unit"]] = [(4102, "/wcos.slice/" + B["unit"], 0)]
check("guest judge: app running as root -> FAIL", any("uid" in x for x in observe(s, [A, B], sysd_for(A, B), "g5")))
s = good_specs(); s[B["unit"]] = []
check("guest judge: empty scope -> FAIL", any("no process" in x for x in observe(s, [A, B], sysd_for(A, B), "g6")))
s = good_specs(); s[B["unit"]] = [(4101, "/wcos.slice/" + B["unit"], 1001)]
check("guest judge: shared pid -> FAIL", any("share a pid" in x for x in observe(s, [A, B], sysd_for(A, B), "g7")))
check("guest judge: scope not active -> FAIL", any("want active" in x for x in observe(good_specs(), [A, B], sysd_for(A, B, **{B["unit"]: {"active": "failed"}}), "g8")))
check("guest judge: Slice property wrong -> FAIL", any("Slice=" in x for x in observe(good_specs(), [A, B], sysd_for(A, B, **{A["unit"]: {"Slice": "system.slice"}}), "g9")))
check("guest judge: both apps got the same unit -> FAIL", any("same unit" in x for x in observe(good_specs(), [A, dict(A, name="x")], sysd_for(A), "g10")))
proc, cg = fake_tree(os.path.join(tmp, "g11"), good_specs())
r1 = [G_MOD.gather(a, proc, cg, fake_systemctl(sysd_for(A, B))) for a in (A, B)]
shutil.rmtree(os.path.join(proc, "4102"))
r2 = [G_MOD.gather(a, proc, cg, fake_systemctl(sysd_for(A, B))) for a in (A, B)]
check("guest judge: an app dies between two looks -> FAIL", any("not alive" in x for x in G_MOD.judge([r1, r2])))

# plan_problems on hand-made plans
okplan = {"ok": True, "mode": "new-scope", "uid": 1001, "unit": "app-x-0123456789abcdef.scope", "cgroup": "wcos.slice/app-x-0123456789abcdef.scope",
          "steps": [{}, {}, {"argv": ["/usr/bin/systemd-run", "--scope", "--quiet", "--collect", "--uid=1001", "--gid=1001", "--slice=wcos.slice", "--unit=app-x-0123456789abcdef", "--", "/s", "/e"]}]}
check("plan_problems accepts the launcher's argv shape", G_MOD.plan_problems(okplan) == [])
other = json.loads(json.dumps(okplan)); other["steps"][2]["argv"][6] = "--slice=wcos-apps.slice"
check("plan_problems rejects another slice", any("--slice=wcos.slice" in x for x in G_MOD.plan_problems(other)))
other = json.loads(json.dumps(okplan)); other["uid"] = 65534
check("plan_problems rejects a placeholder uid", any("uid" in x for x in G_MOD.plan_problems(other)))

# ---- the real helper's plan for the guest's config shape (invoker stands in for wcos-app on this box)
if os.getuid() == 0:
    print("  note: real-helper plan checks not run: running as root (the helper refuses uid 0 apps)")
else:
    d = os.path.join(tmp, "realplan"); os.makedirs(d)
    exes = []
    for n in G_MOD.APPS:
        p = os.path.join(d, n); pathlib.Path(p).write_bytes(b"MZ" + b"\0" * 126); os.chmod(p, 0o644); exes.append(p)
    conf = os.path.join(d, "launcher.conf")
    pathlib.Path(conf).write_text('run_as = "invoker"\nallow_world_writable_dirs = true\nwine = "%s"\nuse_gate = false\n' % G_MOD.STANDIN)
    plans = []
    for p in exes:
        r = run([sys.executable, HELPER, "--plan", "--json", "--config", conf, "--exec", p, "--cwd", "/"],
                env={"PATH": "/usr/bin:/bin", "WCOS_TEST_MODE": "1"})
        plans.append(json.loads(r.stdout) if r.returncode == 0 else {"error": r.stderr + r.stdout})
    check("real helper --plan works for both stand-in exes with the test switch", all(p.get("ok") for p in plans), repr(plans)[:300])
    if all(p.get("ok") for p in plans):
        old = G_MOD.APP_UID; G_MOD.APP_UID = os.getuid()
        try:
            check("real plans satisfy plan_problems (uid swapped for the invoker)", all(G_MOD.plan_problems(p) == [] for p in plans), repr([G_MOD.plan_problems(p) for p in plans]))
        finally:
            G_MOD.APP_UID = old
        check("the two exes get different units and cgroups", plans[0]["unit"] != plans[1]["unit"] and plans[0]["cgroup"] != plans[1]["cgroup"])
        check("units are app-<id>.scope directly below wcos.slice (level 2)", all(re.fullmatch(r"app-[a-z0-9_-]+\.scope", p["unit"]) and p["cgroup"] == "wcos.slice/" + p["unit"] and p["level"] == 2 for p in plans))
        run_argv = plans[0]["steps"][2]["argv"]
        check("run step is systemd-run --scope with the stand-in and no gate", run_argv[0] == "/usr/bin/systemd-run" and "--scope" in run_argv and G_MOD.STANDIN in run_argv and not any("wcos-gate" in a for a in run_argv), repr(run_argv))
    r = run([sys.executable, HELPER, "--plan", "--json", "--config", conf, "--exec", exes[0], "--cwd", "/"], env={"PATH": "/usr/bin:/bin"})
    check("without WCOS_TEST_MODE the helper refuses use_gate = false (the guest test needs the switch)", r.returncode == 126, "rc=%d" % r.returncode)

# ---- nothing left running
check("no qemu process started by this test", qemu_pids() == qemu_before, repr((qemu_before, qemu_pids())))
shutil.rmtree(tmp, ignore_errors=True)
print("test_two_scope: %d passed, %d failed" % (passed, len(failed)))
if failed:
    print("test_two_scope: FAILED (%d)" % len(failed))
    sys.exit(1)
print("test_two_scope: OK")
