#!/usr/bin/env python3
"""Tests for compat/launcher (wcos-run, wcos-run-helper, wcos-gate).

Everything runs through --dry-run/--plan or the gate script: no systemd, no
root, no QEMU, no Wine. Takes well under a second. Prints a stable last line:

    test_launcher: OK
"""
import json, os, re, shlex, shutil, stat, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
LAUNCHER = os.path.dirname(HERE)
REPO = os.path.dirname(os.path.dirname(LAUNCHER))
RUN = os.path.join(LAUNCHER, "wcos-run")
HELPER = os.path.join(LAUNCHER, "wcos-run-helper")
GATE = os.path.join(LAUNCHER, "wcos-gate")
WCOS_FW = os.path.join(REPO, "security", "firewall", "wcos_fw.py")
ID_RE = re.compile(r"\A[a-z0-9][a-z0-9_-]{0,47}\Z")

failures, skips = [], []


def check(cond, what):
    if not cond:
        failures.append(what)
        print("FAIL: " + what)


tmp = tempfile.mkdtemp(prefix="wcos-launcher-test-")
os.chmod(tmp, 0o700)
CONF = os.path.join(tmp, "relaxed.toml")
with open(CONF, "w") as f:
    f.write('run_as = "invoker"\nallow_world_writable_dirs = true\n')   # temp dir is under sticky /tmp; invoker because wcos-app does not exist on the box
GATELESS = os.path.join(tmp, "gateless.toml")
with open(GATELESS, "w") as f:
    f.write('run_as = "invoker"\nallow_world_writable_dirs = true\nuse_gate = false\n')


def mkexe(name, content=None, mode=0o755, sub=""):
    d = os.path.join(tmp, sub) if sub else tmp
    os.makedirs(d, mode=0o700, exist_ok=True)
    p = os.path.join(d, name)
    with open(p, "wb") as f:
        f.write(content if content is not None else b"MZ" + b"\0" * 126)
    os.chmod(p, mode)
    return p


def clean_env(**extra):
    e = {"PATH": "/usr/bin:/bin", "HOME": os.path.expanduser("~"), "LANG": "C.UTF-8",
         "WCOS_RUN_CONFIG": CONF}
    e.update(extra)
    return e


def run_client(exe, args=(), env=None, cwd=None, js=True):
    cmd = [sys.executable, RUN, "--dry-run"] + (["--json"] if js else []) + [exe] + list(args)
    p = subprocess.run(cmd, env=env if env is not None else clean_env(), cwd=cwd or tmp,
                       capture_output=True, text=True, timeout=20)
    out = None
    if js and p.stdout.strip().startswith("{"):
        out = json.loads(p.stdout)
    return p, out


def run_helper(exe, args=(), env_pairs=(), cwd=None, config=CONF, js=True):
    cmd = [sys.executable, HELPER, "--plan"] + (["--json"] if js else []) + ["--config", config, "--exec", exe,
                                                                          "--cwd", cwd or tmp]
    for e in env_pairs:
        cmd += ["--env", e]
    cmd += ["--"] + list(args)
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=20,
                       env=dict(os.environ, WCOS_TEST_MODE="1"))   # unit tests may use use_gate = false
    return p, (json.loads(p.stdout) if p.stdout.strip().startswith("{") else None)


def fw_id(real):
    """The expected id is whatever Security's wcos_fw.py app-id prints for the realpath.
    Returns None if it cannot be run. No copy of the rule lives in this test."""
    fw = subprocess.run([sys.executable, WCOS_FW, "app-id", real], capture_output=True, text=True)
    kv = dict(l.split("=", 1) for l in fw.stdout.splitlines() if "=" in l)
    if fw.returncode != 0 or "id" not in kv:
        return None
    return kv


HAVE_FW = os.path.exists(WCOS_FW) and fw_id("/opt/wcos/probe.exe") is not None


# --- 1. id derivation + exact systemd-run argv -------------------------------
exe = mkexe("Hello World (1).EXE")
real = os.path.realpath(exe)
p, plan = run_client(exe, ["a", "b c", "--flag=1"])
check(p.returncode == 0 and plan and plan["ok"], "dry-run succeeds: " + p.stderr)
if plan:
    kv = fw_id(real) if HAVE_FW else None
    ident = kv["id"] if kv else plan["id"]
    if kv:
        check(plan["id"] == ident, "id %s == wcos_fw app-id %s" % (plan["id"], ident))
    else:
        skips.append("wcos_fw app-id unavailable: id compared only for shape")
    check(ID_RE.match(plan["id"]) is not None, "id matches the firewall ID_RE")
    check(len(plan["id"]) <= 48, "id is at most 48 characters (%d)" % len(plan["id"]))
    check(plan["unit"] == "app-%s.scope" % ident, "unit name")
    check(plan["cgroup"] == "wcos.slice/app-%s.scope" % ident and plan["level"] == 2, "cgroup path + level 2")
    check(plan["exe"] == real, "exe is the realpath")
    run = plan["steps"][2]["argv"]
    check(run[0] == "/usr/bin/systemd-run" and "--scope" in run, "systemd-run --scope")
    check("--uid=%d" % plan["uid"] in run and "--gid=%d" % plan["gid"] in run, "--uid/--gid from the helper, not the caller")
    check("--slice=wcos.slice" in run and "--unit=app-" + ident in run, "--slice/--unit")
    sep = run.index("--")
    check(run[sep + 1] == "/usr/libexec/wcos/wcos-gate" and run[sep + 3] == "--", "gate wraps the app by default")
    check(run[sep + 4:] == ["/usr/bin/wine", real, "a", "b c", "--flag=1"], "wine argv with exe + args intact")
    # text mode prints the same argv
    p2, _ = run_client(exe, ["a", "b c", "--flag=1"], js=False)
    check(("argv: " + shlex.join(run)).replace("<pid>", "") in p2.stdout.replace("<pid>", ""), "text dry-run prints the same argv")
    check("id=" + ident in p2.stdout, "text dry-run prints the id")
    # gate off = exactly the agreed shape
    p3, plan3 = run_client(exe, ["x"], env=clean_env(WCOS_RUN_CONFIG=GATELESS, WCOS_TEST_MODE="1"))
    r3 = plan3["steps"][2]["argv"] if plan3 else []
    check(r3[r3.index("--") + 1:] == ["/usr/bin/wine", real, "x"], "use_gate=false gives the bare '-- wine EXE' shape")
    # same exe reached through a symlink: client resolves, same id
    link = os.path.join(tmp, "link.exe")
    os.symlink(exe, link)
    p4, plan4 = run_client(link)
    check(plan4 and plan4["id"] == ident, "symlink to the exe maps to the same id (realpath is hashed)")

# --- 2. sanitizing -----------------------------------------------------------
names = ["My App (1).EXE", "UPPER.EXE", "ÄÖ.exe", ".hidden.exe", "_x.exe", "a" * 80 + ".exe",
         "we ird'\"name;rm -rf.exe", "tab\there.exe", "multi\nline.exe", "-dash.exe", "x--y__z.exe", "日本語.exe"]
for n in names:
    q = mkexe(n, sub="san")
    pp, pl = run_client(q)
    if not (pl and pl.get("ok")):
        check(False, "sanitize case %r failed: %s" % (n, pp.stderr))
        continue
    kv = fw_id(os.path.realpath(q)) if HAVE_FW else None
    if kv:
        check(pl["id"] == kv["id"], "sanitized id for %r: %s == wcos_fw %s" % (n, pl["id"], kv["id"]))
    check(ID_RE.match(pl["id"]) is not None, "ID_RE for %r: %s" % (n, pl["id"]))
    check(len(pl["id"]) <= 48, "id length <= 48 for %r" % n)
    check(re.fullmatch(r"[a-z0-9_-]+", pl["unit"][:-len(".scope")]) is not None, "unit chars for %r" % n)
    check(len(pl["unit"]) <= 60, "unit length for %r" % n)
a = run_client(mkexe("same.exe", sub="d1"))[1]
b = run_client(mkexe("same.exe", sub="d2"))[1]
check(a and b and a["id"] != b["id"] and a["id"].split("-")[0:-1] == b["id"].split("-")[0:-1],
      "same basename in two dirs: same name part, different hash")

# --- 3. environment filtering -------------------------------------------------
hostile = clean_env(LD_PRELOAD="/tmp/evil.so", LD_LIBRARY_PATH="/tmp", WINEDLLOVERRIDES="mscoree=d",
                    WINESERVER="/tmp/ws", BASH_ENV="/tmp/x", HOME="/tmp/evil-home", SHELL="/bin/evil",
                    LC_ALL="C.UTF-8", WINEDEBUG="-all", DISPLAY=":99", WAYLAND_DISPLAY="wayland-0")
hostile["PATH"] = "/tmp/evilbin:/usr/bin"
pp, pl = run_client(exe, env=hostile)
if pl:
    env = pl["env"]
    check(env["PATH"] == "/usr/local/bin:/usr/bin:/bin", "PATH is fixed")
    check(env["HOME"] == pl["home"] and env["HOME"] != "/tmp/evil-home", "HOME is the run-as user's, not the caller's")
    check(env["WINEPREFIX"] == pl["home"] + "/.wcos/prefix", "WINEPREFIX fixed under the user's home")
    check(not any(k in env for k in ("LD_PRELOAD", "LD_LIBRARY_PATH", "WINEDLLOVERRIDES", "WINESERVER", "BASH_ENV", "SHELL")),
          "dangerous variables never reach the app")
    check(env.get("LC_ALL") == "C.UTF-8" and env.get("LANG") == "C.UTF-8" and env.get("DISPLAY") == ":99"
          and env.get("WAYLAND_DISPLAY") == "wayland-0" and env.get("WINEDEBUG") == "-all", "allow-listed variables pass")
    allowed = {"HOME", "USER", "LOGNAME", "PATH", "WINEPREFIX", "LANG", "LC_ALL", "LC_CTYPE", "DISPLAY",
               "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "WINEDEBUG"}
    check(set(env) <= allowed, "env has only allow-listed names: %s" % sorted(set(env) - allowed))
# the helper must not trust the client's filtering
pp, pl = run_helper(exe, env_pairs=["LD_PRELOAD=/tmp/evil.so", "HOME=/tmp/evil-home", "PATH=/tmp", "LANG=C"])
check(pl and sorted(pl["dropped_env"]) == ["HOME", "LD_PRELOAD", "PATH"] and pl["env"]["HOME"] != "/tmp/evil-home",
      "helper re-filters: unlisted names are dropped, fixed ones are not overridable")
for bad in ["WINEPREFIX=/tmp/other", "DISPLAY=:0;rm -rf /", "XDG_RUNTIME_DIR=/tmp/x", "WINEDEBUG=+all rm",
            "LANG=a b", "LC_ALL=" + "x" * 100, "noequals", "LANG=a\nb"]:
    pp, pl = run_helper(exe, env_pairs=[bad])
    check(pl and not pl["ok"] and pl["error"] in ("bad-env", "prefix-not-allowed"), "bad env rejected: %r" % bad)

# --- 4. path validation rejects (helper called directly, as a hostile caller could)
def rejects(code, exe_path, **kw):
    pp, pl = run_helper(exe_path, **kw)
    check(pl is not None and pl.get("ok") is False and pl.get("error") == code and pp.returncode == 2,
          "reject %s: got %s" % (code, (pl or {}).get("error", pp.stderr.strip())))

rejects("not-absolute", "relative/app.exe")
rejects("not-absolute", "app.exe")
rejects("not-canonical", tmp + "/../" + os.path.basename(tmp) + "/Hello World (1).EXE")
rejects("not-canonical", tmp + "//Hello World (1).EXE")
rejects("symlink-in-path", link)
os.symlink(tmp, os.path.join(tmp, "dirlink"))
rejects("symlink-in-path", os.path.join(tmp, "dirlink", "Hello World (1).EXE"))
rejects("not-found", os.path.join(tmp, "nope.exe"))
rejects("not-regular", tmp)
os.mkfifo(os.path.join(tmp, "fifo.exe"))
rejects("not-regular", os.path.join(tmp, "fifo.exe"))
rejects("not-mz", mkexe("text.exe", b"#!/bin/sh\n" + b"\0" * 100))
rejects("too-small", mkexe("tiny.exe", b"MZ"))
rejects("writable-exe", mkexe("ww.exe", mode=0o666))
rejects("writable-exe", mkexe("gw.exe", mode=0o775))
rejects("bad-path", "")
STRICT = os.path.join(tmp, "strict.toml")
open(STRICT, "w").write('run_as = "invoker"\n')
rejects("writable-dir", exe, config=STRICT)   # default allow_world_writable_dirs=false: /tmp is group/world writable
bad_cwd = run_helper(exe, cwd="/nonexistent-dir-xyz")[1]
check(bad_cwd and bad_cwd.get("error") == "bad-cwd", "bad cwd rejected")
too_many = run_helper(exe, args=["x"] * 2000)[1]
check(too_many and too_many.get("error") == "args-too-big", "absurd argument counts rejected")
# the client turns a missing exe into a helper error, not a crash
pp, _ = run_client(os.path.join(tmp, "missing.exe"), js=False)
check(pp.returncode == 2 and "error=not-found" in pp.stdout, "client dry-run surfaces not-found")
# config hygiene
badconf = os.path.join(tmp, "bad.toml")
for body, why in [("nonsense = 1\n", "unknown key"), ('slice = "wcos-x.slice"\n', "dash in slice"),
                  ('use_gate = "yes"\n', "wrong type"), ('on_firewall_failure = "maybe"\n', "bad enum")]:
    open(badconf, "w").write(body)
    pp = subprocess.run([sys.executable, HELPER, "--plan", "--json", "--config", badconf, "--exec", exe],
                        capture_output=True, text=True)
    check(pp.returncode == 2 and '"ok": false' in pp.stdout, "config rejected: " + why)
pp = subprocess.run([sys.executable, HELPER, "--config", CONF, "--exec", exe], capture_output=True, text=True)
check(pp.returncode == 2 and "config-override" in pp.stderr, "--config is refused outside --plan")
if os.geteuid() != 0:
    pp = subprocess.run([sys.executable, HELPER, "--exec", exe], capture_output=True, text=True)
    check(pp.returncode == 2 and "not-root" in pp.stderr, "helper refuses to run for real unless root")

# --- 5. recursion guard -------------------------------------------------------
cg = os.path.join(tmp, "cgroup")
def guard(content):
    open(cg, "w").write(content)
    pp, pl = run_client(exe, ["arg"], env=clean_env(WCOS_RUN_PROC_CGROUP=cg))
    return pl
g = guard("0::/wcos.slice/app-foo-12345678.scope\n")
check(g and g["mode"] == "direct" and g["argv"] == ["/usr/bin/wine", real, "arg"], "inside app scope: exec wine directly")
for content, why in [("0::/user.slice/user-1000.slice/session-1.scope\n", "ordinary session"),
                     ("0::/wcos.slice/wineserver.scope\n", "wineserver scope"),
                     ("0::/system.slice/wcos.slice/app-x-12345678.scope\n", "not anchored at the root"),
                     ("0::/wcos.slice/app-x-12345678.scope/evil\n", "sub-cgroup of a scope is not a scope path"),
                     ("", "empty")]:
    g = guard(content)
    check(g and g["mode"] != "direct", "no recursion shortcut for: " + why)
pp = subprocess.run([sys.executable, RUN, "--dry-run", "--json", exe], capture_output=True, text=True,
                    env=clean_env(WCOS_RUN_PROC_CGROUP="/nonexistent"), cwd=tmp)
check(pp.returncode == 0, "missing cgroup file means not-in-scope, not a crash")

# --- 6. join an already running scope; wineserver already up -----------------
root = os.path.join(tmp, "cgroot")
ident = run_client(exe)[1]["id"]
os.makedirs(os.path.join(root, "wcos.slice", "app-%s.scope" % ident))
open(os.path.join(root, "wcos.slice", "app-%s.scope" % ident, "cgroup.procs"), "w").write("")
cgconf = os.path.join(tmp, "cg.toml")
open(cgconf, "w").write('run_as = "invoker"\nallow_world_writable_dirs = true\ncgroup_root = "%s"\n' % root)
pl = run_helper(exe, config=cgconf)[1]
check(pl["mode"] == "new-scope" and not pl["wineserver_running"], "empty scope cgroup + no wineserver: new scope, start wineserver")
open(os.path.join(root, "wcos.slice", "app-%s.scope" % ident, "cgroup.procs"), "w").write("4242\n")
WS = "wineserver-%d.scope" % os.getuid()      # default wineserver_scope = wineserver-uid, uid = run_as (invoker here)
os.makedirs(os.path.join(root, "wcos.slice", WS))
open(os.path.join(root, "wcos.slice", WS, "cgroup.procs"), "w").write("77\n")
pl = run_helper(exe, config=cgconf)[1]
check(pl["mode"] == "join-scope" and pl["wineserver_running"], "active scope: join it; wineserver already running")
check(pl["steps"][0]["skipped"] and not pl["steps"][1]["skipped"], "join skips the wineserver start but still applies the firewall")
ws = run_helper(exe)[1]["steps"][0]["argv"]
check("IPAddressDeny=any" in ws and "--unit=wineserver-%d" % os.getuid() in ws and "--slice=wcos.slice" in ws
      and ws[-2:] == ["/usr/bin/wineserver", "-p"], "wineserver scope: own unit, slice, no network, persistent")
fw = run_helper(exe)[1]["steps"][1]["argv"]
check(fw[-3:] == ["--json", "apply", "/etc/wcos/firewall.toml"] or fw[-4:-1] == ["--json", "apply", "/etc/wcos/firewall.toml"],
      "firewall step is 'wcos_fw --json apply POLICY'")

# --- 7. cross-check against Security's id rule ------------------------------
# The expected id is READ from wcos_fw.py app-id (never recomputed here), so a change of
# the hash length on their side needs no change here. Each case must go red if the rule drifts.
XC = [("underscore start", "_x.exe"),
      ("underscore start, long", "_" + "a" * 60 + ".exe"),
      ("underscore start, long with dashes", "_" + "bc-" * 25 + ".exe"),
      ("very long name", "L" * 120 + ".exe"),
      ("unicode", "\u00c4\u00d6\u65e5\u672c\u8a9e.exe"),
      ("spaces", "My App (1).EXE"),
      ("uppercase", "UPPER.EXE"),
      ("leading dot", ".hidden.exe")]
if not HAVE_FW:
    skips.append("wcos_fw.py app-id absent or failing: cross-check skipped")
else:
    for label, n in XC:
        q = mkexe(n, sub="xc")
        rp = os.path.realpath(q)
        pl = run_client(q)[1]
        kv = fw_id(rp)
        if not (pl and pl.get("ok")) or kv is None:
            check(False, "cross-check %s: launcher or wcos_fw failed" % label)
            continue
        check(pl["id"] == kv["id"], "cross-check %s: launcher id %s == wcos_fw id %s" % (label, pl["id"], kv["id"]))
        check(pl["cgroup"] == kv.get("cgroup") and str(pl["level"]) == kv.get("level")
              and pl["unit"] == kv.get("scope_unit"), "cross-check %s: cgroup/level/unit match wcos_fw" % label)
        check(len(pl["id"]) <= 48, "cross-check %s: id length %d <= 48" % (label, len(pl["id"])))
        check(ID_RE.match(pl["id"]) is not None, "cross-check %s: id is a valid app id" % label)
        check(pl["exe"] == rp, "cross-check %s: the plan names the realpath" % label)
    # the hash is over the resolved realpath: a symlink with another name gets the target's id
    tgt = mkexe("Target Name.EXE", sub="rp")
    lnk = os.path.join(tmp, "rp", "alias.exe")
    os.symlink(tgt, lnk)
    pl = run_client(lnk)[1]
    kt, kl = fw_id(os.path.realpath(tgt)), fw_id(lnk)
    check(pl and kt and pl["id"] == kt["id"], "symlink launch: id equals wcos_fw app-id of the realpath")
    check(kt and kl and kt["id"] != kl["id"] and pl["id"] != kl["id"],
          "symlink launch: id is not the id of the unresolved symlink path (basenames differ)")
    pp, pd = run_helper(lnk)
    check(pd and pd.get("error") == "symlink-in-path", "helper refuses an unresolved symlink path")

# --- 9. run-as account: dry-run placeholder, real path fails closed ------------
DEF = os.path.join(tmp, "defaults.toml")
open(DEF, "w").write("allow_world_writable_dirs = true\n")      # no run_as: default is the dedicated account
pp, pl = run_helper(exe, config=DEF)
import pwd as _pwd
try:
    _pwd.getpwnam("wcos-app")
    have_acct = True
except KeyError:
    have_acct = False
if have_acct:
    check(pl and pl.get("ok") and pl["user"] == "wcos-app", "default run_as is wcos-app")
else:
    check(pl and pl.get("ok") and pl["user"] == "wcos-app" and pl["uid"] == 65534,
          "dry-run works without the wcos-app account (placeholder uid), got %s" % (pl,))
    pp2, pl2 = run_client(exe, env=clean_env(WCOS_RUN_CONFIG=DEF))
    check(pp2.returncode == 0 and pl2 and pl2.get("ok"), "client dry-run works without the wcos-app account: " + pp2.stderr)
import importlib.machinery, importlib.util
_ld = importlib.machinery.SourceFileLoader("wcos_run_helper", HELPER)
_spec = importlib.util.spec_from_loader("wcos_run_helper", _ld)
H = importlib.util.module_from_spec(_spec)
sys.modules["wcos_run_helper"] = H
_ld.exec_module(H)
check(H.DEFAULTS["run_as"] == "wcos-app", "default run_as is the dedicated account wcos-app")
check(H.DEFAULTS["use_gate"] is True and H.DEFAULTS["on_firewall_failure"] == "block", "gate on and fail closed by default")
if not have_acct:
    try:
        H.resolve_user(dict(H.DEFAULTS), plan_mode=False)
        check(False, "real path must fail when the run_as account is missing")
    except H.Reject as e:
        check(e.code == "no-user", "real path fails closed with no-user when the account is missing (got %s)" % e.code)
try:
    H.resolve_user(dict(H.DEFAULTS, run_as="wcos-no-such-account-xyz"), plan_mode=False)
    check(False, "missing account rejected in real mode")
except H.Reject as e:
    check(e.code == "no-user", "missing account rejected in real mode with no-user")
try:
    H.resolve_user(dict(H.DEFAULTS, run_as="root"), plan_mode=False)
    check(False, "root refused")
except H.Reject as e:
    check(e.code == "uid-zero", "run_as root refused")

# --- 10. firewall result is judged fail closed --------------------------------
fp_plan = {"id": "abc-1234", "cgroup": "wcos.slice/app-abc-1234.scope"}
def fwok(rc, out):
    return H.firewall_ok(rc, out, fp_plan)[0]
WSG = "wcos.slice/wineserver-1000.scope"
fp_plan["wineserver_cgroup"] = WSG
OKWS = ', "wineserver_scopes": ["wcos.slice/wineserver-1000.scope"]'
check(fwok(0, '{"applied": true, "skipped_apps": []' + OKWS + '}'), "apply ok, nothing skipped, wineserver scope covered")
check(not fwok(0, '{"applied": true, "skipped_apps": []}'), "missing wineserver_scopes -> fail")
check(not fwok(0, '{"skipped_apps": [], "wineserver_scopes": []}'), "no wineserver scope covered -> fail")
check(not fwok(0, '{"skipped_apps": [], "wineserver_scopes": ["wcos.slice/wineserver.scope"]}'), "only another wineserver scope covered -> fail")
check(not fwok(0, '{"skipped_apps": [], "wineserver_scopes": "x"}'), "wineserver_scopes not a list -> fail")
check(fwok(0, '{"skipped_apps": [{"id": "other-1", "cgroup": "wcos.slice/app-other-1.scope"}]' + OKWS + '}'), "another app skipped is not ours")
check(not fwok(0, '{"skipped_apps": [{"id": "abc-1234", "cgroup": "wcos.slice/app-abc-1234.scope"}]}'), "our cgroup skipped -> fail")
check(not fwok(0, '{"skipped_apps": [{"id": "abc-1234", "cgroup": "elsewhere"}]}'), "our id skipped -> fail")
check(not fwok(0, '{"skipped_apps": ["wcos.slice/app-abc-1234.scope"]}'), "our cgroup skipped (string form) -> fail")
check(not fwok(1, '{"skipped_apps": []}'), "apply rc 1 -> fail")
check(not fwok(3, '{"skipped_apps": []}'), "apply rc 3 (fallback) -> fail")
check(not fwok(0, 'not json'), "non-JSON output -> fail")
check(not fwok(0, '{"applied": true}'), "missing skipped_apps -> fail")
check(not fwok(0, '{"skipped_apps": "x"}'), "skipped_apps not a list -> fail")
check(not fwok(0, '[]'), "JSON that is not an object -> fail")

# --- 7b. wineserver scope default (Coordinator: wineserver-<uid>) ---------------------
check(H.DEFAULTS["wineserver_scope"] == "wineserver-uid", "default wineserver_scope is wineserver-uid")
pld = run_helper(exe)[1]
check(pld and pld.get("wineserver_cgroup") == "wcos.slice/wineserver-%d.scope" % pld["uid"],
      "default plan uses wcos.slice/wineserver-<uid>.scope, got %s" % (pld or {}).get("wineserver_cgroup"))
OLDWS = os.path.join(tmp, "oldws.toml")
open(OLDWS, "w").write('run_as = "invoker"\nallow_world_writable_dirs = true\nwineserver_scope = "wineserver"\n')
plo = run_helper(exe, config=OLDWS)[1]
check(plo and plo.get("wineserver_cgroup") == "wcos.slice/wineserver.scope", "wineserver_scope=wineserver still selects wineserver.scope")

# --- 7c. Security's published 16-hex vectors ----------------------------------
VECTORS = [("/usr/bin/7z.exe", "7z-exe-fefadf29dc096953"),
           ("/home/u/My Apps/Notepad++.exe", "notepad-exe-0336912da7cc037c"),
           ("/opt/wcos/\u30e1\u30e2\u5e33.exe", "exe-36f01c157d25d2f3"),
           ("/opt/wcos/" + "_" * 45 + ".exe", "app-" + "_" * 27 + "-e0b7095903fc7d7d")]
check(len(VECTORS[3][1]) == 48, "the underscore vector is 48 characters")
if not HAVE_FW:
    skips.append("wcos_fw absent: published vectors not checked")
else:
    import importlib.machinery as _m, importlib.util as _u
    _l = _m.SourceFileLoader("wcos_fw_policy_t", os.path.join(os.path.dirname(WCOS_FW), "fw_policy.py"))
    FP = _u.module_from_spec(_u.spec_from_loader("wcos_fw_policy_t", _l))
    sys.modules["wcos_fw_policy_t"] = FP
    _l.exec_module(FP)
    for path, want in VECTORS:
        got_cli = fw_id(path)
        got_fn = FP.app_id_for_path(path)
        got_helper = H.app_id(path, dict(H.DEFAULTS, wcos_fw=WCOS_FW))
        check(got_cli is not None and got_cli["id"] == want, "vector %r: wcos_fw app-id gives %s, expected %s" % (path, (got_cli or {}).get("id"), want))
        check(got_fn == want, "vector %r: fw_policy.app_id_for_path gives %s, expected %s" % (path, got_fn, want))
        check(got_helper == want, "vector %r: launcher app_id gives %s, expected %s" % (path, got_helper, want))
        check(len(want) <= 48, "vector id length <= 48")

# --- 8. the gate script --------------------------------------------------------
def gate(feed):
    fifo = os.path.join(tmp, "gate.fifo")
    if os.path.exists(fifo):
        os.unlink(fifo)
    os.mkfifo(fifo)
    proc = subprocess.Popen(["/bin/sh", GATE, fifo, "--", "/bin/echo", "started"], stdout=subprocess.PIPE, text=True)
    fd = os.open(fifo, os.O_WRONLY)
    if feed is not None:
        os.write(fd, feed)
    os.close(fd)
    out, _ = proc.communicate(timeout=10)
    return proc.returncode, out
check(gate(b"go\n") == (0, "started\n"), "gate releases the app on 'go'")
check(gate(None)[0] == 126, "gate: helper closes without 'go' -> app never starts")
check(gate(b"nope\n") == (126, ""), "gate: wrong token -> app never starts")
check(subprocess.run(["/bin/sh", GATE], capture_output=True).returncode == 126, "gate with no args fails closed")

# --- use_gate = false guard: honoured only with WCOS_TEST_MODE=1 and a test policy (--plan --config) ---
def guard_helper(config, test_mode):
    e = {k: v for k, v in os.environ.items() if k != "WCOS_TEST_MODE"}
    if test_mode:
        e["WCOS_TEST_MODE"] = "1"
    cmd = [sys.executable, HELPER, "--plan", "--json"] + (["--config", config] if config else []) + ["--exec", exe]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=20, env=e)

BLOCKMSG = "wcos-run: blocked: use_gate=false not allowed"
pg = guard_helper(GATELESS, False)
check(pg.returncode == 126 and BLOCKMSG in pg.stderr, "use_gate=false without WCOS_TEST_MODE is refused with exit 126: rc=%d %r" % (pg.returncode, pg.stderr))
pg = guard_helper(GATELESS, True)
check(pg.returncode == 0, "use_gate=false with WCOS_TEST_MODE=1 and a test policy is honoured: rc=%d %r" % (pg.returncode, pg.stderr))
import importlib.machinery as _m, importlib.util as _u
_l = _m.SourceFileLoader("wcos_run_helper_guard", HELPER)
HG = _u.module_from_spec(_u.spec_from_loader("wcos_run_helper_guard", _l)); _l.exec_module(HG)
_saved = os.environ.get("WCOS_TEST_MODE")
os.environ["WCOS_TEST_MODE"] = "1"
check(HG.use_gate_allowed({"use_gate": False}, HG.CONF_PATH, True) is False,
      "switch set but config is the installed /etc/wcos/launcher.conf (not a test policy): refused")
check(HG.use_gate_allowed({"use_gate": False}, GATELESS, False) is False,
      "switch set and test config, but not plan mode (real launch): refused")
check(HG.use_gate_allowed({"use_gate": False}, None, True) is False,
      "switch set but no --config (installed policy): refused")
check(HG.use_gate_allowed({"use_gate": False}, GATELESS, True) is True, "switch set, plan mode, test config: honoured")
os.environ.pop("WCOS_TEST_MODE", None)
check(HG.use_gate_allowed({"use_gate": False}, GATELESS, True) is False, "no switch: refused even with a test config")
check(HG.use_gate_allowed({"use_gate": True}, None, False) is True, "use_gate=true is never refused")
if _saved is not None:
    os.environ["WCOS_TEST_MODE"] = _saved
# client dry-run without the switch is refused too
pc = subprocess.run([sys.executable, RUN, "--dry-run", exe], capture_output=True, text=True,
                    env=dict({k: v for k, v in clean_env(WCOS_RUN_CONFIG=GATELESS).items() if k != "WCOS_TEST_MODE"}), timeout=20)
check(pc.returncode == 126 and BLOCKMSG in pc.stderr, "client dry-run: use_gate=false without WCOS_TEST_MODE refused: rc=%d" % pc.returncode)

# --- gate opens no sockets while it waits for 'go' -------------------------------------------
if os.path.isdir("/proc/self/fd"):
    gfifo = os.path.join(tmp, "sockgate.fifo")
    os.mkfifo(gfifo, 0o600)
    gp = subprocess.Popen(["/bin/sh", GATE, gfifo, "--", "/bin/true"])
    import time as _t
    _t.sleep(0.5)
    def socks(pid):
        out = []
        for fd in os.listdir("/proc/%d/fd" % pid):
            try:
                t = os.readlink("/proc/%d/fd/%s" % (pid, fd))
            except OSError:
                continue
            if t.startswith("socket:"):
                out.append(t)
        return out
    kids = subprocess.run(["ps", "-o", "pid=", "--ppid", str(gp.pid)], capture_output=True, text=True).stdout.split()
    found = socks(gp.pid) + [x for k in kids for x in socks(int(k))]
    blocked = gp.poll() is None
    check(blocked and not found, "gate blocks on the FIFO and has no socket fds before 'go' (sockets: %s)" % found)
    wfd = os.open(gfifo, os.O_WRONLY)
    os.write(wfd, b"go\n")
    os.close(wfd)
    check(gp.wait(timeout=10) == 0, "gate runs the command after 'go'")
    os.unlink(gfifo)
else:
    skips.append("gate socket check: /proc not available")

shutil.rmtree(tmp, ignore_errors=True)
for s in skips:
    print("SKIP: " + s)
if failures:
    print("test_launcher: FAILED (%d)" % len(failures))
    sys.exit(1)
print("test_launcher: OK")
