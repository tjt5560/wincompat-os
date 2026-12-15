#!/usr/bin/env python3
"""Tests for compat/launcher (wcos-run, wcos-run-helper, wcos-gate).

Everything runs through --dry-run/--plan or the gate script: no systemd, no
root, no QEMU, no Wine. Takes well under a second. Prints a stable last line:

    test_launcher: OK
"""
import hashlib, json, os, re, shlex, shutil, stat, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
LAUNCHER = os.path.dirname(HERE)
REPO = os.path.dirname(os.path.dirname(LAUNCHER))
RUN = os.path.join(LAUNCHER, "wcos-run")
HELPER = os.path.join(LAUNCHER, "wcos-run-helper")
GATE = os.path.join(LAUNCHER, "wcos-gate")
WCOS_FW = os.path.join(REPO, "security", "firewall", "wcos_fw.py")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,38}-[0-9a-f]{8}$")

failures, skips = [], []


def check(cond, what):
    if not cond:
        failures.append(what)
        print("FAIL: " + what)


tmp = tempfile.mkdtemp(prefix="wcos-launcher-test-")
os.chmod(tmp, 0o700)
CONF = os.path.join(tmp, "relaxed.toml")
with open(CONF, "w") as f:
    f.write("allow_world_writable_dirs = true\n")   # the temp dir lives under sticky /tmp
GATELESS = os.path.join(tmp, "gateless.toml")
with open(GATELESS, "w") as f:
    f.write("allow_world_writable_dirs = true\nuse_gate = false\n")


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
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    return p, (json.loads(p.stdout) if p.stdout.strip().startswith("{") else None)


def expected_id(real, name_override=None):
    """Independent re-statement of the rule, written out in the test."""
    n = (name_override if name_override is not None else os.path.basename(real)).lower()
    n = re.sub(r"[^a-z0-9_-]+", "-", n)
    n = re.sub(r"-{2,}", "-", n).strip("-")[:39].strip("-")
    if not n or not n[0].isalnum():
        n = "app-" + n if n else "app"
        n = n.rstrip("-")
    return n + "-" + hashlib.sha256(real.encode("utf-8", "surrogateescape")).hexdigest()[:8]


# --- 1. id derivation + exact systemd-run argv -------------------------------
exe = mkexe("Hello World (1).EXE")
real = os.path.realpath(exe)
p, plan = run_client(exe, ["a", "b c", "--flag=1"])
check(p.returncode == 0 and plan and plan["ok"], "dry-run succeeds: " + p.stderr)
if plan:
    ident = expected_id(real)
    check(plan["id"] == ident, "id %s == expected %s" % (plan["id"], ident))
    check(ID_RE.match(plan["id"]) is not None, "id matches the firewall ID_RE")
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
    p3, plan3 = run_client(exe, ["x"], env=clean_env(WCOS_RUN_CONFIG=GATELESS))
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
    check(pl["id"] == expected_id(os.path.realpath(q)), "sanitized id for %r: %s" % (n, pl["id"]))
    check(ID_RE.match(pl["id"]) is not None, "ID_RE for %r: %s" % (n, pl["id"]))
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
rejects("writable-dir", exe, config=os.devnull)   # default config: /tmp is group/world writable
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
open(cgconf, "w").write('allow_world_writable_dirs = true\ncgroup_root = "%s"\n' % root)
pl = run_helper(exe, config=cgconf)[1]
check(pl["mode"] == "new-scope" and not pl["wineserver_running"], "empty scope cgroup + no wineserver: new scope, start wineserver")
open(os.path.join(root, "wcos.slice", "app-%s.scope" % ident, "cgroup.procs"), "w").write("4242\n")
os.makedirs(os.path.join(root, "wcos.slice", "wineserver.scope"))
open(os.path.join(root, "wcos.slice", "wineserver.scope", "cgroup.procs"), "w").write("77\n")
pl = run_helper(exe, config=cgconf)[1]
check(pl["mode"] == "join-scope" and pl["wineserver_running"], "active scope: join it; wineserver already running")
check(pl["steps"][0]["skipped"] and pl["steps"][1]["skipped"], "join skips wineserver start and firewall apply")
ws = run_helper(exe)[1]["steps"][0]["argv"]
check("IPAddressDeny=any" in ws and "--unit=wineserver" in ws and "--slice=wcos.slice" in ws
      and ws[-2:] == ["/usr/bin/wineserver", "-p"], "wineserver scope: own unit, slice, no network, persistent")
fw = run_helper(exe)[1]["steps"][1]["argv"]
check(fw[-3:] == ["--json", "apply", "/etc/wcos/firewall.toml"] or fw[-4:-1] == ["--json", "apply", "/etc/wcos/firewall.toml"],
      "firewall step is 'wcos_fw --json apply POLICY'")

# --- 7. cross-check against SecurityBot's id rule ------------------------------
if not os.path.exists(WCOS_FW):
    skips.append("wcos_fw.py absent")
else:
    n_checked = 0
    for n in ["Hello World (1).EXE", "ÄÖ.exe", "_x.exe", "a" * 80 + ".exe", "UPPER.EXE", "x--y__z.exe", ".hidden.exe"]:
        q = mkexe(n, sub="xc")
        pl = run_client(q)[1]
        fw = subprocess.run([sys.executable, WCOS_FW, "app-id", os.path.realpath(q)], capture_output=True, text=True)
        kv = dict(l.split("=", 1) for l in fw.stdout.splitlines() if "=" in l)
        if fw.returncode != 0 or "id" not in kv:
            skips.append("wcos_fw app-id unavailable (rc=%d)" % fw.returncode)
            break
        n_checked += 1
        check(pl["id"] == kv["id"], "launcher id %s == wcos_fw id %s for %r" % (pl["id"], kv.get("id"), n))
        check(pl["cgroup"] == kv.get("cgroup") and str(pl["level"]) == kv.get("level"), "cgroup/level match wcos_fw for %r" % n)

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

shutil.rmtree(tmp, ignore_errors=True)
for s in skips:
    print("SKIP: " + s)
if failures:
    print("test_launcher: FAILED (%d)" % len(failures))
    sys.exit(1)
print("test_launcher: OK")
