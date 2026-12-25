#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Tests for compat/launcher (wcos-run, wcos-run-helper, wcos-gate).

Everything runs through --dry-run/--plan or the gate script: no systemd, no
root, no QEMU, no Wine. The scan-hook cases (section 9) use Security's fake broker on a
private dbus-daemon and SKIP with a reason when dbus-daemon or dbus-next is missing. Prints a stable last line:

    test_launcher: OK
"""
import json, os, pwd, re, shlex, shutil, socket, stat, subprocess, sys, tempfile
import pathlib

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


# --- 0. root runner ------------------------------------------------------------
# Every case below previews as the invoking user (run_as = "invoker"), and the helper refuses to
# run apps as uid 0 by design. Under root (the mini PC WSL smoke run) check exactly that refusal,
# then SKIP (exit 77) rather than crash or report a pass for cases that did not run.
if os.geteuid() == 0:
    exe = mkexe("root-probe.exe")
    p, plan = run_client(exe)
    check(plan is not None and plan.get("ok") is False and plan.get("error") == "uid-zero",
          "as root, the invoker dry-run is refused with uid-zero: %r %s" % (plan, p.stderr))
    if failures:
        print("test_launcher: FAILED (%d)" % len(failures))
        sys.exit(1)
    print("test_launcher: SKIP: running as root; the helper refuses run_as uid 0 (checked), "
          "so the invoker-mode cases need an unprivileged user")
    sys.exit(77)


# --- 1. id derivation + exact systemd-run argv -------------------------------
exe = mkexe("Hello World (1).EXE")
real = os.path.realpath(exe)
p, plan = run_client(exe, ["a", "b c", "--flag=1"])
check(p.returncode == 0 and plan and plan["ok"], "dry-run succeeds: %r %s" % (plan, p.stderr))
if plan and plan.get("ok"):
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
    # the scan runs inside the scope: the gate hands over to wcos-scan-step (id, exe), which execs wine on a clean verdict
    check(run[sep + 4:sep + 7] == ["/usr/libexec/wcos/wcos-scan-step", ident, real] and run[sep + 7] == "--",
          "gate hands over to wcos-scan-step with the app id and the exe: %r" % run[sep + 4:sep + 8])
    check(run[sep + 8:] == ["/usr/bin/wine", real, "a", "b c", "--flag=1"], "wine argv with exe + args intact")
    check(plan["scan_in_scope"] is True, "plan says the scan runs in the scope")
    # text mode prints the same argv
    p2, _ = run_client(exe, ["a", "b c", "--flag=1"], js=False)
    check(("argv: " + shlex.join(run)).replace("<pid>", "") in p2.stdout.replace("<pid>", ""), "text dry-run prints the same argv")
    check("id=" + ident in p2.stdout, "text dry-run prints the id")
    # gate off = exactly the agreed shape
    p3, plan3 = run_client(exe, ["x"], env=clean_env(WCOS_RUN_CONFIG=GATELESS, WCOS_TEST_MODE="1"))
    r3 = plan3["steps"][2]["argv"] if plan3 else []
    check(r3[r3.index("--") + 1:] == ["/usr/bin/wine", real, "x"], "use_gate=false gives the bare '-- wine EXE' shape")
    check(plan3 and plan3["scan_in_scope"] is False, "use_gate=false (tests only): no step, the helper scans itself")
    # same exe reached through a symlink: client resolves, same id
    link = os.path.join(tmp, "link.exe")
    os.symlink(exe, link)
    p4, plan4 = run_client(link)
    check(plan4 and plan4["id"] == ident, "symlink to the exe maps to the same id (realpath is hashed)")

# --- 2. sanitizing -----------------------------------------------------------
names = ["My App (1).EXE", "UPPER.EXE", "ÄÖ.exe", ".hidden.exe", "_x.exe", "a" * 80 + ".exe",
         "we ird'\"name;rm -rf.exe", "-dash.exe", "x--y__z.exe", "日本語.exe"]
for ctrl_name in ("tab\there.exe", "multi\nline.exe"):
    q_ctrl = mkexe(ctrl_name, sub="san")
    pp_ctrl, _ = run_client(q_ctrl)
    check(pp_ctrl.returncode != 0 and "invalid executable path" in pp_ctrl.stderr,
          f"control-char exe {ctrl_name!r} should be refused fail-closed, got rc={pp_ctrl.returncode} err={pp_ctrl.stderr!r}")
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
    check(env.get("LC_ALL") == "C.UTF-8" and env.get("LANG") == "C.UTF-8"
          and env.get("WINEDEBUG") == "-all", "allow-listed variables pass")
    allowed = {"HOME", "USER", "LOGNAME", "PATH", "WINEPREFIX", "LANG", "LC_ALL", "LC_CTYPE", "WINEDEBUG"}
    check(set(env) <= allowed, "env has only allow-listed names: %s" % sorted(set(env) - allowed))
# the helper must not trust the client's filtering
pp, pl = run_helper(exe, env_pairs=["LD_PRELOAD=/tmp/evil.so", "HOME=/tmp/evil-home", "PATH=/tmp", "LANG=C"])
check(pl and sorted(pl["dropped_env"]) == ["HOME", "LD_PRELOAD", "PATH"] and pl["env"]["HOME"] != "/tmp/evil-home",
      "helper re-filters: unlisted names are dropped, fixed ones are not overridable")
for bad in ["WINEPREFIX=/tmp/other", "WINEDEBUG=+all rm",
            "LANG=a b", "LC_ALL=" + "x" * 100, "noequals", "LANG=a\nb"]:
    pp, pl = run_helper(exe, env_pairs=[bad])
    check(pl and not pl["ok"] and pl["error"] in ("bad-env", "prefix-not-allowed"), "bad env rejected: %r" % bad)

# --- 3b. the app's display (DN-0003) -------------------------------------------
# The caller's values never reach the app: not through the client, and not when the helper is called directly.
CALLER = {"DISPLAY": ":99", "WAYLAND_DISPLAY": "wayland-evil", "WAYLAND_SOCKET": "7", "XDG_RUNTIME_DIR": "/run/user/4242"}


def no_caller_display(pl, what, expect=None):
    ok = bool(pl and pl.get("ok"))
    check(ok, "%s: launch is planned: %r" % (what, pl))
    if ok:
        got = {k: v for k, v in pl["env"].items() if k in CALLER}
        check(got == ({"WAYLAND_DISPLAY": expect} if expect else {}), "%s: display variables for the app: %r" % (what, got))
        argv = pl["steps"][2]["argv"]
        check(not any(v in a for a in argv for v in (":99", "wayland-evil", "/run/user/4242", "WAYLAND_SOCKET")),
              "%s: no caller display value in the start command" % what)


def display_conf(name, sock, user=None):
    path = os.path.join(tmp, name)
    with open(path, "w") as f:
        f.write('run_as = "invoker"\nallow_world_writable_dirs = true\ndisplay = "wayland"\n'
                'display_socket = "%s"\ndisplay_user = "%s"\n' % (sock, user or pwd.getpwuid(os.getuid()).pw_name))
    return path


def refused(conf, what, detail):
    pp, pl = run_client(exe, env=clean_env(WCOS_RUN_CONFIG=conf, **CALLER))
    lines = pp.stderr.splitlines()
    check(pp.returncode == 126 and pl and pl.get("ok") is False and pl.get("block_reason") == "desktop unavailable",
          "%s: refused with 126: rc=%d %r" % (what, pp.returncode, pl))
    check(lines[:1] == ["wcos-run: blocked: %s: desktop unavailable" % os.path.realpath(exe)],
          "%s: first line is the agreed message: %r" % (what, lines))
    check(len(lines) == 2 and lines[1].startswith("wcos-run-helper: display: ") and detail in lines[1],
          "%s: second line has the reason %r: %r" % (what, detail, lines))


no_caller_display(run_client(exe, env=clean_env(**CALLER))[1], "display off, client")
pairs = ["%s=%s" % kv for kv in CALLER.items()] + ["DISPLAY=:0;rm -rf /"]
pl = run_helper(exe, env_pairs=pairs)[1]
no_caller_display(pl, "display off, helper called directly")
check(set((pl or {}).get("dropped_env", ())) == set(CALLER), "the helper reports the dropped names: %r" % (pl or {}).get("dropped_env"))

ddir = os.path.join(tmp, "app-display")
dsock = os.path.join(ddir, "wayland-0")
DCONF = display_conf("display.toml", dsock)
refused(DCONF, "no folder", "No such file")
os.mkdir(ddir)
os.chown(ddir, -1, os.getgid())
os.chmod(ddir, 0o710)
refused(DCONF, "no socket", "No such file")
with open(dsock, "w"):
    pass
refused(DCONF, "a plain file instead of a socket", "is not a socket")
os.unlink(dsock)
listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
listener.bind(dsock)
os.chown(dsock, -1, os.getgid())
os.chmod(dsock, 0o660)
refused(DCONF, "nobody listening", "nobody is listening")
listener.listen(8)
no_caller_display(run_client(exe, env=clean_env(WCOS_RUN_CONFIG=DCONF, **CALLER))[1], "display on, client", dsock)
no_caller_display(run_helper(exe, env_pairs=pairs, config=DCONF)[1], "display on, helper called directly", dsock)
no_caller_display(run_client(exe, env=clean_env(WCOS_RUN_CONFIG=DCONF))[1], "display on, caller sends nothing", dsock)
refused(display_conf("display-root.toml", dsock, "root"), "wrong owner", "belongs to uid")
refused(display_conf("display-nouser.toml", dsock, "wcos-no-such-user"), "no desktop account", "no account")
for path, mode, good in ((dsock, 0o666, 0o660), (dsock, 0o600, 0o660), (ddir, 0o770, 0o710), (ddir, 0o711, 0o710), (ddir, 0o700, 0o710)):
    os.chmod(path, mode)
    refused(DCONF, "%s with mode %04o" % (os.path.basename(path), mode), "wrong group or mode")
    os.chmod(path, good)
os.symlink(ddir, os.path.join(tmp, "display-link"))
refused(display_conf("display-link.toml", os.path.join(tmp, "display-link", "wayland-0")), "folder through a symlink", "symlink")
os.symlink(dsock, os.path.join(ddir, "link-0"))
refused(display_conf("display-link2.toml", os.path.join(ddir, "link-0")), "socket through a symlink", "is not a socket")
listener.close()
for line in ('display = "x11"', 'display = "wayland"\ndisplay_socket = "wayland-0"', 'display_socket = "/run/../tmp/x"'):
    bad_conf = os.path.join(tmp, "display-bad.toml")
    with open(bad_conf, "w") as f:
        f.write('run_as = "invoker"\n' + line + "\n")
    pl = run_helper(exe, config=bad_conf)[1]
    check(pl and pl.get("error") == "conf-display", "config rejected: %r: %r" % (line, pl))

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
pathlib.Path(STRICT).write_text('run_as = "invoker"\n')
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
    pathlib.Path(badconf).write_text(body)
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
    pathlib.Path(cg).write_text(content)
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
pathlib.Path(os.path.join(root, "wcos.slice", "app-%s.scope" % ident, "cgroup.procs")).write_text("")
cgconf = os.path.join(tmp, "cg.toml")
pathlib.Path(cgconf).write_text('run_as = "invoker"\nallow_world_writable_dirs = true\ncgroup_root = "%s"\n' % root)
pl = run_helper(exe, config=cgconf)[1]
check(pl["mode"] == "new-scope" and not pl["wineserver_running"], "empty scope cgroup + no wineserver: new scope, start wineserver")
pathlib.Path(os.path.join(root, "wcos.slice", "app-%s.scope" % ident, "cgroup.procs")).write_text("4242\n")
WS = "wineserver-%d.scope" % os.getuid()      # default wineserver_scope = wineserver-uid, uid = run_as (invoker here)
os.makedirs(os.path.join(root, "wcos.slice", WS))
pathlib.Path(os.path.join(root, "wcos.slice", WS, "cgroup.procs")).write_text("77\n")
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
pathlib.Path(DEF).write_text("allow_world_writable_dirs = true\n")      # no run_as: default is the dedicated account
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
pathlib.Path(OLDWS).write_text('run_as = "invoker"\nallow_world_writable_dirs = true\nwineserver_scope = "wineserver"\n')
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
    # stdio from /dev/null: the check is about sockets the gate opens, not ones a caller's stdio hands it
    gp = subprocess.Popen(["/bin/sh", GATE, gfifo, "--", "/bin/true"], stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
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


# --- 9. scan hook (SCAN_HOOK sections 6, 10, 11) against Security's fake broker ---------------
# The fake (security/scanner-proto/tests/fake_broker.py, Security's scan-hook fake broker) runs on a throwaway
# private dbus-daemon. The helper only talks to it under the test switch: WCOS_TEST_MODE=1 +
# --plan + a test --config + WCOS_SECURITY_BUS_ADDRESS. Each case prints one SCAN-CASE line.
import queue as _queue, threading as _threading, time as _time
FAKE_DIR = os.path.join(REPO, "security", "scanner-proto", "tests")
FAKE = os.path.join(FAKE_DIR, "fake_broker.py")
SCAN_VARS = ("WCOS_TEST_MODE", "WCOS_SECURITY_BUS_ADDRESS", "WCOS_SCAN_TEST_TIMEOUT")
_lu = __import__("importlib.util").util
_spec = _lu.spec_from_file_location("wcos_scan_t", os.path.join(LAUNCHER, "wcos_scan.py"))
SC = _lu.module_from_spec(_spec); _spec.loader.exec_module(SC)
scan_cases = []


def case(name, ok, detail=""):
    scan_cases.append((name, "PASS" if ok else "FAIL"))
    print("SCAN-CASE %s: %s" % (name, "PASS" if ok else "FAIL (%s)" % detail))
    if not ok:
        failures.append("scan case " + name)


def case_skip(name, why):
    scan_cases.append((name, "SKIP"))
    skips.append("scan case %s: %s" % (name, why))
    print("SCAN-CASE %s: SKIP (%s)" % (name, why))


case("item15-gate-no-sockets", not any("no socket fds" in f for f in failures), "see FAIL above")
case("item16-use-gate-false-refused", not any("use_gate=false" in f or "refused" in f for f in failures), "see FAIL above")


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
    """One fake broker for many cases; modes and State are switched over its stdin."""
    def __init__(self, mode="clean", state="ok"):
        self.log = os.path.join(tmp, "fake-%d.jsonl" % len(os.listdir(tmp)))
        self.p = subprocess.Popen([sys.executable, FAKE, "--spawn-bus", "--mode", mode, "--state", state,
                                   "--log", self.log], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, text=True, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
        self.q = _queue.Queue()
        _threading.Thread(target=lambda: [self.q.put(l.rstrip("\n")) for l in self.p.stdout], daemon=True).start()
        first, ready = self.line(15), self.line(15)
        if not (first and first.startswith("WCOS_SECURITY_BUS_ADDRESS=") and ready == "READY"):
            self.stop()
            raise RuntimeError("fake broker did not start: %r %r" % (first, ready))
        self.address = first.split("=", 1)[1]

    def line(self, timeout=10):
        try:
            return self.q.get(timeout=timeout)
        except _queue.Empty:
            return None

    def cmd(self, c):
        self.p.stdin.write(c + "\n")
        self.p.stdin.flush()
        r = self.line()
        if r != "OK " + c.split()[0]:
            raise RuntimeError("fake: %r -> %r" % (c, r))

    def set(self, mode, state="ok"):
        self.cmd("mode " + mode)
        self.cmd("state " + state)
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


def scan_env(address, timeout="2", extra=None, switch=True):
    e = {k: v for k, v in os.environ.items() if k not in SCAN_VARS}
    if switch:
        e["WCOS_TEST_MODE"] = "1"
    if address is not None:
        e["WCOS_SECURITY_BUS_ADDRESS"] = address
    if timeout is not None:
        e["WCOS_SCAN_TEST_TIMEOUT"] = timeout
    e.update(extra or {})
    return e


def scan_cmd(exe, config=CONF, js=True):
    return [sys.executable, HELPER, "--plan"] + (["--json"] if js else []) + \
        (["--config", config] if config else []) + ["--exec", exe, "--cwd", tmp]


def scan_run(exe, env, config=CONF, js=True):
    p = subprocess.run(scan_cmd(exe, config, js), capture_output=True, text=True, timeout=60, env=env,
                       stdin=subprocess.DEVNULL)
    doc = json.loads(p.stdout) if p.stdout.strip().startswith("{") else None
    return p, doc


def is_block(p, doc, exe, reason):
    line = "wcos-run: blocked: %s: %s" % (exe, reason)
    ok = p.returncode == 126 and line in p.stderr.splitlines()
    if doc is not None:
        ok = ok and doc.get("blocked") is True and doc.get("block_reason") == reason and doc.get("ok") is False
    return ok, "rc=%d stderr=%r" % (p.returncode, p.stderr.strip()[-300:])


def wait_scans(fk, start, n, timeout=10):
    end = _time.monotonic() + timeout
    while _time.monotonic() < end:
        if len(fk.scans(start)) >= n:
            return True
        _time.sleep(0.01)
    return False


SCAN_CASE_NAMES = ["clean-go", "malicious-block", "eicar-content-block", "unscannable-block", "error-block",
                   "skipped-block", "missing-verdict-key", "wrong-type", "unknown-verdict", "degraded-state",
                   "unreadable-state", "degraded-during-scan", "no-reply-timeout", "timeout-error", "busy-then-retry",
                   "busy-twice", "engine-unavailable", "access-denied", "broker-disconnect", "broker-absent-bus",
                   "broker-not-on-bus", "swap-replace", "swap-modify", "swap-after-scan-inprocess", "symlink-nofollow",
                   "dbus-next-missing", "no-fd-leaks", "text-plan-scan-line", "fifo-refused-before-scan", "directory-exe-refused-before-scan", "unreadable-exe-refused-before-scan"]
why = fake_unavailable()
fk = None
if why is None:
    try:
        fk = Fake()
    except Exception as e:
        why = "fake broker could not start: %s" % e
if fk is None:
    for n in SCAN_CASE_NAMES:
        case_skip(n, why)
else:
  try:
    sexe = mkexe("scan target.exe", sub="scan")
    A = fk.address

    # clean go, and what the launcher sent
    off = fk.set("clean")
    p, doc = scan_run(sexe, scan_env(A))
    sc = fk.scans(off)
    ctx = sc[0].get("context", {}) if sc else {}
    ok = p.returncode == 0 and doc and doc.get("ok") and doc.get("blocked") is False and doc.get("verdict") == "clean" \
        and doc.get("defs_version") == "fake-1" and doc.get("scan_calls") == 1 and len(sc) == 1 \
        and sc[0].get("signature") == "ha{sv}" and sc[0].get("fd_passed") and sc[0].get("fd_regular") \
        and sc[0].get("fd_readable") and ctx == {"exe_path": sexe, "purpose": "wine-preexec"}
    case("clean-go", bool(ok), "rc=%d doc=%s log=%s err=%r" % (p.returncode, doc and {k: doc.get(k) for k in ("verdict", "scan_calls")}, sc, p.stderr[-200:]))

    for name, mode, reason in [("malicious-block", "malicious", "detected (fake:WCOS_EICAR_Test_File)"),
                               ("unscannable-block", "unscannable", "not fully scanned"),
                               ("error-block", "error", "scan failed"),
                               ("skipped-block", "skipped", "not fully scanned"),
                               ("missing-verdict-key", "malformed", "scan failed"),
                               ("wrong-type", "wrong-type", "scan failed"),
                               ("unknown-verdict", "unknown-verdict", "scan failed"),
                               ("timeout-error", "timeout", "scan timed out"),
                               ("engine-unavailable", "engine-unavailable", "scan engine unavailable"),
                               ("access-denied", "access-denied", "scan failed")]:
        fk.set(mode)
        p, doc = scan_run(sexe, scan_env(A))
        ok, d = is_block(p, doc, sexe, reason)
        case(name, ok, d)

    # EICAR built at test time by Security's fixture (never stored raw), fake in "content" mode
    try:
        sys.path.insert(0, FAKE_DIR)
        import fake_broker as _fb
        ebytes = _fb.eicar()
        eexe = mkexe("eicar.exe", b"MZ" + b"\0" * 62 + ebytes, sub="scan")
        fk.set("content")
        p, doc = scan_run(eexe, scan_env(A))
        ok, d = is_block(p, doc, eexe, "detected (fake:WCOS_EICAR_Test_File)")
        p2, doc2 = scan_run(sexe, scan_env(A))
        case("eicar-content-block", ok and p2.returncode == 0, d + " / clean file rc=%d" % p2.returncode)
        os.unlink(eexe)
    except Exception as e:
        case("eicar-content-block", False, repr(e))
    finally:
        if sys.path and sys.path[0] == FAKE_DIR:
            sys.path.pop(0)

    for name, state, reason in [("degraded-state", "degraded", "scanner degraded"),
                                ("unreadable-state", "unreadable", "scan unavailable")]:
        off = fk.set("clean", state)
        p, doc = scan_run(sexe, scan_env(A))
        ok, d = is_block(p, doc, sexe, reason)
        case(name, ok and not fk.scans(off), d + " scans=%d" % len(fk.scans(off)))

    # State turns degraded while the scan runs: the re-read (the step that runs under the lock) blocks
    off = fk.set("busy,clean")
    hp = subprocess.Popen(scan_cmd(sexe), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                          env=scan_env(A), stdin=subprocess.DEVNULL)
    got = wait_scans(fk, off, 1)
    fk.cmd("state degraded")
    out, err = hp.communicate(timeout=60)
    ok, d = is_block(subprocess.CompletedProcess(hp.args, hp.returncode, out, err), json.loads(out) if out.startswith("{") else None, sexe, "scanner degraded")
    case("degraded-during-scan", got and ok and len(fk.scans(off)) == 2, d)

    # no reply: the test-only client timeout (1 s here, 30 s otherwise)
    fk.set("no-reply")
    t0 = _time.monotonic()
    p, doc = scan_run(sexe, scan_env(A, timeout="1"))
    el = _time.monotonic() - t0
    ok, d = is_block(p, doc, sexe, "scan timed out")
    case("no-reply-timeout", ok and el < 15, d + " elapsed=%.1fs" % el)

    # Busy once, then clean: one retry after ~500 ms
    off = fk.set("busy,clean")
    t0 = _time.monotonic()
    p, doc = scan_run(sexe, scan_env(A))
    el = _time.monotonic() - t0
    case("busy-then-retry", p.returncode == 0 and doc and doc.get("scan_calls") == 2 and len(fk.scans(off)) == 2
         and el >= 0.5, "rc=%d calls=%s el=%.2f err=%r" % (p.returncode, doc and doc.get("scan_calls"), el, p.stderr[-200:]))
    off = fk.set("busy")
    p, doc = scan_run(sexe, scan_env(A))
    ok, d = is_block(p, doc, sexe, "scanner busy")
    case("busy-twice", ok and len(fk.scans(off)) == 2 and doc and doc.get("scan_calls") == 2, d)

    # broker drops off the bus without replying (the fake exits; the daemon answers NoReply)
    fk.set("disconnect")
    p, doc = scan_run(sexe, scan_env(A))
    ok, d = is_block(p, doc, sexe, "scan failed")
    case("broker-disconnect", ok, d)
    fk.stop()
    fk = Fake()
    A = fk.address

    # broker absent: no bus at all, and a bus without the name
    p, doc = scan_run(sexe, scan_env("unix:path=" + os.path.join(tmp, "no-such-bus")))
    ok, d = is_block(p, doc, sexe, "scan unavailable")
    case("broker-absent-bus", ok, d)
    try:
        sys.path.insert(0, FAKE_DIR)
        import private_bus as _pb
        with _pb.PrivateBus() as _bus:
            _addr = _bus.start() if not getattr(_bus, "address", None) else _bus.address
            p, doc = scan_run(sexe, scan_env(_addr))
        ok, d = is_block(p, doc, sexe, "scan unavailable")
        case("broker-not-on-bus", ok, d)
    except Exception as e:
        case("broker-not-on-bus", False, repr(e))
    finally:
        if sys.path and sys.path[0] == FAKE_DIR:
            sys.path.pop(0)

    # file swapped / modified between the scan's open+fstat and the re-stat. The swap happens
    # while the fake answers Busy (the scan fd stays on the original file).
    for name, how in [("swap-replace", "replace"), ("swap-modify", "modify")]:
        texe = mkexe("swap-%s.exe" % how, sub="scan")
        off = fk.set("busy,clean")
        hp = subprocess.Popen(scan_cmd(texe), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                              env=scan_env(A), stdin=subprocess.DEVNULL)
        got = wait_scans(fk, off, 1)
        if how == "replace":
            new = texe + ".new"
            with open(new, "wb") as f:
                f.write(b"MZ" + b"\1" * 126)
            os.chmod(new, 0o755)
            os.replace(new, texe)
        else:
            with open(texe, "ab") as f:
                f.write(b"\0" * 16)
        out, err = hp.communicate(timeout=60)
        ok, d = is_block(subprocess.CompletedProcess(hp.args, hp.returncode, out, err),
                         json.loads(out) if out.startswith("{") else None, texe, "file changed before start")
        case(name, got and ok and len(fk.scans(off)) == 2, d)

    # swap after Scan returned clean, before the under-lock confirm (in-process, exact window)
    texe = mkexe("swap-after.exe", sub="scan")
    fk.set("clean")
    hk = SC.ScanHook(texe, {"exe_path": texe, "purpose": SC.PURPOSE}, A, 5)
    try:
        hk.prescan()
        os.unlink(texe)
        mkexe("swap-after.exe", b"MZ" + b"\2" * 126, sub="scan")
        try:
            hk.confirm()
            case("swap-after-scan-inprocess", False, "confirm passed after swap")
        except SC.Blocked as b:
            case("swap-after-scan-inprocess", b.reason == "file changed before start", b.reason)
    except SC.Blocked as b:
        case("swap-after-scan-inprocess", False, "prescan blocked: " + b.reason)
    finally:
        hk.close()

    # symlink at the exe path: O_NOFOLLOW refuses it, nothing is sent to the broker
    target = mkexe("real-target.exe", sub="scan")
    slink = os.path.join(tmp, "scan", "link-to-target.exe")
    os.symlink(target, slink)
    off = fk.set("clean")
    hk = SC.ScanHook(slink, {"exe_path": slink, "purpose": SC.PURPOSE}, A, 5)
    try:
        hk.prescan()
        r1 = "allowed"
    except SC.Blocked as b:
        r1 = b.reason
    finally:
        hk.close()
    try:
        SC.open_exe(slink)
        r2 = "opened"
    except SC.Blocked as b:
        r2 = b.reason + " " + b.detail
    p, doc = scan_run(slink, scan_env(A))
    case("symlink-nofollow", r1 == "scan failed" and r2.startswith("scan failed") and ("symbolic link" in r2.lower() or "symlink" in r2.lower())
         and not fk.scans(off) and p.returncode == 2 and "symlink-in-path" in p.stdout + p.stderr,
         "hook=%r open=%r helper rc=%d scans=%d" % (r1, r2, p.returncode, len(fk.scans(off))))

    # D-Bus client library missing at runtime: blocked, nothing sent
    nod = os.path.join(tmp, "no-dbus-next", "dbus_next")
    os.makedirs(nod, exist_ok=True)
    with open(os.path.join(nod, "__init__.py"), "w") as f:
        f.write('raise ImportError("dbus-next hidden by the launcher test")\n')
    off = fk.set("clean")
    p, doc = scan_run(sexe, scan_env(A, extra={"PYTHONPATH": os.path.dirname(nod)}))
    ok, d = is_block(p, doc, sexe, "scan failed")
    case("dbus-next-missing", ok and "dbus-next" in p.stderr and not fk.scans(off), d)

    # fd leaks (item 14): in-process hooks, allowed and blocked, leave no fd behind
    def nfds():
        return sorted(os.listdir("/proc/self/fd"))
    before = nfds()
    for mode in ("clean", "malicious", "busy,clean", "malformed"):
        fk.set(mode)
        with SC.ScanHook(sexe, {"exe_path": sexe, "purpose": SC.PURPOSE}, A, 5) as hk:
            try:
                hk.prescan()
                hk.confirm()
            except SC.Blocked:
                pass
    for addr in ("unix:path=" + os.path.join(tmp, "no-such-bus"),):
        with SC.ScanHook(sexe, {}, addr, 2) as hk:
            try:
                hk.prescan()
            except SC.Blocked:
                pass
    after = nfds()
    case("no-fd-leaks", len(after) == len(before), "before=%d after=%d" % (len(before), len(after)))

    fk.set("clean")
    p, _ = scan_run(sexe, scan_env(A), js=False)
    case("text-plan-scan-line", p.returncode == 0 and "scan=clean defs_version=fake-1 calls=1" in p.stdout, p.stdout[-200:])

    # Non-regular / unreadable targets must be refused before reaching the scan broker (0 scan calls).
    fk.set("clean")
    fifo_exe = os.path.join(tmp, "scan", "pipe.exe")
    os.mkfifo(fifo_exe)
    off = len(fk.scans())
    p, _ = scan_run(fifo_exe, scan_env(A))
    case("fifo-refused-before-scan", p.returncode != 0 and len(fk.scans(off)) == 0,
         "rc=%d scans=%d err=%r" % (p.returncode, len(fk.scans(off)), p.stderr[-160:]))

    dir_exe = os.path.join(tmp, "scan", "dir-target.exe")
    os.mkdir(dir_exe)
    off = len(fk.scans())
    p, _ = scan_run(dir_exe, scan_env(A))
    case("directory-exe-refused-before-scan", p.returncode != 0 and len(fk.scans(off)) == 0,
         "rc=%d scans=%d err=%r" % (p.returncode, len(fk.scans(off)), p.stderr[-160:]))

    if os.geteuid() == 0:
        case_skip("unreadable-exe-refused-before-scan", "root bypasses 0000 mode")
    else:
        unr_exe = mkexe("unreadable.exe", sub="scan")
        os.chmod(unr_exe, 0o000)
        try:
            off = len(fk.scans())
            p, _ = scan_run(unr_exe, scan_env(A))
            case("unreadable-exe-refused-before-scan", p.returncode != 0 and len(fk.scans(off)) == 0,
                 "rc=%d scans=%d err=%r" % (p.returncode, len(fk.scans(off)), p.stderr[-160:]))
        finally:
            os.chmod(unr_exe, 0o644)
  finally:
    if fk is not None:
        fk.stop()

# --- 10. scan-hook test variables are refused outside the test switch (no broker needed) ------
rexe = mkexe("refuse.exe", sub="scan2")
def refused(p, var):
    return p.returncode == 126 and ("wcos-run: blocked: %s not allowed" % var) in p.stderr
p, _ = scan_run(rexe, scan_env("unix:path=/nonexistent", timeout=None, switch=False))
r_a = refused(p, "WCOS_SECURITY_BUS_ADDRESS")
p, _ = scan_run(rexe, scan_env("unix:path=/nonexistent", timeout=None), config=None)      # switch set, installed policy
r_b = refused(p, "WCOS_SECURITY_BUS_ADDRESS")
p, _ = scan_run(rexe, scan_env(None, timeout="1", switch=False))
r_c = refused(p, "WCOS_SCAN_TEST_TIMEOUT")
p, _ = scan_run(rexe, scan_env("", timeout=None, switch=False))                            # present but empty
r_d = refused(p, "WCOS_SECURITY_BUS_ADDRESS")
p, _ = scan_run(rexe, scan_env("unix:path=/nonexistent", timeout="999"))                  # bad value under the switch
r_e = refused(p, "WCOS_SCAN_TEST_TIMEOUT")
# client: a real (non --dry-run) launch refuses before it would run sudo
p = subprocess.run([sys.executable, RUN, rexe], capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL,
                   env=dict(clean_env(), WCOS_SECURITY_BUS_ADDRESS="unix:path=/nonexistent"))
r_f = refused(p, "WCOS_SECURITY_BUS_ADDRESS")
# bus_settings: outside the switch the system bus is used and DBUS_SYSTEM_BUS_ADDRESS is never consulted
r_g = SC.bus_settings(False, {"DBUS_SYSTEM_BUS_ADDRESS": "unix:path=/tmp/evil"}) == (SC.SYSTEM_BUS, 30.0)
try:
    SC.bus_settings(False, {"WCOS_SECURITY_BUS_ADDRESS": "x"})
    r_h = False
except SC.NotAllowed as e:
    r_h = e.var == "WCOS_SECURITY_BUS_ADDRESS"
case("env-refused-without-switch", r_a and r_b and r_c and r_d and r_e and r_f and r_g and r_h,
     "no-switch=%s installed-policy=%s timeout-var=%s empty=%s bad-timeout=%s client=%s sysbus=%s unit=%s" % (r_a, r_b, r_c, r_d, r_e, r_f, r_g, r_h))

# child-exec path (wcos-run inside an app scope): always the system bus. The box has none, so it
# must block with "scan unavailable" and never exec wine.
if os.path.exists("/run/dbus/system_bus_socket"):
    case_skip("child-exec-no-system-bus", "a system bus exists here; this case needs it absent")
else:
    _l2 = _m.SourceFileLoader("wcos_run_t", RUN)
    WR = _u.module_from_spec(_u.spec_from_loader("wcos_run_t", _l2)); _l2.exec_module(WR)
    import io as _io, contextlib as _cl
    _err = _io.StringIO()
    with _cl.redirect_stderr(_err):
        rc = WR.scan_child(rexe)
    case("child-exec-no-system-bus", rc == 126 and ("wcos-run: blocked: %s: scan unavailable" % rexe) in _err.getvalue(),
         "rc=%s %r" % (rc, _err.getvalue()))

# plan mode without a bus address does not scan (existing behaviour; the plan has no verdict keys)
p, doc = scan_run(rexe, scan_env(None, timeout=None))
case("plan-without-address-no-scan", p.returncode == 0 and doc and "verdict" not in doc, "rc=%d" % p.returncode)

shutil.rmtree(tmp, ignore_errors=True)
_n = {s: sum(1 for _, st in scan_cases if st == s) for s in ("PASS", "SKIP", "FAIL")}
print("test_launcher scan cases: %d passed, %d skipped, %d failed" % (_n["PASS"], _n["SKIP"], _n["FAIL"]))
for s in skips:
    print("SKIP: " + s)
# Phase 1 exit 4 offline checks (two-scope-test.sh, its guest payload and verdict logic): no QEMU, no root
_ts = subprocess.run([sys.executable, "-B", os.path.join(HERE, "test_two_scope.py")], capture_output=True, text=True)
print((_ts.stdout.strip().splitlines() or ["test_two_scope: no output"])[-1])
if _ts.returncode != 0:
    failures.append("test_two_scope.py failed")
    print(_ts.stdout[-3000:] + _ts.stderr[-1000:])
# ---- prefix skeleton before "wineserver -p" (7zip launch rc=53 / c0000135 on the KVM run) ---------------------------
# wineserver creates drive_c/windows{,/system32} only at its own startup and only if drive_c already exists
# (server/registry.c init_registry); the helper starts the server before any wine client, so it lays out the
# client's skeleton first (ntdll setup_config_dir: dosdevices, drive_c, c: -> ../drive_c, z: -> /).
with tempfile.TemporaryDirectory() as _sk:
    _pf = os.path.join(_sk, "prefix"); os.mkdir(_pf, 0o700)            # empty, as Kernel's tmpfiles leaves it
    _made = H.prefix_skeleton(_pf)
    check(_made == ["dosdevices", "drive_c", "dosdevices/c:", "dosdevices/z:"], "skeleton in an empty prefix: %r" % _made)
    check(os.path.isdir(os.path.join(_pf, "drive_c")) and os.readlink(os.path.join(_pf, "dosdevices", "c:")) == "../drive_c"
          and os.readlink(os.path.join(_pf, "dosdevices", "z:")) == "/", "skeleton matches Wine's own layout")
    check(os.path.isdir(os.path.join(_pf, "dosdevices", "c:")), "dosdevices/c: resolves to drive_c")
    check(H.prefix_skeleton(_pf) == [], "skeleton is a no-op on a prepared prefix")
    os.rmdir(os.path.join(_pf, "drive_c"))
    check(H.prefix_skeleton(_pf) == ["drive_c"], "skeleton repairs a missing drive_c when dosdevices exists")
    _pf2 = os.path.join(_sk, "absent")
    check(H.prefix_skeleton(_pf2)[:2] == ["prefix", "dosdevices"] and stat.S_IMODE(os.stat(_pf2).st_mode) == 0o700,
          "skeleton creates a missing prefix dir 0700")
    # an existing initialised prefix is never touched
    _pf3 = os.path.join(_sk, "init"); os.makedirs(os.path.join(_pf3, "dosdevices")); os.makedirs(os.path.join(_pf3, "drive_c", "windows"))
    check(H.prefix_skeleton(_pf3) == [] and not os.path.lexists(os.path.join(_pf3, "dosdevices", "c:")),
          "skeleton leaves an existing dosdevices alone")
    # without root it only acts for our own uid
    check(H.ensure_prefix_skeleton({"uid": os.getuid() + 1, "gid": 0, "prefix": os.path.join(_sk, "other")}) is None
          and not os.path.exists(os.path.join(_sk, "other")), "ensure_prefix_skeleton (no root) skips another uid")
    # ensure_wineserver prepares the prefix BEFORE it starts the server
    _cgr = os.path.join(_sk, "cg"); _pf4 = os.path.join(_sk, "p4"); os.mkdir(_pf4, 0o700)
    _seen = []
    def _fake_run(argv, **kw):
        _seen.append(os.path.isdir(os.path.join(_pf4, "drive_c")))
        os.makedirs(os.path.join(_cgr, "wcos.slice", "wineserver-1.scope"), exist_ok=True)
        pathlib.Path(os.path.join(_cgr, "wcos.slice", "wineserver-1.scope", "cgroup.procs")).write_text("42\n")
        return subprocess.CompletedProcess(argv, 0)
    _orig_run = H.subprocess.run
    H.subprocess.run = _fake_run
    try:
        H.ensure_wineserver({"steps": [{"argv": ["wineserver", "-p"]}], "wineserver_cgroup": "wcos.slice/wineserver-1.scope",
                             "uid": os.getuid(), "gid": os.getgid(), "user": "me", "home": _sk, "prefix": _pf4},
                            {"cgroup_root": _cgr})
    finally:
        H.subprocess.run = _orig_run
    check(_seen == [True], "ensure_wineserver lays out drive_c before it starts wineserver: %r" % _seen)
    # a running server is left alone (no skeleton work, no second server)
    _seen.clear(); os.rmdir(os.path.join(_pf4, "drive_c"))
    H.ensure_wineserver({"steps": [{"argv": ["wineserver", "-p"]}], "wineserver_cgroup": "wcos.slice/wineserver-1.scope",
                         "uid": os.getuid(), "gid": os.getgid(), "user": "me", "home": _sk, "prefix": _pf4}, {"cgroup_root": _cgr})
    check(_seen == [] and not os.path.exists(os.path.join(_pf4, "drive_c")), "ensure_wineserver: server already up -> nothing")
    # not fatal: an impossible skeleton (parent dir missing) only warns, and the server still starts
    _seen.clear(); H.subprocess.run = _fake_run
    import shutil as _sh; _sh.rmtree(_cgr)
    try:
        H.ensure_wineserver({"steps": [{"argv": ["wineserver", "-p"]}], "wineserver_cgroup": "wcos.slice/wineserver-1.scope",
                             "uid": os.getuid(), "gid": os.getgid(), "user": "me", "home": _sk,
                             "prefix": os.path.join(_sk, "no-such-parent", "prefix")}, {"cgroup_root": _cgr})
        _went_on = True
    except SystemExit:
        _went_on = False
    finally:
        H.subprocess.run = _orig_run
    check(_went_on and _seen == [False], "ensure_wineserver: a failed skeleton warns but does not stop the launch")
    # pre-baked Wine prefix template copy: version-stamp check, mode 0700, symlinks preserved, u+w, fallback
    _tpl = os.path.join(_sk, "tpl")
    os.makedirs(os.path.join(_tpl, "drive_c", "windows", "system32"), exist_ok=True)
    os.makedirs(os.path.join(_tpl, "dosdevices"), exist_ok=True)
    pathlib.Path(os.path.join(_tpl, ".wcos-template-version")).write_text("wine-10.0\n")
    pathlib.Path(os.path.join(_tpl, "system.reg")).write_text("WINE REGISTRY Version 2\n")
    os.symlink("../drive_c", os.path.join(_tpl, "dosdevices", "c:"))
    os.symlink("/usr/lib/wine/kernel32.dll", os.path.join(_tpl, "drive_c", "windows", "system32", "kernel32.dll"))
    # mimic root-owned read-only template permissions (a+rX, go-w)
    os.chmod(os.path.join(_tpl, "system.reg"), 0o444)
    os.chmod(os.path.join(_tpl, "drive_c", "windows", "system32"), 0o555)
    _fake_wine = os.path.join(_sk, "fake-wine")
    pathlib.Path(_fake_wine).write_text("#!/bin/sh\necho wine-10.0\n")
    os.chmod(_fake_wine, 0o755)
    _fake_wine_old = os.path.join(_sk, "fake-wine-old")
    pathlib.Path(_fake_wine_old).write_text("#!/bin/sh\necho wine-9.0\n")
    os.chmod(_fake_wine_old, 0o755)

    try:
        # 1) matching template into an empty dir (even if created 0755) -> copied, mode 0700, symlinks kept, u+w
        _tp1 = os.path.join(_sk, "tp1"); os.mkdir(_tp1, 0o755)
        check(H.prepare_prefix(_tp1, _tpl, _fake_wine) == "template", "matching template copies into empty prefix")
        check(stat.S_IMODE(os.stat(_tp1).st_mode) == 0o700, "template copy enforces mode 0700 on prefix dir")
        check(os.path.isfile(os.path.join(_tp1, "system.reg"))
              and bool(os.stat(os.path.join(_tp1, "system.reg")).st_mode & stat.S_IWUSR),
              "copied template files are user-writable (u+w)")
        _dll = os.path.join(_tp1, "drive_c", "windows", "system32", "kernel32.dll")
        check(os.path.islink(_dll) and os.readlink(_dll) == "/usr/lib/wine/kernel32.dll",
              "template copy preserves builtin DLL symlinks without dereferencing")
        check(bool(os.stat(os.path.join(_tp1, "drive_c", "windows", "system32")).st_mode & stat.S_IWUSR),
              "copied template subdirs are user-writable (u+w)")

        # 2) matching template into a non-existent dir -> created 0700
        _tp2 = os.path.join(_sk, "tp2")
        check(H.prepare_prefix(_tp2, _tpl, _fake_wine) == "template"
              and stat.S_IMODE(os.stat(_tp2).st_mode) == 0o700,
              "matching template creates absent prefix with mode 0700")

        # 3) already-initialised prefix (system.reg present) is never overwritten
        pathlib.Path(os.path.join(_tp1, "system.reg")).write_text("CUSTOM\n")
        check(H.prepare_prefix(_tp1, _tpl, _fake_wine) == "existing"
              and pathlib.Path(os.path.join(_tp1, "system.reg")).read_text() == "CUSTOM\n",
              "existing prefix with system.reg is untouched")

        # 4) version mismatch -> fallback to skeleton (so Wine runs wineboot -i)
        _tp3 = os.path.join(_sk, "tp3"); os.mkdir(_tp3, 0o755)
        check(H.prepare_prefix(_tp3, _tpl, _fake_wine_old) == "skeleton"
              and not os.path.exists(os.path.join(_tp3, "system.reg"))
              and os.path.isdir(os.path.join(_tp3, "drive_c"))
              and stat.S_IMODE(os.stat(_tp3).st_mode) == 0o700,
              "version mismatch falls back to skeleton (mode 0700) for wineboot -i")

        # 5) missing template dir -> fallback to skeleton
        _tp4 = os.path.join(_sk, "tp4")
        check(H.prepare_prefix(_tp4, os.path.join(_sk, "no-such-tpl"), _fake_wine) == "skeleton"
              and not os.path.exists(os.path.join(_tp4, "system.reg"))
              and stat.S_IMODE(os.stat(_tp4).st_mode) == 0o700,
              "missing template falls back to skeleton (mode 0700)")

        # 6) WCOS_NO_WINE_TEMPLATE=1 forces fallback
        _tp5 = os.path.join(_sk, "tp5")
        os.environ["WCOS_NO_WINE_TEMPLATE"] = "1"
        try:
            check(H.prepare_prefix(_tp5, _tpl, _fake_wine) == "skeleton"
                  and not os.path.exists(os.path.join(_tp5, "system.reg")),
                  "WCOS_NO_WINE_TEMPLATE=1 skips template and falls back to skeleton")
        finally:
            os.environ.pop("WCOS_NO_WINE_TEMPLATE", None)

        # 7) mid-copy OSError cleans up partial copy and falls back to skeleton
        _tp6 = os.path.join(_sk, "tp6"); os.mkdir(_tp6, 0o700)
        _orig_copytree = H.shutil.copytree
        def _boom_copytree(src, dst, **kw):
            pathlib.Path(os.path.join(dst, "partial.reg")).write_text("partial")
            raise OSError(H.errno.EIO, "Input/output error")
        H.shutil.copytree = _boom_copytree
        try:
            check(H.prepare_prefix(_tp6, _tpl, _fake_wine) == "skeleton"
                  and not os.path.exists(os.path.join(_tp6, "partial.reg"))
                  and os.path.isdir(os.path.join(_tp6, "drive_c")),
                  "failed template copy cleans up partial files and falls back to skeleton")
        finally:
            H.shutil.copytree = _orig_copytree

        # 7b) a full disk is an error, leaves nothing behind, stops the launch, and the next start copies again
        def _run_full(argv, **kw):
            return _orig_run(argv, **kw) if argv and argv[0] == _fake_wine else check(False, "server started on a full disk")
        _txt = [("a", "b", "[Errno 28] No space left on device: 'b'")]
        for _n, _err in (("plain", OSError(H.errno.ENOSPC, "full")), ("collected", H.shutil.Error(_txt))):
            _tpf = os.path.join(_sk, "tpf-" + _n); os.mkdir(_tpf, 0o700)
            def _full_copytree(src, dst, _err=_err, **kw):
                os.mkdir(os.path.join(dst, "dosdevices"))
                raise _err
            H.shutil.copytree, H.subprocess.run = _full_copytree, _run_full
            try:
                H.ensure_wineserver({"steps": [{"argv": ["wineserver", "-p"]}], "wineserver_cgroup": "wcos.slice/none.scope",
                                     "uid": os.getuid(), "gid": os.getgid(), "user": "me", "home": _sk, "prefix": _tpf},
                                    {"cgroup_root": _sk, "wine_prefix_template": _tpl, "wine": _fake_wine})
                _stopped = False
            except SystemExit as e:
                _stopped = e.code == 1
            finally:
                H.shutil.copytree, H.subprocess.run = _orig_copytree, _orig_run
            check(_stopped and os.listdir(_tpf) == [], "full disk (%s): launch refused, prefix left empty" % _n)
            check(H.prepare_prefix(_tpf, _tpl, _fake_wine) == "template", "full disk (%s): next start copies again" % _n)

        # 7c) killed at any point of the copy: never taken for finished, and the next start makes a whole prefix
        for _step in ("copytree", "copy2", "sync", "rename", "unlink"):
            _tpk = os.path.join(_sk, "tpk-" + _step); os.mkdir(_tpk, 0o700)
            _pid = os.fork()
            if _pid == 0:
                _mod = H.shutil if _step in ("copytree", "copy2") else H.os
                _real = getattr(_mod, _step)
                def _die(*a, **kw):
                    if _step in ("copytree", "copy2"):
                        _real(*a, **kw)
                    os._exit(9)
                setattr(_mod, _step, _die)
                H.prepare_prefix(_tpk, _tpl, _fake_wine)
                os._exit(0)
            check(os.WEXITSTATUS(os.waitpid(_pid, 0)[1]) == 9, "copy cut off at %s" % _step)
            _done = os.path.exists(os.path.join(_tpk, "system.reg"))
            check(_done == (_step == "unlink"), "cut off at %s: system.reg only once the rest is on the disk" % _step)
            check(H.prepare_prefix(_tpk, _tpl, _fake_wine) == ("existing" if _done else "template")
                  and os.path.islink(os.path.join(_tpk, "drive_c", "windows", "system32", "kernel32.dll"))
                  and os.path.isfile(os.path.join(_tpk, "system.reg")), "cut off at %s: next start is whole" % _step)

        # 7d) full disk on prefix mkdir or COPY_MARK creation (0 free inodes) refuses with disk-full and starts nothing
        import io as _io
        _orig_mkdir, _orig_open = H.os.mkdir, H.open if hasattr(H, "open") else open
        _tp_nodir = os.path.join(_sk, "tpf-nodir")
        def _enospc_mkdir(path, *a, **kw):
            if path == _tp_nodir:
                raise OSError(H.errno.ENOSPC, "No space left on device")
            return _orig_mkdir(path, *a, **kw)
        H.os.mkdir, H.subprocess.run = _enospc_mkdir, _run_full
        _buf = _io.StringIO()
        _orig_err = H.sys.stderr
        H.sys.stderr = _buf
        try:
            try:
                H.ensure_wineserver({"steps": [{"argv": ["wineserver", "-p"]}], "wineserver_cgroup": "wcos.slice/none.scope",
                                     "uid": os.getuid(), "gid": os.getgid(), "user": "me", "home": _sk, "prefix": _tp_nodir},
                                    {"cgroup_root": _sk, "wine_prefix_template": _tpl, "wine": _fake_wine})
                _stopped = False
            except SystemExit as e:
                _stopped = e.code == 1
        finally:
            H.os.mkdir, H.subprocess.run, H.sys.stderr = _orig_mkdir, _orig_run, _orig_err
        check(_stopped and "disk-full:" in _buf.getvalue() and not os.path.exists(_tp_nodir),
              "full disk on prefix mkdir: disk-full refusal and no dir left behind")
        check(H.prepare_prefix(_tp_nodir, _tpl, _fake_wine) == "template",
              "full disk on prefix mkdir: next start succeeds once space is free")

        # 7e) EDQUOT (plain and collected by copytree) is also refused as disk-full
        _qtxt = [("a", "b", "[Errno 122] %s: 'b'" % os.strerror(H.errno.EDQUOT))]
        for _qn, _qerr in (("edquot-plain", OSError(H.errno.EDQUOT, os.strerror(H.errno.EDQUOT))),
                           ("edquot-collected", H.shutil.Error(_qtxt))):
            _tpq = os.path.join(_sk, "tpf-" + _qn); os.mkdir(_tpq, 0o700)
            def _quot_copytree(src, dst, _qerr=_qerr, **kw):
                os.mkdir(os.path.join(dst, "dosdevices"))
                raise _qerr
            H.shutil.copytree, H.subprocess.run = _quot_copytree, _run_full
            try:
                H.ensure_wineserver({"steps": [{"argv": ["wineserver", "-p"]}], "wineserver_cgroup": "wcos.slice/none.scope",
                                     "uid": os.getuid(), "gid": os.getgid(), "user": "me", "home": _sk, "prefix": _tpq},
                                    {"cgroup_root": _sk, "wine_prefix_template": _tpl, "wine": _fake_wine})
                _stopped = False
            except SystemExit as e:
                _stopped = e.code == 1
            finally:
                H.shutil.copytree, H.subprocess.run = _orig_copytree, _orig_run
            check(_stopped and os.listdir(_tpq) == [], "full disk (%s): launch refused, prefix left empty" % _qn)

        # 7f) newly created prefix hitting ENOSPC on system.reg copy2 removes the whole created dir (even read-only subdirs)
        _tp_new = os.path.join(_sk, "tpf-created-copy2")
        _orig_copy2 = H.shutil.copy2
        def _enospc_copy2(src, dst, *a, **kw):
            raise OSError(H.errno.ENOSPC, "No space left on device")
        H.shutil.copy2, H.subprocess.run = _enospc_copy2, _run_full
        try:
            H.ensure_wineserver({"steps": [{"argv": ["wineserver", "-p"]}], "wineserver_cgroup": "wcos.slice/none.scope",
                                 "uid": os.getuid(), "gid": os.getgid(), "user": "me", "home": _sk, "prefix": _tp_new},
                                {"cgroup_root": _sk, "wine_prefix_template": _tpl, "wine": _fake_wine})
            _stopped = False
        except SystemExit as e:
            _stopped = e.code == 1
        finally:
            H.shutil.copy2, H.subprocess.run = _orig_copy2, _orig_run
        check(_stopped and not os.path.exists(_tp_new),
              "full disk on system.reg copy2 with created prefix: whole prefix dir removed and launch refused")
        check(H.prepare_prefix(_tp_new, _tpl, _fake_wine) == "template",
              "full disk on copy2: next start creates and copies cleanly")

        # 7g) cut-off copy leaving read-only subdirs + symlinks + COPY_MARK is wiped and redone on next start
        _tp_ro = os.path.join(_sk, "tpk-readonly"); os.mkdir(_tp_ro, 0o700)
        pathlib.Path(os.path.join(_tp_ro, H.COPY_MARK)).write_text("")
        os.makedirs(os.path.join(_tp_ro, "drive_c", "windows", "system32"), exist_ok=True)
        os.symlink("/usr/lib/wine/kernel32.dll", os.path.join(_tp_ro, "drive_c", "windows", "system32", "kernel32.dll"))
        pathlib.Path(os.path.join(_tp_ro, "drive_c", "windows", "system32", "stale.txt")).write_text("partial")
        os.chmod(os.path.join(_tp_ro, "drive_c", "windows", "system32", "stale.txt"), 0o444)
        os.chmod(os.path.join(_tp_ro, "drive_c", "windows", "system32"), 0o555)
        check(H.prepare_prefix(_tp_ro, _tpl, _fake_wine) == "template"
              and not os.path.exists(os.path.join(_tp_ro, H.COPY_MARK))
              and not os.path.exists(os.path.join(_tp_ro, "drive_c", "windows", "system32", "stale.txt"))
              and os.path.isfile(os.path.join(_tp_ro, "system.reg")),
              "cut-off copy with read-only subdirs and symlinks is wiped and redone cleanly")

        # 7h) _clear_dir_contents removes COPY_MARK strictly last so an interrupted clean-up resumes next boot
        _tp_ord = os.path.join(_sk, "tpk-order"); os.mkdir(_tp_ord, 0o700)
        pathlib.Path(os.path.join(_tp_ord, H.COPY_MARK)).write_text("")
        pathlib.Path(os.path.join(_tp_ord, "aaa")).write_text("")
        pathlib.Path(os.path.join(_tp_ord, "zzz")).write_text("")
        _unlinked = []
        _orig_unlink = H.os.unlink
        def _rec_unlink(path, *a, **kw):
            _unlinked.append(os.path.basename(path))
            return _orig_unlink(path, *a, **kw)
        H.os.unlink = _rec_unlink
        try:
            H._clear_dir_contents(_tp_ord)
        finally:
            H.os.unlink = _orig_unlink
        check(_unlinked and _unlinked[-1] == H.COPY_MARK and os.listdir(_tp_ord) == [],
              "_clear_dir_contents removes COPY_MARK last: %r" % _unlinked)

        # 8) ensure_wineserver uses matching template from conf BEFORE starting wineserver
        _cgr2 = os.path.join(_sk, "cg2"); _tp7 = os.path.join(_sk, "tp7"); os.mkdir(_tp7, 0o700)
        _seen_reg = []
        _seen_stdio = []
        def _fake_run_tpl(argv, **kw):
            if argv and argv[0] == _fake_wine:
                return _orig_run(argv, **kw)
            _seen_reg.append(os.path.isfile(os.path.join(_tp7, "system.reg")))
            _seen_stdio.append((kw.get("stdin"), kw.get("stdout"), kw.get("stderr")))
            os.makedirs(os.path.join(_cgr2, "wcos.slice", "wineserver-1.scope"), exist_ok=True)
            pathlib.Path(os.path.join(_cgr2, "wcos.slice", "wineserver-1.scope", "cgroup.procs")).write_text("42\n")
            return subprocess.CompletedProcess(argv, 0)
        H.subprocess.run = _fake_run_tpl
        try:
            H.ensure_wineserver({"steps": [{"argv": ["wineserver", "-p"]}], "wineserver_cgroup": "wcos.slice/wineserver-1.scope",
                                 "uid": os.getuid(), "gid": os.getgid(), "user": "me", "home": _sk, "prefix": _tp7},
                                {"cgroup_root": _cgr2, "wine_prefix_template": _tpl, "wine": _fake_wine})
        finally:
            H.subprocess.run = _orig_run
        check(_seen_reg == [True], "ensure_wineserver copies matching template before starting wineserver: %r" % _seen_reg)
        check(_seen_stdio == [(subprocess.DEVNULL, subprocess.DEVNULL, subprocess.DEVNULL)],
              "ensure_wineserver detaches stdio to DEVNULL so callers piping wcos-run never hang on EOF: %r" % _seen_stdio)
    finally:
        # restore write bits so TemporaryDirectory cleanup succeeds cleanly
        os.chmod(os.path.join(_tpl, "drive_c", "windows", "system32"), 0o755)
        os.chmod(os.path.join(_tpl, "system.reg"), 0o644)

# --- 13. DN-0006 app-data mount edge cases (missing / read-only / unwritable home or prefix) ---
import contextlib, io, types
with tempfile.TemporaryDirectory(prefix="wcos-appdata-") as _ad:
    _cgr_ad = os.path.join(_ad, "cg")
    _orig_run_ad = H.subprocess.run
    _orig_statvfs_ad = H.os.statvfs
    _ws_started = []

    def _rec_run_ad(*a, **kw):
        _ws_started.append(a[0])
        return types.SimpleNamespace(returncode=0)

    def _run_ws_expect_fatal(home_dir, pref_dir, tag):
        _ws_started.clear()
        _buf = io.StringIO()
        H.subprocess.run = _rec_run_ad
        try:
            with contextlib.redirect_stderr(_buf):
                H.ensure_wineserver(
                    {"steps": [{"argv": ["wineserver", "-p"]}], "wineserver_cgroup": "wcos.slice/none.scope",
                     "uid": os.getuid(), "gid": os.getgid(), "user": "me", "home": home_dir, "prefix": pref_dir},
                    {"cgroup_root": _cgr_ad},
                )
            _code = 0
        except SystemExit as _e:
            _code = _e.code
        finally:
            H.subprocess.run = _orig_run_ad
        _err = _buf.getvalue()
        check(_code == 1 and ("wcos-run-helper: %s:" % tag) in _err and _ws_started == [],
              "DN-0006 %s: rc=%r ws=%r err=%r" % (tag, _code, _ws_started, _err))

    # a) missing / unmounted app-data home
    _run_ws_expect_fatal(os.path.join(_ad, "unmounted-home"), os.path.join(_ad, "unmounted-home", ".wcos", "prefix"), "app-data-missing")

    # b) read-only filesystem (ST_RDONLY) on existing prefix with system.reg
    _ro_home = os.path.join(_ad, "ro-home")
    _ro_pref = os.path.join(_ro_home, ".wcos", "prefix")
    os.makedirs(_ro_pref, exist_ok=True)
    pathlib.Path(os.path.join(_ro_pref, "system.reg")).write_text("WINE REGISTRY Version 2\n")
    H.os.statvfs = lambda _p: types.SimpleNamespace(f_flag=getattr(os, "ST_RDONLY", 1))
    try:
        _run_ws_expect_fatal(_ro_home, _ro_pref, "app-data-readonly")
    finally:
        H.os.statvfs = _orig_statvfs_ad

    # c) unwritable existing prefix and unwritable home (non-root)
    if os.geteuid() != 0:
        _uw_home = os.path.join(_ad, "uw-home")
        _uw_pref = os.path.join(_uw_home, ".wcos", "prefix")
        os.makedirs(_uw_pref, exist_ok=True)
        pathlib.Path(os.path.join(_uw_pref, "system.reg")).write_text("WINE REGISTRY Version 2\n")
        os.chmod(_uw_pref, 0o555)
        try:
            _run_ws_expect_fatal(_uw_home, _uw_pref, "app-data-unwritable")
        finally:
            os.chmod(_uw_pref, 0o700)

        _uw_home2 = os.path.join(_ad, "uw-home2")
        os.makedirs(_uw_home2, exist_ok=True)
        os.chmod(_uw_home2, 0o555)
        try:
            _run_ws_expect_fatal(_uw_home2, os.path.join(_uw_home2, ".wcos", "prefix"), "app-data-unwritable")
        finally:
            os.chmod(_uw_home2, 0o700)

_hsrc = pathlib.Path(HELPER).read_text()
check(_hsrc.index("os.setuid(plan[\"uid\"])\n            os.umask") < _hsrc.index("prepare_prefix(plan[\"prefix\"], tpl, wine_bin)\n            code = 0"),
      "as root the prefix template/skeleton is made only after dropping to the app user")

if failures:
    print("test_launcher: FAILED (%d)" % len(failures))
    sys.exit(1)
print("test_launcher: OK")
