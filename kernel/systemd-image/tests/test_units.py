#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Static checks for the systemd image's app slice, app account and boot firewall
(Phase 1 exits 3 and 4). No QEMU, no root. Prints 'test_units: N passed, M failed'."""
import configparser, os, re, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
IMG = os.path.dirname(HERE)
G = os.path.join(IMG, "guest")
KROOT = os.path.dirname(IMG)
P = F = 0


def ok(name, cond, detail=""):
    global P, F
    if cond:
        P += 1; print(f"  ok   {name}")
    else:
        F += 1; print(f"  FAIL {name}{' - ' + detail if detail else ''}")


def unit(name):
    cp = configparser.ConfigParser(strict=False, interpolation=None, delimiters=("=",))
    cp.optionxform = str
    cp.read(os.path.join(G, name))
    return cp


def words(cp, sec, key):
    return cp.get(sec, key, fallback="").split()


def read(p):
    with open(p) as f:
        return f.read()


# --- wcos.slice ---------------------------------------------------------------------------
s = unit("wcos.slice")
ok("slice file is named wcos.slice and has a [Slice] section", s.has_section("Slice"))
ok("slice has no Delegate= (app uid must not manage cgroups)",
   not any(k.lower() == "delegate" for sec in s.sections() for k in s[sec]))
ok("slice is a top-level slice (no dash in the name, so it sits directly below -.slice)", "-" not in "wcos")
txt = read(os.path.join(G, "wcos.slice"))
ok("slice documents app-<id>.scope directly below it", "app-<id>.scope" in txt and "level 2" in txt)

# --- firewall unit ------------------------------------------------------------------------
f = unit("wcos-firewall.service")
ok("firewall: DefaultDependencies=no", f.get("Unit", "DefaultDependencies", fallback="") == "no")
ok("firewall: Before=network-pre.target", "network-pre.target" in words(f, "Unit", "Before"))
ok("firewall: Wants=network-pre.target", "network-pre.target" in words(f, "Unit", "Wants"))
ok("firewall: Wants and After wcos.slice (slice cgroup exists for the slice rule)",
   "wcos.slice" in words(f, "Unit", "Wants") and "wcos.slice" in words(f, "Unit", "After"))
ok("firewall: oneshot, RemainAfterExit", f.get("Service", "Type", fallback="") == "oneshot"
   and f.get("Service", "RemainAfterExit", fallback="") == "yes")
ok("firewall: ExecStopPost covers a killed or timed-out start",
   f.get("Service", "ExecStopPost", fallback="").endswith("wcos-firewall-boot stop-post"))
ok("firewall: Conflicts=nftables.service (its /etc/nftables.conf flushes the ruleset)",
   "nftables.service" in words(f, "Unit", "Conflicts"))
ok("firewall: hardened (bounding set, address families, NoNewPrivileges, ProtectSystem=strict)",
   f.get("Service", "CapabilityBoundingSet", fallback="") == "CAP_NET_ADMIN CAP_NET_RAW"
   and f.get("Service", "RestrictAddressFamilies", fallback="") == "AF_NETLINK AF_UNIX"
   and f.get("Service", "NoNewPrivileges", fallback="") == "yes"
   and f.get("Service", "ProtectSystem", fallback="") == "strict")
ok("firewall: WantedBy=sysinit.target", "sysinit.target" in words(f, "Install", "WantedBy"))
d = unit("10-wcos-firewall-required.network-pre.conf")
ok("network-pre.target drop-in: Requires= and After= the firewall",
   "wcos-firewall.service" in words(d, "Unit", "Requires") and "wcos-firewall.service" in words(d, "Unit", "After"))
lr = read(os.path.join(G, "firewall-last-resort.nft"))
ok("last-resort ruleset: input hook with policy drop, no output hook",
   re.search(r"hook input priority 0; policy drop;", lr) is not None and "hook output" not in lr)
ok("last-resort ruleset uses Security's table name inet wcos_fw", "table inet wcos_fw {" in lr)

# --- boot loader script: fail-closed behaviour with fake python3/nft/ip -------------------
BOOT = os.path.join(G, "wcos-firewall-boot")


LIVE_OK = '{"nftables": [{"chain": {"family": "inet", "table": "wcos_fw", "name": "input", "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}}]}'
LIVE_ACCEPT = LIVE_OK.replace('"policy": "drop"', '"policy": "accept"')


def run_boot(mode, py_rcs, nft_f_rc=0, nft_list_rc=1, env_extra=None, live_json=LIVE_OK):
    """py_rcs: exit codes of successive 'python3 wcos_fw.py ...' calls."""
    t = tempfile.mkdtemp()
    try:
        b = os.path.join(t, "bin"); os.makedirs(b); shutil.copy(os.path.join(G, "wcos-fw-live"), t); run = os.path.join(t, "run"); net = os.path.join(t, "net")
        os.makedirs(os.path.join(net, "lo")); os.makedirs(os.path.join(net, "eth0"))
        log = os.path.join(t, "calls")
        rcs = " ".join(str(x) for x in py_rcs)
        fake = {
            "python3": f'#!/bin/sh\nif [ "$1" = -c ]; then exec {sys.executable} "$@"; fi\necho "python3 $*" >> {log}\nn=$(grep -c "^python3" {log})\nset -- {rcs}\nshift $((n-1))\nexit ${{1:-1}}\n',
            "nft": f'#!/bin/sh\necho "nft $*" >> {log}\ncase "$1" in -f) exit {nft_f_rc};; -j) [ {nft_list_rc} = 0 ] || exit {nft_list_rc}; echo \'{live_json}\'; exit 0;; list) exit {nft_list_rc};; esac\nexit 0\n',
            "ip": f'#!/bin/sh\necho "ip $*" >> {log}\nexit 0\n',
        }
        for n, body in fake.items():
            p = os.path.join(b, n)
            with open(p, "w") as fh:
                fh.write(body)
            os.chmod(p, 0o755)
        env = {"PATH": b + ":/usr/bin:/bin", "WCOS_RUN_DIR": run, "WCOS_NET_DIR": net,
               "WCOS_FW": "/x/wcos_fw.py", "WCOS_FW_POLICY": "/x/policy.toml", "WCOS_FW_LAST": "/x/last.nft"}
        env.update(env_extra or {})
        r = subprocess.run(["sh", BOOT, mode], env=env, capture_output=True, text=True, timeout=30)
        st = read(os.path.join(run, "firewall.state")).strip() if os.path.exists(os.path.join(run, "firewall.state")) else ""
        calls = read(log) if os.path.exists(log) else ""
        return r.returncode, st, calls
    finally:
        shutil.rmtree(t)


rc, st, calls = run_boot("start", [0])
ok("boot: policy applied -> state policy, exit 0", rc == 0 and st == "policy"
   and "apply /x/policy.toml --fallback-on-error" in calls, f"rc={rc} st={st} {calls!r}")
rc, st, calls = run_boot("start", [3])
ok("boot: policy invalid -> Security fallback (exit 3) -> state fallback", rc == 0 and st == "fallback", f"rc={rc} st={st} {calls!r}")
rc, st, calls = run_boot("start", [1, 0])
ok("boot: apply runtime error -> apply-fallback -> state fallback", rc == 0 and st == "fallback"
   and "apply-fallback" in calls, f"rc={rc} st={st} {calls!r}")
rc, st, calls = run_boot("start", [1, 1])
ok("boot: both wcos_fw paths fail -> static last-resort ruleset", rc == 0 and st == "last-resort"
   and "nft -f /x/last.nft" in calls, f"rc={rc} st={st} {calls!r}")
rc, st, calls = run_boot("start", [1, 1], nft_f_rc=1)
ok("boot: nothing loads -> non-loopback links down, unit fails",
   rc == 1 and st == "none" and "ip link set dev eth0 down" in calls and "dev lo" not in calls, f"rc={rc} st={st} {calls!r}")
rc, st, calls = run_boot("start", [2], nft_list_rc=0)
ok("boot: invalid policy with a table already loaded -> kept", rc == 0 and st == "kept", f"rc={rc} st={st} {calls!r}")
rc, st, calls = run_boot("stop-post", [], env_extra={"SERVICE_RESULT": "timeout"})
ok("stop-post after timeout with no table -> last-resort", rc == 0 and st == "last-resort", f"rc={rc} st={st} {calls!r}")
rc, st, calls = run_boot("stop-post", [], nft_list_rc=0, env_extra={"SERVICE_RESULT": "timeout"})
ok("stop-post after timeout with a live input chain policy drop -> no change", rc == 0 and st == "" and "nft -f" not in calls, f"rc={rc} st={st} {calls!r}")
rc, st, calls = run_boot("stop-post", [], nft_list_rc=0, live_json=LIVE_ACCEPT, env_extra={"SERVICE_RESULT": "timeout"})
ok("stop-post after timeout with a live input chain policy accept -> last-resort", rc == 0 and st == "last-resort", f"rc={rc} st={st} {calls!r}")
rc, st, calls = run_boot("stop-post", [], env_extra={"SERVICE_RESULT": "success"})
ok("stop-post after success -> no change", rc == 0 and calls == "", f"rc={rc} {calls!r}")

# --- account: same uid as the Wine rootfs -------------------------------------------------
su = read(os.path.join(G, "wcos-app.sysusers.conf"))
m = re.search(r"^u wcos-app (\d+):(\d+) .* (\S+) (\S+)$", su, re.M)
ig = read(os.path.join(KROOT, "boot", "install-guest.sh"))
mi = re.search(r"^APP_USER=wcos-app; APP_ID=(\d+); APP_HOME=(\S+)$", ig, re.M)
ok("sysusers: wcos-app with fixed uid:gid, nologin", m is not None and m.group(4) == "/usr/sbin/nologin")
ok("sysusers uid == rootfs-wine uid (install-guest.sh) and home matches",
   bool(m and mi and m.group(1) == mi.group(1) == m.group(2) and m.group(3) == mi.group(2)),
   f"sysusers={m and m.groups()} install-guest={mi and mi.groups()}")
ok("sysusers group line with the same gid", bool(m and re.search(rf"^g wcos-app {m.group(2)}$", su, re.M)))

# --- build-image.sh wiring ----------------------------------------------------------------
bi = read(os.path.join(IMG, "build-image.sh"))
pk = re.search(r'^PKGS="([^"]+)"', bi, re.M).group(1).split(",")
for p in ("nftables", "python3", "python3-dbus-next", "dbus-daemon"):
    ok(f"image package {p}", p in pk)
for fn in ("wcos.slice", "wcos-firewall.service", "10-wcos-firewall-required.network-pre.conf", "wcos-app.sysusers.conf", "wcos-fw-live",
           "wcos.tmpfiles.conf", "firewall-last-resort.nft", "wcos-firewall-boot"):
    ok(f"build-image.sh installs {fn}", f'"$S/{fn}"' in bi)
en = re.search(r"systemctl enable ([^\n]+)", bi).group(1)
ok("build-image.sh puts the drop-in under network-pre.target.d", "network-pre.target.d/10-wcos-firewall-required.conf" in bi
   and "systemd-networkd.service.d" not in bi)
ok("build-image.sh masks nftables.service", re.search(r"systemctl mask [^\n]*nftables\.service", bi) is not None)
ok("firewall unit enabled", "wcos-firewall.service" in en)
ok("security broker unit NOT enabled (bus-activated)", "wcos-security-broker" not in en)
tf = read(os.path.join(G, "wcos.tmpfiles.conf"))
ok("tmpfiles creates /run/wcos-sec 0700 root root for gate.sock", re.search(r"^d /run/wcos-sec 0700 root root -$", tf, re.M) is not None)
ok("Security's wcos_fw + policy copied from security/firewall", "security/firewall/wcos_fw.py" in bi and "security/firewall/fw_policy.py" in bi)
ok("Security's broker files installed via install-security.sh", "kernel/boot/install-security.sh" in bi)
isec = read(os.path.join(KROOT, "boot", "install-security.sh"))
for dest in ("/usr/lib/wcos/security", "/etc/wcos/security/broker.json", "/usr/lib/systemd/system",
             "/usr/share/dbus-1/system-services", "/usr/share/dbus-1/system.d"):
    ok(f"install-security.sh installs to {dest}", dest in isec)
sp = os.path.join(KROOT, "..", "security", "scanner-proto")
mods = re.search(r'^MODS="([^"]+)"', isec, re.M).group(1).split()
local = {f[:-3] for f in os.listdir(sp) if f.endswith(".py")}
imports = {x for m in mods for x in re.findall(r"^\s*(?:import|from)\s+(\w+)", read(os.path.join(sp, m + ".py")), re.M)}
gaps = sorted((imports & local) - set(mods))
ok("install-security.sh installs every module the broker imports", not gaps, "not installed: " + ", ".join(gaps))
ok("install-security.sh checks sources before installing", "missing" in isec and isec.index("missing") < isec.index("sudo install"))
ok("Compat's wcos_scan.py installed to /usr/libexec/wcos (systemd image and rootfs-wine), 0644",
   all('compat/launcher/wcos_scan.py' in x and '-m 0644' in x and '/usr/libexec/wcos/wcos_scan.py' in x
       for x in (bi, read(os.path.join(KROOT, "boot", "install-guest.sh")))))
ok("D-Bus policy file exists in the repo", os.path.isfile(os.path.join(KROOT, "..", "security", "scanner-proto", "dbus", "org.wcos.Security1.conf")))

# --- optional: systemd-analyze verify against the built rootfs ----------------------------
root = os.path.join(IMG, "work", "rootfs")
if shutil.which("systemd-analyze") and os.environ.get("WCOS_VERIFY_ROOTFS") == "1":
    r = subprocess.run(["sudo", "-n", "systemd-analyze", "verify", f"--root={root}", "wcos.slice",
                        "wcos-firewall.service"], capture_output=True, text=True)
    bad = [l for l in (r.stdout + r.stderr).splitlines() if "man " not in l and l.strip()]
    ok("systemd-analyze verify (built rootfs)", r.returncode == 0 and not bad, "; ".join(bad[:3]))
else:
    print("  skip systemd-analyze verify (set WCOS_VERIFY_ROOTFS=1 with a built work/rootfs and sudo)")

print(f"test_units: {P} passed, {F} failed")
sys.exit(1 if F else 0)
