#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Checks for the firewall ReadWritePaths fix, the self-test verdict gating and the test-only
guest-unit injection hook (kernel/systemd-image). No QEMU. Prints 'test_gate: N passed, M failed'."""
import configparser, glob, os, re, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
IMG = os.path.dirname(HERE)
G = os.path.join(IMG, "guest")
P = F = 0


def ok(name, cond, detail=""):
    global P, F
    if cond:
        P += 1; print(f"  ok   {name}")
    else:
        F += 1; print(f"  FAIL {name}{' - ' + detail if detail else ''}")


def read(p):
    with open(p) as f:
        return f.read()


def unit(path):
    cp = configparser.ConfigParser(strict=False, interpolation=None, delimiters=("=",))
    cp.optionxform = str
    cp.read(path)
    return cp


def paths(cp, key):
    return [p.lstrip("-+!") for p in cp.get("Service", key, fallback="").split()]


def covers(declared, need):
    return any(need == d or need.startswith(d.rstrip("/") + "/") for d in declared)


# --- 1. hardened units that write state must declare ReadWritePaths -------------------------
fw = unit(os.path.join(G, "wcos-firewall.service"))
rw = paths(fw, "ReadWritePaths")
ok("firewall: ProtectSystem=strict", fw.get("Service", "ProtectSystem", fallback="") == "strict")
ok("firewall: ReadWritePaths covers /var/lib/wcos/fw (wcos_fw snapshots)", covers(rw, "/var/lib/wcos/fw"), str(rw))
ok("firewall: ReadWritePaths covers /run/wcos (firewall.state)", covers(rw, "/run/wcos"), str(rw))
raw = fw.get("Service", "ReadWritePaths", fallback="").split()
ok("firewall: ReadWritePaths entries use '-' (unit starts if a dir is missing)",
   bool(raw) and all(p.startswith("-") for p in raw), str(raw))
ok("firewall: runs after systemd-tmpfiles-setup.service (dirs exist)",
   "systemd-tmpfiles-setup.service" in fw.get("Unit", "After", fallback="").split())
tmp = read(os.path.join(G, "wcos.tmpfiles.conf"))
ok("tmpfiles creates /var/lib/wcos/fw and /run/wcos",
   re.search(r"^d /var/lib/wcos/fw ", tmp, re.M) is not None and re.search(r"^d /run/wcos ", tmp, re.M) is not None)

WRITE_HINTS = [
    (r"/var/lib/wcos/fw", "/var/lib/wcos/fw"),
    (r"\$RUN/|WCOS_RUN_DIR:-/run/wcos|/run/wcos", "/run/wcos"),
]
checked = 0
others = []
for up in sorted(glob.glob(os.path.join(G, "*.service"))):
    u = unit(up)
    ps = u.get("Service", "ProtectSystem", fallback="no")
    if ps in ("no", "false", ""):
        continue
    if not paths(u, "ReadWritePaths"):
        others.append(os.path.basename(up))
    declared = paths(u, "ReadWritePaths")
    execs = " ".join(u.get("Service", k, fallback="") for k in ("ExecStart", "ExecStopPost", "ExecStartPre"))
    body = "\n".join(read(os.path.join(G, os.path.basename(tok))) for tok in execs.split()
                     if os.path.isfile(os.path.join(G, os.path.basename(tok))))
    if "wcos_fw" in body:
        body += "\n/var/lib/wcos/fw"   # Security's wcos_fw writes its state dir
    for pat, need in WRITE_HINTS:
        if re.search(pat, body):
            checked += 1
            ok(f"{os.path.basename(up)} (ProtectSystem={ps}) writes {need}: ReadWritePaths declares it",
               covers(declared, need), str(declared))
ok("the firewall unit's two write paths were checked", checked >= 2, str(checked))
# These two services only print messages. Giving them writable paths would weaken their sandbox.
readonly_units = {"wcos-data-problem.service", "wcos-heartbeat.service"}
for name in sorted(readonly_units):
    u = unit(os.path.join(G, name))
    svc = u["Service"]
    if name == "wcos-heartbeat.service":
        content_ok = svc.get("ExecStart") == r"""/bin/sh -c 'echo "WCOS-HEARTBEAT: start pid=$$$$"; while :; do sleep 10; done'"""
    else:
        helper = [line.strip() for line in read(os.path.join(G, "wcos-data-problem")).splitlines()
                  if line.strip() and not line.strip().startswith("#")]
        content_ok = (
            svc.get("ExecStart") == "/usr/libexec/wcos/wcos-data-problem"
            and len(helper) == 7
            and helper[:5] == [
                "set -euo pipefail",
                'MSG="${WCOS_DATA_PROBLEM_FILE:-/usr/share/wcos/app-data-problem.txt}"',
                'if [ -r "$MSG" ]; then',
                'cat "$MSG"',
                "else",
            ]
            and re.fullmatch(r"printf\s+(?:'[^']*'|\\')+", helper[5]) is not None
            and helper[6] == "fi"
        )
    ok(f"{name} only prints messages and keeps the filesystem read-only",
       content_ok
       and svc.get("ProtectSystem") == "strict"
       and svc.get("CapabilityBoundingSet", None) == ""
       and not paths(u, "ReadWritePaths")
       and not any(svc.get(k) for k in ("ExecStartPre", "ExecStartPost", "ExecStop", "ExecStopPost",
                                        "StateDirectory", "RuntimeDirectory", "CacheDirectory", "LogsDirectory")))
missing_writes = [name for name in others if name not in readonly_units]
ok("every guest unit with ProtectSystem declares ReadWritePaths", not missing_writes, str(missing_writes))

# --- 2. self-test verdict gating -----------------------------------------------------------
SELF = os.path.join(G, "wcos-selftest")
LIVE_OK = '{"nftables": [{"chain": {"family": "inet", "table": "wcos_fw", "name": "input", "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}}]}'


def run_selftest(cmdline="console=ttyS0", state="policy", live="ok", bless="good", bc_failed=False,
                 bc_result="success", journal_fail=False, kill_mode="restart", slow_wall=False, mono_off_ms=None):
    """kill_mode: restart | none (kill succeeds, pid never changes). slow_wall: stub date so the poll sees
    the restart 3 s after the kill. mono_off_ms: systemd reports ExecMainStartTimestampMonotonic = the
    kill's uptime + this many ms (None: property empty, so the wall-clock fallback is used)."""
    t = tempfile.mkdtemp()
    try:
        b = os.path.join(t, "bin"); os.makedirs(b)
        run = os.path.join(t, "run"); os.makedirs(run)
        if state is not None:
            with open(os.path.join(run, "firewall.state"), "w") as fh:
                fh.write(state + "\n")
        stubs = {
            "systemctl": f'''#!/bin/sh
case "$1" in
  is-active) case "$*" in *--quiet*) exit 0;; esac; echo active; exit 0;;
  is-failed) [ "{int(bc_failed)}" = 1 ] && echo failed || echo active; exit 0;;
  show) case "$*" in *Result*) echo "{bc_result}";; *ExecMainStartTimestampMonotonic*) [ -e {t}/killms ] && [ "{mono_off_ms}" != None ] && echo $(( ($(cat {t}/killms) + {mono_off_ms or 0}) * 1000 )) || echo "";; *MainPID*) cat {t}/pid;; *NRestarts*) cat {t}/nr;; *) echo "";; esac; exit 0;;
  poweroff|reboot) exit 0;;
esac
exit 0
''',
            "nft": "#!/bin/sh\n" + (f"echo '{LIVE_OK}'\n" if live == "ok" else "exit 1\n"),
            "journalctl": "#!/bin/sh\n" + ("echo 'WCOS-BOOTCHECK: FAIL firewall not loaded'\n" if journal_fail else "echo 'WCOS-BOOTCHECK: OK'\n"),
            "sleep": "#!/bin/sh\nexit 0\n",
            "kill": ("#!/bin/sh\nread -r up _ < /proc/uptime; echo $(( $(echo \"$up\" | tr -d .) * 10 )) > " + t + "/killms\n"
                     + (f"echo 200 > {t}/pid; echo 2 > {t}/nr\n" if kill_mode == "restart" else "") + "exit 0\n"),
            "date": ("#!/bin/sh\nif [ \"$1\" = +%s%N ]; then c=$(cat " + t + "/dc 2>/dev/null || echo 0); echo $((c+1)) > " + t + "/dc; echo $(( 1000000000000000000 + c * 3000000000 )); else exec /bin/date \"$@\"; fi\n"
                     if slow_wall else "#!/bin/sh\nexec /bin/date \"$@\"\n"),
            "bless-boot": f"#!/bin/sh\necho {bless}\n",
        }
        with open(os.path.join(t, "pid"), "w") as fh: fh.write("100\n")
        with open(os.path.join(t, "nr"), "w") as fh: fh.write("1\n")
        for n, body in stubs.items():
            p = os.path.join(b, n)
            with open(p, "w") as fh:
                fh.write(body)
            os.chmod(p, 0o755)
        src = read(SELF)
        src = src.replace('kill -9 "$p1"', f'{b}/kill -9 "$p1"')   # dash's builtin kill would bypass the stub
        src = src.replace("/run/wcos", run).replace("/proc/cmdline", os.path.join(t, "cmdline"))
        src = src.replace("/usr/libexec/wcos/wcos-fw-live", os.path.join(G, "wcos-fw-live"))
        src = src.replace("/usr/lib/systemd/systemd-bless-boot status", "bless-boot")
        with open(os.path.join(t, "cmdline"), "w") as fh:
            fh.write(cmdline + "\n")
        cp = os.path.join(t, "selftest")
        with open(cp, "w") as fh:
            fh.write(src)
        env = {"PATH": b + ":/usr/bin:/bin:/usr/sbin:/sbin", "WCOS_RUN_DIR": run}
        r = subprocess.run(["sh", cp], env=env, capture_output=True, text=True, timeout=60)
        return r.stdout + r.stderr
    finally:
        shutil.rmtree(t)


def verdict(out):
    for line in out.splitlines():
        if line.startswith("WCOS-SYSTEMD-OK") or line.startswith("WCOS-SYSTEMD-FAIL"):
            return line
    return "<none>"


NEW = r"boot-check-failed|firewall-state-missing|rules-nft-j-|bless-"
out = run_selftest()
v = verdict(out)
ok("clean slot-3 result: no boot-check/state/rules/bless failure added",
   not re.search(NEW, v) and "phase1-slot3 firewall=active rules-nft-j=ok" in out and "bless=good" in out,
   v + "\n" + out[-700:])

for name, kw, token in [
    ("failed wcos-boot-check.service", dict(bc_failed=True, bc_result="exit-code"), "boot-check-failed"),
    ("WCOS-BOOTCHECK: FAIL in the journal", dict(journal_fail=True), "boot-check-failed"),
    ("missing firewall state", dict(state=None), "firewall-state-missing"),
    ("rules-nft-j not ok", dict(live="none"), "rules-nft-j-"),
    ("bless=indeterminate", dict(bless="indeterminate"), "bless-indeterminate"),
]:
    v = verdict(run_selftest(**kw))
    ok(f"{name} -> WCOS-SYSTEMD-FAIL ({token})", v.startswith("WCOS-SYSTEMD-FAIL") and token in v, v)

v = verdict(run_selftest(cmdline="console=ttyS0 wcos.abtest=observe", bc_failed=True, bc_result="exit-code",
                         journal_fail=True, state=None, bless="indeterminate"))
ok("abtest path keeps existing behaviour (no new gating failures)", not re.search(NEW, v), v)

# supervision timing (testing M1 criterion 13): stable PASS/FAIL line, 2000 ms gate, failure paths
SUP = re.compile(r"WCOS-SELFTEST: supervision heartbeat restart_ms=(\d+|none) limit_ms=2000 (PASS|FAIL)$", re.M)
RST = re.compile(r"WCOS-SELFTEST: heartbeat restarted pid=100->200 restarts=1->2 in \d+\.\d{3}s restart_ms=\d+ seen_ms=\d+$", re.M)
out = run_selftest(); m = SUP.search(out)
ok("restart in time: legacy 'heartbeat restarted' line keeps its prefix and adds restart_ms/seen_ms", bool(RST.search(out)), out[-900:])
ok("restart in time: supervision ... PASS line and no verdict failure",
   bool(m) and m.group(2) == "PASS" and int(m.group(1)) <= 2000 and "heartbeat" not in verdict(out), verdict(out) + " " + str(m))
out = run_selftest(mono_off_ms=5); m = SUP.search(out)
ok("systemd monotonic start timestamp is used when plausible", bool(m) and m.group(2) == "PASS" and 5 <= int(m.group(1)) <= 300, str(m and m.groups()))
v = verdict(run_selftest(slow_wall=True)); m = SUP.search(run_selftest(slow_wall=True))
ok("restart seen 3000 ms after the kill -> FAIL line (restart_ms>2000) and WCOS-SYSTEMD-FAIL heartbeat-restart-slow",
   bool(m) and m.group(2) == "FAIL" and int(m.group(1)) > 2000 and v.startswith("WCOS-SYSTEMD-FAIL") and "heartbeat-restart-slow" in v, v + " " + str(m and m.groups()))
out = run_selftest(slow_wall=True, mono_off_ms=2900); m = SUP.search(out)
ok("slow restart reported by systemd's own timestamp (2900 ms) -> FAIL with that value",
   bool(m) and m.group(2) == "FAIL" and 2900 <= int(m.group(1)) <= 3100 and "heartbeat-restart-slow" in verdict(out), str(m and m.groups()))
out = run_selftest(kill_mode="none"); m = SUP.search(out); v = verdict(out)
ok("no restart -> supervision restart_ms=none FAIL and WCOS-SYSTEMD-FAIL heartbeat-not-restarted",
   bool(m) and m.group(1) == "none" and m.group(2) == "FAIL" and "heartbeat-not-restarted" in v, v + " " + str(m and m.groups()))
st = read(SELF)
ok("poll interval is 0.1 s with a bounded 10 s timeout and a 2000 ms limit",
   "sleep 0.1" in st and "seq 1 100" in st and "LIMIT_MS=2000" in st)
ok("systemd-boot-test.sh expects the supervision PASS line",
   'supervision heartbeat restart_ms=[0-9]+ limit_ms=2000 PASS' in read(os.path.join(IMG, "systemd-boot-test.sh")))
ok("heartbeat restart delay leaves margin under the 2 s limit (RestartSec <= 1)",
   re.search(r"^RestartSec=(\d+)(ms|s)?$", read(os.path.join(G, "wcos-heartbeat.service")), re.M) is not None
   and (lambda g: (int(g[0]) * (1 if g[1] == "ms" else 1000)) <= 1000)(re.search(r"^RestartSec=(\d+)(ms|s)?$", read(os.path.join(G, "wcos-heartbeat.service")), re.M).groups()))

# --- 3. test-only guest-unit injection -----------------------------------------------------
H = os.path.join(G, "wcos-extra-units")
hu = unit(os.path.join(G, "wcos-extra-units.service"))
bi = read(os.path.join(IMG, "build-image.sh"))
rq = read(os.path.join(IMG, "run-uefi-qemu.sh"))
bt = read(os.path.join(IMG, "systemd-boot-test.sh"))
hs = read(H)
ok("helper and unit exist, helper executable", os.path.isfile(H) and os.access(H, os.X_OK))
ok("helper exits 0 when no disk has serial wcosextra", '[ -n "$dev" ] || exit 0' in hs and "wcosextra" in hs)
ok("helper unit is a oneshot ordered before sysinit.target", hu.get("Service", "Type", fallback="") == "oneshot"
   and "sysinit.target" in hu.get("Unit", "Before", fallback="").split())
ok("build-image.sh installs and enables the helper", '"$S/wcos-extra-units"' in bi
   and '"$S/wcos-extra-units.service"' in bi and "wcos-extra-units.service" in re.search(r"systemctl enable ([^\n]+)", bi).group(1))
ok("run-uefi-qemu.sh accepts --extra-units and WCOS_EXTRA_UNITS", "--extra-units" in rq and "WCOS_EXTRA_UNITS" in rq)
ok("extra disk is virtio with serial wcosextra, read-only, built in the run dir",
   "serial=wcosextra" in rq and "readonly=on" in rq and "$RUN/extra-units.img" in rq)
ok("extra disk only attached when requested (EXTRADRIVE empty by default)", 'EXTRADRIVE=""' in rq)
ok("systemd-boot-test.sh passes --extra-units through", "--extra-units" in bt and '"$' + '{EXTRA[@]}"' in bt)
ok("README documents the injection hook", "Test-only guest-unit injection" in read(os.path.join(IMG, "README.md")))


def run_helper(with_disk):
    """Run the helper with stubbed mount/umount/systemctl/chown; guest paths redirected into a temp dir."""
    t = tempfile.mkdtemp()
    try:
        b = os.path.join(t, "bin"); os.makedirs(b)
        sysb = os.path.join(t, "sysblock"); os.makedirs(os.path.join(sysb, "vda"))
        with open(os.path.join(sysb, "vda", "serial"), "w") as fh:
            fh.write("rootdisk\n")
        root = os.path.join(t, "guestroot"); os.makedirs(root)
        log = os.path.join(t, "calls")
        if with_disk:
            srcd = os.path.join(t, "src")
            os.makedirs(os.path.join(srcd, "usr/local/sbin")); os.makedirs(os.path.join(srcd, "etc/systemd/system"))
            with open(os.path.join(srcd, "usr/local/sbin/mytest"), "w") as fh:
                fh.write("#!/bin/sh\necho hi\n")
            os.chmod(os.path.join(srcd, "usr/local/sbin/mytest"), 0o755)
            with open(os.path.join(srcd, "etc/systemd/system/mytest.service"), "w") as fh:
                fh.write("[Service]\nExecStart=/usr/local/sbin/mytest\n")
            disk = os.path.join(t, "extra.img")
            subprocess.run(["truncate", "-s", "8M", disk], check=True)
            subprocess.run(["/sbin/mkfs.ext4", "-q", "-F", "-d", srcd, disk], check=True)
            os.makedirs(os.path.join(sysb, "vdb"))
            with open(os.path.join(sysb, "vdb", "serial"), "w") as fh:
                fh.write("wcosextra\n")
        mount = f'#!/bin/sh\necho "mount $*" >> {log}\nfor a; do last=$a; done\nmkdir -p "$last"\n'
        if with_disk:
            mount += f'/sbin/debugfs -R "rdump / $last" {disk} >/dev/null 2>&1\n'
        mount += "exit 0\n"
        stubs = {"mount": mount,
                 "umount": f'#!/bin/sh\necho "umount $*" >> {log}\nexit 0\n',
                 "systemctl": f'#!/bin/sh\necho "systemctl $*" >> {log}\nexit 0\n',
                 "chown": "#!/bin/sh\nexit 0\n"}
        for n, body in stubs.items():
            p = os.path.join(b, n)
            with open(p, "w") as fh:
                fh.write(body)
            os.chmod(p, 0o755)
        src = read(H).replace("/sys/block", sysb)
        src = src.replace("MNT=/run/wcos-extra", f"MNT={t}/mnt-extra")
        src = src.replace("/run/wcos-extra.list", f"{t}/extra.list")
        src = src.replace('mkdir -p "/$(dirname "$f")"', f'mkdir -p "{root}/$(dirname "$f")"')
        src = src.replace('cp -P "$MNT/$f" "/$f"', f'cp -P "$MNT/$f" "{root}/$f"')
        src = src.replace('chown -h root:root "/$f"', f'chown -h root:root "{root}/$f"')
        hp = os.path.join(t, "helper")
        with open(hp, "w") as fh:
            fh.write(src)
        r = subprocess.run(["sh", hp], env={"PATH": b + ":/usr/bin:/bin:/usr/sbin:/sbin"}, capture_output=True, text=True, timeout=60)
        calls = read(log) if os.path.exists(log) else ""
        files = sorted(os.path.relpath(os.path.join(dp, fn), root) for dp, _, fns in os.walk(root) for fn in fns)
        return r.returncode, r.stdout + r.stderr, calls, files, src
    finally:
        shutil.rmtree(t)


rc, out, calls, files, patched = run_helper(False)
ok("helper without the extra disk: exit 0, no mount, no systemctl, silent",
   rc == 0 and calls == "" and out.strip() == "", f"rc={rc} calls={calls!r} out={out!r}")
ok("helper test redirects guest writes (no writes to the host /)", "/sys/block" not in patched and "guestroot" in patched)

if os.path.exists("/sbin/debugfs") and os.path.exists("/sbin/mkfs.ext4"):
    rc, out, calls, files, patched = run_helper(True)
    files = [f for f in files if not f.startswith("lost+found")]
    ok("helper with the extra disk: copies usr/local/sbin/mytest and the unit",
       "usr/local/sbin/mytest" in files and "etc/systemd/system/mytest.service" in files, f"rc={rc} files={files} out={out!r}")
    ok("helper with the extra disk: daemon-reload, then starts mytest.service",
       "systemctl daemon-reload" in calls and "systemctl start --no-block mytest.service" in calls
       and calls.index("daemon-reload") < calls.index("start --no-block"), calls)
    ok("helper reports WCOS-EXTRA lines", "WCOS-EXTRA:" in out, out)
else:
    print("  skip helper disk test (mkfs.ext4/debugfs missing)")

print(f"test_gate: {P} passed, {F} failed")
sys.exit(1 if F else 0)
