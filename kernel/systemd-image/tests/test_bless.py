#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Static checks for A/B boot slots and boot assessment on the systemd image (Phase 1 exit 5):
loader entries, systemd-bless-boot wiring, the boot health check and the rollback test variant.
No QEMU, no root. Prints 'test_bless: N passed, M failed'."""
import configparser, os, re, shutil, subprocess, sys, tempfile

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


bc = unit("wcos-boot-check.service")
ok("boot check: Before=boot-complete.target", "boot-complete.target" in words(bc, "Unit", "Before"))
ok("boot check: RequiredBy=boot-complete.target (failure blocks blessing)",
   "boot-complete.target" in words(bc, "Install", "RequiredBy"))
ok("boot check: Requires and After the firewall unit",
   "wcos-firewall.service" in words(bc, "Unit", "Requires") and "wcos-firewall.service" in words(bc, "Unit", "After"))
ok("boot check: oneshot", bc.get("Service", "Type", fallback="") == "oneshot")
st = unit("wcos-selftest.service")
ok("selftest ordered after boot-complete.target and systemd-bless-boot.service",
   {"boot-complete.target", "systemd-bless-boot.service"} <= set(words(st, "Unit", "After")))
sf = read(os.path.join(G, "wcos-selftest"))
ok("selftest reports boot-assessment (entry, boot-complete, bless status)",
   "boot-assessment entry=" in sf and "systemd-bless-boot status" in sf and "LoaderBootCountPath" in sf)
ok("selftest prints the phase1-slot3 line (firewall, live nft -j rules, wcos.slice, bless, warn)",
   'say "phase1-slot3 firewall=$fwunit rules-nft-j=$fwlive wcos.slice=$slice bless=' in sf
   and "wcos-fw-live" in sf and "WCOS-BOOTCHECK: WARN " in sf)
ok("selftest reboots an incomplete boot only on the rollback-test image", 'wcos.abtest=' in sf and "systemctl reboot" in sf)

bi = read(os.path.join(IMG, "build-image.sh"))
ok("build-image.sh installs wcos-fw-live", '"$S/wcos-fw-live"' in bi)
pk = re.search(r'^PKGS="([^"]+)"', bi, re.M).group(1).split(",")
ok("image package systemd-boot (systemd-bless-boot + generator)", "systemd-boot" in pk)
en = re.search(r"systemctl enable ([^\n]+)", bi).group(1)
ok("boot check enabled", "wcos-boot-check.service" in en)
ok("build-image.sh installs the boot check script and unit", '"$S/wcos-boot-check"' in bi and '"$S/wcos-boot-check.service"' in bi)
ok("loader.conf default matches both slots (wcos-*)", "default wcos-*" in bi)
ok("two counting entries wcos-a+3.conf and wcos-b+3.conf copied to the ESP",
   '"::/loader/entries/wcos-a+3.conf"' in bi and '"::/loader/entries/wcos-b+3.conf"' in bi)
ok("two kernel slot files on the ESP", "::/EFI/wcos/bzImage-wcos-a" in bi and "::/EFI/wcos/bzImage-wcos-b" in bi)
ok("slot A version 2 sorts before slot B version 1", re.search(r"slot = a \]; then ver=2;.* else ver=1;", bi) is not None)
ok("entries share a sort-key", "sort-key wcos" in bi)
ok("AB_TEST builds a separate image (normal image untouched)", 'IMG="$WORK/wcos-systemd-abtest.img"' in bi)
ok("AB_TEST accepts only bootcheck|watchdog", '""|bootcheck|watchdog) ;;' in bi)
ab = read(os.path.join(IMG, "ab-rollback-test.sh"))
ok("rollback test boots the abtest image with reboots kept in one QEMU",
   "QEMU_REBOOT=1" in ab and "wcos-systemd-abtest.img" in ab)
ok("rollback test expects slot A bad and slot B blessed",
   r"wcos-a\+0-3\.conf" in ab and "bless=good" in ab and "entry=wcos-b" in ab)

# boot check script behaviour with a fake systemctl and cmdline
BOOT = os.path.join(G, "wcos-boot-check")


LIVE_OK = '{"nftables": [{"chain": {"family": "inet", "table": "wcos_fw", "name": "input", "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}}]}'


def run_check(cmdline, state, active=True, live="ok", slice_active=True):
    """live: "ok" (input, prio 0, drop), "none" (no table), "accept", "prio10"."""
    t = tempfile.mkdtemp()
    try:
        b = os.path.join(t, "bin"); os.makedirs(b); run = os.path.join(t, "run"); os.makedirs(run)
        with open(os.path.join(b, "systemctl"), "w") as fh:
            fh.write("#!/bin/sh\nfor a; do u=$a; done\ncase \"$u\" in wcos.slice) exit %d;; *) exit %d;; esac\n"
                     % (0 if slice_active else 3, 0 if active else 3))
        os.chmod(os.path.join(b, "systemctl"), 0o755)
        js = {"ok": LIVE_OK, "accept": LIVE_OK.replace('"policy": "drop"', '"policy": "accept"'),
              "prio10": LIVE_OK.replace('"prio": 0', '"prio": 10')}.get(live, "")
        with open(os.path.join(b, "nft"), "w") as fh:
            fh.write("#!/bin/sh\n" + ("echo '%s'\n" % js if live != "none" else "exit 1\n"))
        os.chmod(os.path.join(b, "nft"), 0o755)
        cl = os.path.join(t, "cmdline")
        with open(cl, "w") as fh:
            fh.write(cmdline + "\n")
        if state is not None:
            with open(os.path.join(run, "firewall.state"), "w") as fh:
                fh.write(state + "\n")
        env = {"PATH": b + ":/usr/bin:/bin", "WCOS_CMDLINE_FILE": cl, "WCOS_RUN_DIR": run}
        r = subprocess.run(["sh", BOOT], env=env, capture_output=True, text=True, timeout=20)
        return r.returncode, r.stdout
    finally:
        shutil.rmtree(t)


rc, out = run_check("console=ttyS0 root=x", "policy")
ok("check passes: firewall active with policy and live input/prio 0/drop", rc == 0
   and "WCOS-BOOTCHECK: OK firewall=policy live=ok wcos.slice=active" in out and "WARN" not in out, out)
for st_ in ("fallback", "kept", "last-resort"):
    rc, out = run_check("console=ttyS0", st_)
    ok(f"degraded state {st_} still passes (blessed) with WARN degraded firewall={st_}",
       rc == 0 and f"WCOS-BOOTCHECK: WARN degraded firewall={st_}" in out and "OK firewall=" + st_ in out, out)
rc, out = run_check("console=ttyS0 wcos.abtest=observe", "fallback")
ok("check passes on fallback firewall and with wcos.abtest=observe", rc == 0, out)
rc, out = run_check("console=ttyS0", "policy", live="none")
ok("state=policy but no live table -> FAIL", rc == 1 and "live-no-table" in out, out)
rc, out = run_check("console=ttyS0", "policy", live="accept")
ok("live input chain with policy accept -> FAIL", rc == 1 and "policy-accept" in out, out)
rc, out = run_check("console=ttyS0", "policy", live="prio10")
ok("live input chain with priority 10 -> FAIL", rc == 1 and "prio10" in out, out)
rc, out = run_check("console=ttyS0", "weird")
ok("state outside policy|fallback|kept|last-resort -> FAIL", rc == 1 and "state-weird" in out, out)
rc, out = run_check("console=ttyS0", "policy", slice_active=False)
ok("inactive wcos.slice -> FAIL", rc == 1 and "wcos.slice is not active" in out, out)
rc, out = run_check("console=ttyS0 wcos.abtest=bootcheck", "policy")
ok("wcos.abtest=bootcheck fails the check", rc == 1 and "forced by wcos.abtest=bootcheck" in out, out)
rc, out = run_check("console=ttyS0", "none")
ok("no firewall ruleset fails the check", rc == 1, out)
rc, out = run_check("console=ttyS0", None)
ok("missing firewall state fails the check", rc == 1, out)
rc, out = run_check("console=ttyS0", "policy", active=False)
ok("inactive firewall unit fails the check", rc == 1, out)

# selftest output keeps EFI paths literal: dash's echo turns "\e" into ESC, printf '%s' does not
def say_out(msg, shell="dash"):
    exe = shutil.which(shell)
    if not exe:
        return None
    src = "\n".join(l for l in sf.splitlines() if l.startswith("say() "))
    script = src + '\nsay "$1"\n'
    r = subprocess.run([exe, "-c", script, "sh", msg], capture_output=True, timeout=20)
    return r.stdout

for shell in ("dash", "sh"):
    for msg in (r"boot-assessment entry=wcos-b.conf count-path=\loader\entries\wcos-b+2-1.conf boot-complete=active",
                r"loader-entries=\loader\entries\ %s \n \t \\ -n",
                "-n leading dash"):
        out = say_out(msg, shell)
        if out is None:
            print(f"  skip say() backslash check under {shell} (not installed)"); continue
        ok(f"selftest say() under {shell} prints backslashes literally: {msg[:40]!r}",
           out == b"WCOS-SELFTEST: " + msg.encode() + b"\n" and b"\x1b" not in out, repr(out))

# Phase 4 Exit 5 + DN-0006 (WCOS_DATA=1) rollback invariants:
# Both A/B loader entries share root=PARTUUID=$ROOT_UUID, and wcos-data-mount locates
# /var/wcos-data strictly by fixed DATA_UUID (never by partition number), so slot A <-> B
# rollback never breaks /var/wcos-data.
esp_u = re.search(r'^ESP_UUID="([^"]+)"', bi, re.M)
root_u = re.search(r'^ROOT_UUID="([^"]+)"', bi, re.M)
data_u = re.search(r'^DATA_UUID="([^"]+)"', bi, re.M)
ok("ESP/ROOT/DATA PARTUUIDs are fixed and mutually distinct",
   bool(esp_u and root_u and data_u) and len({esp_u.group(1), root_u.group(1), data_u.group(1)}) == 3)
ok("both A/B slots boot root by PARTUUID (not /dev/vdaN)",
   'root=PARTUUID=$ROOT_UUID' in bi and 'for slot in a b; do' in bi)
dm = read(os.path.join(G, "wcos-data-mount"))
ok("wcos-data-mount locates app-data by fixed DATA_UUID (slot-rollback safe)",
   bool(data_u) and data_u.group(1) in dm and "/dev/disk/by-partuuid/$PARTUUID" in dm)

ok("build-image.sh never hardcodes /dev/vda, /dev/sd*, or /dev/nvme* in root= cmdlines",
   not re.search(r'root=/dev/(?:vd|sd|nvme)', bi))
ok("A/B loader entries point to distinct bzImage-wcos-{a,b} kernels with shared PARTUUID root",
   bool(re.search(r'linux\s+/EFI/wcos/bzImage-wcos-\$slot', bi)) and 'wcos-a+3.conf' in bi and 'wcos-b+3.conf' in bi)

# Token-boundary edge cases for wcos.abtest=bootcheck in wcos-boot-check
for desc, cl, expect_rc in (
    ("wcos.abtest=bootcheck at start of cmdline fails", "wcos.abtest=bootcheck console=ttyS0", 1),
    ("wcos.abtest=bootcheck in middle of cmdline fails", "console=ttyS0 wcos.abtest=bootcheck root=PARTUUID=x", 1),
    ("wcos.abtest=bootcheck2 does not false-trigger", "console=ttyS0 wcos.abtest=bootcheck2", 0),
    ("prefix-attached mywcos.abtest=bootcheck does not false-trigger", "console=ttyS0 mywcos.abtest=bootcheck", 0),
):
    rc_, out_ = run_check(cl, "policy")
    ok(desc, rc_ == expect_rc, out_)

print(f"test_bless: {P} passed, {F} failed")
sys.exit(1 if F else 0)
