#!/usr/bin/env python3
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
ok("selftest reboots an incomplete boot only on the rollback-test image", 'wcos.abtest=' in sf and "systemctl reboot" in sf)

bi = read(os.path.join(IMG, "build-image.sh"))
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


def run_check(cmdline, state, active=True):
    t = tempfile.mkdtemp()
    try:
        b = os.path.join(t, "bin"); os.makedirs(b); run = os.path.join(t, "run"); os.makedirs(run)
        with open(os.path.join(b, "systemctl"), "w") as fh:
            fh.write("#!/bin/sh\nexit %d\n" % (0 if active else 3))
        os.chmod(os.path.join(b, "systemctl"), 0o755)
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
ok("check passes: firewall active with policy", rc == 0 and "WCOS-BOOTCHECK: OK firewall=policy" in out, out)
rc, out = run_check("console=ttyS0 wcos.abtest=observe", "fallback")
ok("check passes on fallback firewall and with wcos.abtest=observe", rc == 0, out)
rc, out = run_check("console=ttyS0 wcos.abtest=bootcheck", "policy")
ok("wcos.abtest=bootcheck fails the check", rc == 1 and "forced by wcos.abtest=bootcheck" in out, out)
rc, out = run_check("console=ttyS0", "none")
ok("no firewall ruleset fails the check", rc == 1, out)
rc, out = run_check("console=ttyS0", None)
ok("missing firewall state fails the check", rc == 1, out)
rc, out = run_check("console=ttyS0", "policy", active=False)
ok("inactive firewall unit fails the check", rc == 1, out)

print(f"test_bless: {P} passed, {F} failed")
sys.exit(1 if F else 0)
