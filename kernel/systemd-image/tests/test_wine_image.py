#!/usr/bin/env python3
"""Static host checks for the WCOS_WINE=1 systemd image variant (build-image.sh + wine/).
No QEMU, no root, no image needed. Prints 'test_wine_image: N passed, M failed'.
Optional: WCOS_WINE_IMAGE=<img> also checks a built image read-only with debugfs (no sudo)."""
import os, re, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
IMG = os.path.dirname(HERE)
W = os.path.join(IMG, "wine")
ROOT = os.path.dirname(os.path.dirname(IMG))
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


bi = read(os.path.join(IMG, "build-image.sh"))

# --- default build unchanged --------------------------------------------------------------
base_pk = re.search(r'^PKGS="([^"]+)"', bi, re.M).group(1).split(",")
ok("base PKGS has no wine/sudo/yara", not any(p.startswith(("wine", "sudo", "python3-yara")) for p in base_pk))
ok("wine packages only added when WCOS_WINE=1", re.search(r'^\[ "\$WCOS_WINE" != 1 \] \|\| PKGS="\$PKGS,\$WINE_PKGS"$', bi, re.M) is not None)
ok("default image path still work/wcos-systemd.img", 'IMG="$WORK/wcos-systemd.img"' in bi)
ok("default ROOT_MB still 1536", "DEF_ROOT_MB=1536" in bi and 'ROOT_MB="${ROOT_MB:-$DEF_ROOT_MB}"' in bi)
ok("default rootfs dir still work/rootfs", 'DIR="$WORK/rootfs"' in bi)
ok("wine variant uses its own rootfs dir and part files",
   'DIR="$WORK/rootfs-wine"' in bi and "esp-wine.part" in bi and "root-wine.part" in bi)
ok("wine variant default output work/wcos-systemd-wine.img", 'IMG="$WORK/wcos-systemd-wine.img"' in bi)
ok("wine variant keeps one .prev", 'mv -f "$IMG" "$IMG.prev"' in bi)
ok("wine variant is amd64+i386", 'ARCHS="amd64,i386"' in bi and '--architectures=$ARCHS' in bi)

# --- packages ------------------------------------------------------------------------------
wp = re.search(r'^WINE_PKGS="([^"]+)"', bi, re.M).group(1).split(",")
br = read(os.path.join(ROOT, "kernel", "boot", "build-rootfs.sh"))
rp = re.search(r'^PKGS="([^"]+)"', br, re.M).group(1).split(",")
ok("Wine packages match rootfs-wine (wine, wine64, wine32:i386)", all(p in wp and p in rp for p in ("wine", "wine64", "wine32:i386")))
ok("sudo and python3-yara in WINE_PKGS", "sudo" in wp and "python3-yara" in wp)
ok("python3, python3-dbus-next, nftables, systemd in base PKGS", all(p in base_pk for p in ("python3", "python3-dbus-next", "nftables", "systemd")))

# --- yara must be importable (Security: build fails, no quiet SHA-only fallback) ------------
ok("build fails when 'import yara' fails in the chroot",
   re.search(r"sudo chroot \"\$DIR\" python3 -c 'import yara' \|\| \{[^}]*exit 1; \}", bi) is not None)
isec = read(os.path.join(ROOT, "kernel", "boot", "install-security.sh"))
ok("rules installed under /usr/lib/wcos/security/rules (engine default <module dir>/rules/)",
   'L="$D/usr/lib/wcos/security"' in isec and '"$L/$f"' in isec and "find rules -type f" in isec)
ok("security/scanner-proto/rules/wcos-test.yar exists", os.path.isfile(os.path.join(ROOT, "security", "scanner-proto", "rules", "wcos-test.yar")))
ws = read(os.path.join(ROOT, "security", "scanner-proto", "wcos_scan.py"))
ok("engine default rules path is <module dir>/rules/wcos-test.yar", 'os.path.join(HERE, "rules", "wcos-test.yar")' in ws)

# --- launcher install paths match Compat's code ---------------------------------------------
helper = read(os.path.join(ROOT, "compat", "launcher", "wcos-run-helper"))
run = read(os.path.join(ROOT, "compat", "launcher", "wcos-run"))
d = dict(re.findall(r'^\s+"(gate|scan_step|wine|wineserver|wcos_fw)":\s*"([^"]+)"', helper, re.M))
ok("helper default gate path /usr/libexec/wcos/wcos-gate", d.get("gate") == "/usr/libexec/wcos/wcos-gate")
ok("helper default scan_step path /usr/libexec/wcos/wcos-scan-step", d.get("scan_step") == "/usr/libexec/wcos/wcos-scan-step")
ok("helper default wine /usr/bin/wine", d.get("wine") == "/usr/bin/wine")
ok("wcos-run calls /usr/libexec/wcos/wcos-run-helper via /usr/bin/sudo",
   'HELPER = "/usr/libexec/wcos/wcos-run-helper"' in run and 'SUDO = "/usr/bin/sudo"' in run)
ok("build installs wcos-run to /usr/bin/wcos-run 0755", '-m 0755 "$L/wcos-run" "$DIR/usr/bin/wcos-run"' in bi)
ok("build installs helper, gate, scan step to /usr/libexec/wcos/ 0755",
   '-m 0755 "$L/wcos-run-helper" "$L/wcos-gate" "$L/wcos-scan-step" "$DIR/usr/libexec/wcos/"' in bi)
ok("build installs launcher.conf 0644", '-m 0644 "$WD/launcher.conf" "$DIR/etc/wcos/launcher.conf"' in bi)
ok("build installs 7zr.exe to /opt/wcos/apps/7zr.exe with a sha check", '"$DIR/opt/wcos/apps/7zr.exe"' in bi and "SHA7" in bi)
ok("7zr sha comes from compat/apps/corpus.toml id 7zip-7zr-26.06", "7zip-7zr-26.06" in bi and "corpus.toml" in bi)
conf = read(os.path.join(W, "launcher.conf"))
ok("launcher.conf only sets run_as = wcos-app", [l for l in conf.splitlines() if l and not l.startswith("#")] == ['run_as = "wcos-app"'])

# --- sudoers ----------------------------------------------------------------------------------
su = read(os.path.join(W, "wcos-launcher.sudoers"))
rules = [l for l in su.splitlines() if l.strip() and not l.startswith("#")]
ok("sudoers rule text is LAUNCHER.md section 6", rules == [
    "Cmnd_Alias WCOS_RUN = /usr/libexec/wcos/wcos-run-helper",
    'Defaults!WCOS_RUN  env_reset, !setenv, !use_pty, !requiretty, secure_path="/usr/bin:/bin"',
    "%wcos-users ALL = (root) NOPASSWD: WCOS_RUN"], repr(rules))
lm = read(os.path.join(ROOT, "docs", "compat", "LAUNCHER.md"))
ok("every sudoers line appears verbatim in LAUNCHER.md", all(r in lm for r in rules))
ok("sudoers installed 0440 to /etc/sudoers.d/wcos-launcher", '-m 0440 "$WD/wcos-launcher.sudoers" "$DIR/etc/sudoers.d/wcos-launcher"' in bi)
ok("build checks guest Defaults env_reset and visudo -c", "env_reset' \"$DIR/etc/sudoers\"" in bi and 'chroot "$DIR" visudo -c' in bi)
vis = shutil.which("visudo") or ("/usr/sbin/visudo" if os.access("/usr/sbin/visudo", os.X_OK) else None)
if vis:
    r = subprocess.run([vis, "-cf", os.path.join(W, "wcos-launcher.sudoers")], capture_output=True, text=True)
    ok("visudo -cf wine/wcos-launcher.sudoers", r.returncode == 0, (r.stdout + r.stderr).strip())
else:
    print("  skip visudo -cf (no visudo on this host)")
sy = read(os.path.join(W, "wcos-users.sysusers.conf"))
ok("sysusers creates group wcos-users", re.search(r"^g wcos-users -$", sy, re.M) is not None)
app = read(os.path.join(IMG, "guest", "wcos-app.sysusers.conf"))
ok("app account wcos-app uid 1001 is not added to wcos-users", "u wcos-app 1001:1001" in app and not re.search(r"^m wcos-app", sy + app, re.M))

# --- tmpfiles / binfmt ---------------------------------------------------------------------------
tf = read(os.path.join(W, "wcos-wine.tmpfiles.conf"))
ok("tmpfiles: /run/wcos/launcher and /var/lib/wcos-app/.wcos", "d /run/wcos/launcher 0755 root root -" in tf
   and "d /var/lib/wcos-app/.wcos 0700 wcos-app wcos-app -" in tf)
ok("helper prefix is <home>/.wcos/prefix", 'os.path.join(pw.pw_dir, ".wcos", "prefix")' in helper)
bf = [l for l in read(os.path.join(W, "wcos-wine.binfmt.conf")).splitlines() if l and not l.startswith("#")]
ok("binfmt: only the LAUNCHER.md section 7 wcos-wine entry", bf == [":wcos-wine:M::MZ::/usr/bin/wcos-run:F"] and bf[0] in lm)

# --- refusals run before any sudo ------------------------------------------------------------------
env = dict(os.environ, PATH="/usr/bin:/bin")
def runb(extra):
    e = dict(env, **extra)
    return subprocess.run(["bash", os.path.join(IMG, "build-image.sh")], env=e, capture_output=True, text=True, timeout=30)
r = runb({"WCOS_WINE": "1", "AB_TEST": "bootcheck"})
ok("WCOS_WINE=1 + AB_TEST refused", r.returncode != 0 and "cannot be combined" in r.stdout, r.stdout[-200:])
r = runb({"WCOS_WINE": "1", "IMG_OUT": os.path.join(tempfile.gettempdir(), "x", "wcos-systemd.img")})
ok("WCOS_WINE=1 refuses to write a wcos-systemd.img", r.returncode != 0 and "refusing" in r.stdout, r.stdout[-200:])
r = runb({"WCOS_WINE": "yes"})
ok("WCOS_WINE must be 0 or 1", r.returncode != 0 and "must be 0 or 1" in r.stdout, r.stdout[-200:])
ok("refusals and host checks come before the first sudo",
   bi.index("cannot be combined") < bi.index("sudo rm -rf") and bi.index("visudo -cf") < bi.index("sudo mmdebstrap")
   and bi.index("< 30 GB") < bi.index("sudo mmdebstrap"))

# --- optional: read-only debugfs check of a built image ---------------------------------------------
im = os.environ.get("WCOS_WINE_IMAGE")
dbg = shutil.which("debugfs") or "/sbin/debugfs"
if im and os.path.isfile(im) and os.access(dbg, os.X_OK):
    off = (1 + 128) * 1024 * 1024
    def dfs(cmd):
        return subprocess.run([dbg, "-R", cmd, f"{im}?offset={off}"], capture_output=True, text=True).stdout
    ok("image: /etc/sudoers.d/wcos-launcher mode 0440", re.search(r"Mode:\s+0440", dfs("stat /etc/sudoers.d/wcos-launcher")) is not None)
    ok("image: /usr/bin/wcos-run present", "Mode:" in dfs("stat /usr/bin/wcos-run"))
    ok("image: /usr/lib/wine/wine present", "Mode:" in dfs("stat /usr/lib/wine/wine"))
else:
    print("  skip image check (set WCOS_WINE_IMAGE=<built wcos-systemd-wine.img>)")

print(f"test_wine_image: {P} passed, {F} failed")
sys.exit(1 if F else 0)
