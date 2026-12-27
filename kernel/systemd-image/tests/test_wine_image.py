#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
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
def security_rules_install():
    """Run the real installer into a temporary root, replacing only sudo's ownership changes."""
    from pathlib import Path
    with tempfile.TemporaryDirectory() as td:
        base = Path(td).resolve()
        bindir = base / "bin"
        bindir.mkdir()
        dest = base / "rootfs"
        dest.mkdir()
        sudo = bindir / "sudo"
        sudo.write_text(
            "#!" + sys.executable + "\n"
            "import os, sys\n"
            "args = sys.argv[1:]\n"
            "if not args or args[0] not in ('install', 'rm'):\n"
            "    sys.exit('unexpected command in test sudo')\n"
            "if args[0] == 'install':\n"
            "    cleaned = [args[0]]\n"
            "    i = 1\n"
            "    while i < len(args):\n"
            "        if args[i] in ('-o', '-g'):\n"
            "            i += 2\n"
            "        else:\n"
            "            cleaned.append(args[i]); i += 1\n"
            "    args = cleaned\n"
            "os.execvp(args[0], args)\n",
            encoding="utf-8",
        )
        sudo.chmod(0o755)
        env = dict(os.environ)
        env["PATH"] = str(bindir) + os.pathsep + env.get("PATH", "")
        lib = dest / "usr/lib/wcos/security"
        (lib / "rules").mkdir(parents=True)
        (lib / "rules" / "stale.yar").write_text("stale", encoding="utf-8")
        r = subprocess.run(
            ["bash", os.path.join(ROOT, "kernel", "boot", "install-security.sh"), str(dest)],
            env=env, capture_output=True, text=True, timeout=60, check=False,
        )
        if r.returncode:
            return False, r.stdout + r.stderr
        src = Path(ROOT) / "security/scanner-proto"
        expected = {f.relative_to(src / "rules").as_posix(): f.read_bytes()
                    for f in (src / "rules").rglob("*") if f.is_file()}
        actual = {f.relative_to(lib / "rules").as_posix(): f.read_bytes()
                  for f in (lib / "rules").rglob("*") if f.is_file()}
        modes = all((f.stat().st_mode & 0o777) == 0o644
                    for f in (lib / "rules").rglob("*") if f.is_file())
        good = (
            bool(expected) and actual == expected and modes
            and (lib / "wcos_scan.py").is_file()
            and (lib / "wcos_scan.py").read_bytes() == (src / "wcos_scan.py").read_bytes()
            and 'kernel/boot/install-security.sh" "$DIR"' in bi
        )
        return good, f"expected rules={sorted(expected)}, installed rules={sorted(actual)}"

rules_ok, rules_detail = security_rules_install()
ok("rules installed under /usr/lib/wcos/security/rules (engine default <module dir>/rules/)",
   rules_ok, rules_detail)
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

# --- non-root interactive test account wcos-user (uid/gid 1002) -----------------------------------
all_sy = sy + app
ok("sysusers declares wcos-user uid 1002, home /home/wcos-user, shell /bin/sh",
   re.search(r'^u wcos-user 1002 "WCOS test user" /home/wcos-user /bin/sh$', sy, re.M) is not None)
ok("sysusers adds wcos-user to wcos-users", re.search(r"^m wcos-user wcos-users$", sy, re.M) is not None)
ok("no sysusers line adds wcos-user to sudo or adm", not re.search(r"^m wcos-user (sudo|adm)$", all_sy, re.M))
ok("no sysusers line adds wcos-app to wcos-users", not re.search(r"^m wcos-app wcos-users$", all_sy, re.M))
tf = read(os.path.join(W, "wcos-wine.tmpfiles.conf"))
ok("tmpfiles creates /home/wcos-user 0750 wcos-user", "d /home/wcos-user 0750 wcos-user wcos-user -" in tf)
ok("build verifies wcos-user after systemd-sysusers", 'getent passwd wcos-user' in bi and "WCOS_WINE=1 account check failed" in bi
   and bi.index("systemd-sysusers") < bi.index("account check failed"))

# --- tmpfiles / binfmt ---------------------------------------------------------------------------
tf = read(os.path.join(W, "wcos-wine.tmpfiles.conf"))
ok("tmpfiles: /run/wcos/launcher and /var/lib/wcos-app/.wcos", "d /run/wcos/launcher 0755 root root -" in tf
   and "d /var/lib/wcos-app/.wcos 0700 wcos-app wcos-app -" in tf)
tf_lines = [l.split() for l in tf.splitlines() if l.strip() and not l.startswith("#")]
ok("tmpfiles: d /var/lib/wcos-app/.wcos 0700 wcos-app wcos-app", ["d", "/var/lib/wcos-app/.wcos", "0700", "wcos-app", "wcos-app", "-"] in tf_lines)
ok("tmpfiles: d /var/lib/wcos-app/.wcos/prefix 0700 wcos-app wcos-app", ["d", "/var/lib/wcos-app/.wcos/prefix", "0700", "wcos-app", "wcos-app", "-"] in tf_lines)
ok("prefix dir line comes after its parent .wcos line", [l[1] for l in tf_lines if len(l) > 1 and l[1].startswith("/var/lib/wcos-app/.wcos")][:2]
   == ["/var/lib/wcos-app/.wcos", "/var/lib/wcos-app/.wcos/prefix"])
ok("build does not populate per-user /var/lib/wcos-app/.wcos/prefix at build time", "/var/lib/wcos-app/.wcos/prefix" not in bi)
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
    T = tempfile.mkdtemp(prefix="wcos-wine-img.")
    def dump(path):
        out = os.path.join(T, path.strip("/").replace("/", "_"))
        subprocess.run([dbg, "-R", f"dump {path} {out}", f"{im}?offset={off}"], capture_output=True, text=True)
        return read(out) if os.path.isfile(out) else ""
    def ent(text, name):
        for l in text.splitlines():
            f = l.split(":")
            if f[0] == name:
                return f
        return None
    pw, gr, sh = dump("/etc/passwd"), dump("/etc/group"), dump("/etc/shadow")
    u, g = ent(pw, "wcos-user"), ent(gr, "wcos-user")
    ok("image: wcos-user uid 1002 in /etc/passwd", u is not None and u[2] == "1002", repr(u))
    ok("image: wcos-user gid 1002 (primary group wcos-user)", u is not None and u[3] == "1002" and g is not None and g[2] == "1002")
    ok("image: wcos-user home /home/wcos-user, shell /bin/sh", u is not None and u[5:] == ["/home/wcos-user", "/bin/sh"])
    wu = ent(gr, "wcos-users")
    members = wu[3].split(",") if wu and len(wu) > 3 and wu[3] else []
    ok("image: wcos-users includes wcos-user", "wcos-user" in members, repr(members))
    ok("image: wcos-app not in wcos-users", "wcos-app" not in members and ent(pw, "wcos-app") is not None and ent(pw, "wcos-app")[3] != (wu[2] if wu else ""))
    in_priv = [n for n in ("sudo", "adm") if (ent(gr, n) and "wcos-user" in ent(gr, n)[3].split(","))]
    ok("image: wcos-user not in sudo or adm", not in_priv and u is not None and u[3] not in [ent(gr, n)[2] for n in ("sudo", "adm") if ent(gr, n)], repr(in_priv))
    itf = [l.split() for l in dump("/usr/lib/tmpfiles.d/wcos-wine.conf").splitlines() if l.strip() and not l.startswith("#")]
    ok("image: tmpfiles d /var/lib/wcos-app/.wcos 0700 wcos-app wcos-app", ["d", "/var/lib/wcos-app/.wcos", "0700", "wcos-app", "wcos-app", "-"] in itf, repr(itf))
    ok("image: tmpfiles d /var/lib/wcos-app/.wcos/prefix 0700 wcos-app wcos-app", ["d", "/var/lib/wcos-app/.wcos/prefix", "0700", "wcos-app", "wcos-app", "-"] in itf, repr(itf))
    su = ent(sh, "wcos-user")
    ok("image: wcos-user password locked", su is not None and su[1][:1] in ("!", "*"), repr(su[1] if su else None))
    # Wine PE files must have no debug sections (build-image.sh strips them in the WCOS_WINE=1 build).
    # Fails on a Wine image built before that change; passes once the image is rebuilt.
    for arch, rel, obj in (("x86_64", "/usr/lib/x86_64-linux-gnu/wine/x86_64-windows/kernel32.dll", "x86_64-w64-mingw32-objdump"),
                           ("i386", "/usr/lib/i386-linux-gnu/wine/i386-windows/kernel32.dll", "i686-w64-mingw32-objdump")):
        name = f"image: {arch} kernel32.dll has no .debug_* sections"
        tool = shutil.which(obj)
        out = os.path.join(T, f"kernel32-{arch}.dll")
        subprocess.run([dbg, "-R", f"dump {rel} {out}", f"{im}?offset={off}"], capture_output=True, text=True)
        if not tool:
            ok(name, False, f"missing {obj}")
        elif not os.path.isfile(out) or os.path.getsize(out) == 0:
            ok(name, False, f"could not read {rel} from the image")
        else:
            r = subprocess.run([tool, "-h", out], capture_output=True, text=True)
            dbgsecs = [l.split()[1] for l in r.stdout.splitlines() if len(l.split()) > 1 and l.split()[1].startswith(".debug_")]
            ok(name, r.returncode == 0 and not dbgsecs, f"rc={r.returncode} sections={dbgsecs}" if dbgsecs or r.returncode else "")
    shutil.rmtree(T, ignore_errors=True)
else:
    print("  skip image check (set WCOS_WINE_IMAGE=<built wcos-systemd-wine.img>)")

print(f"test_wine_image: {P} passed, {F} failed")
sys.exit(1 if F else 0)
