#!/usr/bin/env python3
"""Offline checks for compat/apps/corpus.toml and the guest test scripts (no network, no QEMU).

- every app pins an https URL on an allow-listed official host, a 64-hex SHA-256, a unique id and
  a unique .exe file name; archives also pin member + member_sha256
- no Microsoft download hosts (docs/CLEAN_ROOM_AND_IP_GUIDELINES.md)
- at least 10 apps; status is "not-run" or starts with "passes-in-guest"/"fails-in-guest"
- fetch-apps.sh parses with bash -n; the guest scripts parse with dash -n (the guest's /bin/sh)
- every corpus app's file is used by kernel/boot/guest/wcos-wine-tests.sh
Run: python3 compat/apps/tests/test_corpus.py
"""
import pathlib, re, shutil, subprocess, sys, tomllib
from urllib.parse import urlparse

ROOT = pathlib.Path(__file__).resolve().parents[3]
CORPUS = ROOT / "compat/apps/corpus.toml"
GUEST = ROOT / "kernel/boot/guest/wcos-wine-tests.sh"
OFFICIAL_HOSTS = {"github.com", "the.earth.li", "curl.se", "www.sqlite.org", "www.nasm.us"}
OFFICIAL_GITHUB_ORGS = {"ip7z", "jqlang", "BurntSushi"}
BANNED = re.compile(r"(microsoft|windowsupdate|msdn|visualstudio|live)\.(com|net)", re.I)
HEX64 = re.compile(r"^[0-9a-f]{64}$")
fails = 0

def ok(cond, msg):
    global fails
    print(("  ok   " if cond else "  FAIL ") + msg)
    fails += not cond

c = tomllib.loads(CORPUS.read_text())
apps = c["app"]
ok(len(apps) >= 10, f"corpus has >= 10 apps ({len(apps)})")
ok(len({a["id"] for a in apps}) == len(apps), "app ids unique")
ok(len({a["file"].lower() for a in apps}) == len(apps), "app file names unique (case-insensitive)")
guest = GUEST.read_text()
for a in apps:
    u = urlparse(a["url"])
    good_host = u.scheme == "https" and u.hostname in OFFICIAL_HOSTS
    if u.hostname == "github.com":
        good_host = good_host and u.path.split("/")[1] in OFFICIAL_GITHUB_ORGS
    ok(good_host, f"{a['id']}: https on an official host ({u.hostname})")
    ok(not BANNED.search(a["url"]), f"{a['id']}: not a Microsoft host")
    ok(bool(HEX64.match(a["sha256"])), f"{a['id']}: sha256 pinned")
    ok(a["file"].endswith(".exe"), f"{a['id']}: runnable file is .exe ({a['file']})")
    for k in ("name", "version", "license", "kind", "arch", "guest_check", "status"):
        ok(bool(a.get(k)), f"{a['id']}: has {k}")
    if "archive" in a:
        ok(a["archive"] in ("zip", "7z"), f"{a['id']}: archive type known")
        ok(bool(a.get("member")) and bool(HEX64.match(a.get("member_sha256", ""))), f"{a['id']}: member + member_sha256 pinned")
    ok(re.match(r"^(not-run|passes-in-guest|fails-in-guest)", a["status"]) is not None, f"{a['id']}: status vocabulary")
    ok(a["file"] in guest, f"{a['id']}: {a['file']} exercised by wcos-wine-tests.sh")
for t in c.get("tool", []):
    ok(bool(HEX64.match(t["sha256"])) and urlparse(t["url"]).scheme == "https", f"tool {t['id']}: pinned")
for h in c.get("helper", []):
    ok((ROOT / h["source"]).is_file(), f"helper {h['id']}: source exists")

ok(subprocess.run(["bash", "-n", str(ROOT / "compat/apps/fetch-apps.sh")]).returncode == 0, "fetch-apps.sh: bash -n")
sh = shutil.which("dash") or "sh"
for g in sorted((ROOT / "kernel/boot/guest").glob("*")):
    if g.is_file():
        ok(subprocess.run([sh, "-n", str(g)]).returncode == 0, f"{g.name}: {pathlib.Path(sh).name} -n")
print(f"test_corpus: {'OK' if not fails else str(fails) + ' failed'}")
sys.exit(1 if fails else 0)
