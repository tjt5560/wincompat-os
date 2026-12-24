#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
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
OFFICIAL_HOSTS = {"github.com", "the.earth.li", "curl.se", "www.sqlite.org", "www.nasm.us", "winscp.net", "www.sumatrapdfreader.org", "www.python.org"}
OFFICIAL_GITHUB_ORGS = {"ip7z", "jqlang", "BurntSushi", "notepad-plus-plus", "FiloSottile", "keepassxreboot", "windirstat", "peazip", "syncthing", "sqlitebrowser", "jurplel", "xiph"}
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

# Whole-folder apps ([[bundle]]): pins, committed per-file manifests, and an end-to-end run of
# fetch-apps.sh into a scratch dir (WCOS_APPS_DIR / WCOS_APPS_CACHE) when the pinned archives are
# already cached there or in kernel/boot/work/app-cache (read only). Never writes kernel/boot/work.
import hashlib, os, tempfile
bundles = c.get("bundle", [])
# A passes-in-guest status must name the rootfs it passed on and the guest log that shows it
# (coordinator rule, 2026-12-15): guest_rootfs_sha256 + guest_log next to the status.
for e in c.get("app", []) + bundles:
    if e["status"].startswith("passes-in-guest"):
        ok(bool(HEX64.match(e.get("guest_rootfs_sha256", ""))), f"{e['id']}: passes-in-guest names guest_rootfs_sha256")
        ok(str(e.get("guest_log", "")).startswith(("testing/evidence/", "testing/results/")), f"{e['id']}: passes-in-guest names guest_log")
        rec = ROOT / e.get("guest_record", "missing")
        ok(rec.is_file(), f"{e['id']}: passes-in-guest names a tracked guest_record")
        if rec.is_file():
            m = re.search(r": ([a-z0-9, -]+) PASS\)$", e["status"])
            for chk in (m.group(1).split(", ") if m else []):
                ok(f"CHECK {chk} PASS" in rec.read_text(), f"{e['id']}: guest_record has CHECK {chk} PASS")
ok(len(bundles) >= 1, f"corpus has whole-folder bundles ({len(bundles)})")
ok(len({b["install_dir"] for b in bundles}) == len(bundles), "bundle install_dir unique")
for b in bundles:
    u = urlparse(b["url"])
    good = u.scheme == "https" and u.hostname in OFFICIAL_HOSTS and (u.hostname != "github.com" or u.path.split("/")[1] in OFFICIAL_GITHUB_ORGS)
    ok(good, f"{b['id']}: https on an official host ({u.hostname})")
    ok(not BANNED.search(b["url"]), f"{b['id']}: not a Microsoft host")
    ok(bool(HEX64.match(b["sha256"])) and bool(HEX64.match(b.get("exe_sha256", ""))), f"{b['id']}: archive + exe sha256 pinned")
    for k in ("name", "version", "license", "install_dir", "install_layout", "exe", "files_manifest", "status"):
        ok(bool(b.get(k)), f"{b['id']}: has {k}")
    m = ROOT / b.get("files_manifest", "missing")
    ok(m.is_file(), f"{b['id']}: files_manifest exists")
    if m.is_file():
        lines = m.read_text().splitlines()
        ok(len(lines) == b.get("files"), f"{b['id']}: manifest lists {len(lines)} files (corpus says {b.get('files')})")
        ok(all(HEX64.match(l[:64]) and l[64:66] == "  " and ".." not in pathlib.PurePosixPath(l[66:]).parts and not l[66:].startswith("/") for l in lines), f"{b['id']}: manifest lines well formed")
        exe = [l for l in lines if l[66:] == b["exe"]]
        ok(bool(exe) and exe[0][:64] == b["exe_sha256"], f"{b['id']}: manifest agrees with exe_sha256")
        plugs = [l for l in lines if l[66:].startswith("plugins/") and l[66:].endswith(".dll")]
        ok(len(plugs) == b.get("plugins"), f"{b['id']}: {len(plugs)} plugin DLLs (corpus says {b.get('plugins')})")
    rem = b.get("install_remove", [])
    if b["id"].startswith("notepadpp-"):
        ok(rem == ["doLocalConf.xml"], f"{b['id']}: install_remove drops doLocalConf.xml (read-only install, settings go to %APPDATA%)")
    else:
        ok(rem == [], f"{b['id']}: no install_remove entries")
    if m.is_file():
        ok(all(any(l[66:] == r for l in lines) for r in rem), f"{b['id']}: install_remove entries are in the manifest")
    if not b["guest_check"].startswith("none"):
        ok(b["install_dir"] in guest, f"{b['id']}: install_dir used by wcos-wine-tests.sh")

scratch = pathlib.Path(os.environ.get("WCOS_CORPUS_TEST_SCRATCH", "/tmp/wcos-corpus-scratch"))
repo_cache = ROOT / "kernel/boot/work/app-cache"
caches = [d for d in (scratch / "app-cache", repo_cache) if d.is_dir()]
def cached(name):
    return any((d / name).is_file() for d in caches)
need = [a["url"].rsplit("/", 1)[1] for a in apps] + [b["url"].rsplit("/", 1)[1] for b in bundles]
if caches and all(cached(n) for n in need) and not os.environ.get("WCOS_CORPUS_TEST_OFFLINE_SKIP"):
    with tempfile.TemporaryDirectory(prefix="wcos-corpus-") as td:
        cache = pathlib.Path(td) / "cache"
        shutil.copytree(caches[0], cache, ignore=shutil.ignore_patterns("*.part"))
        if len(caches) > 1:  # fill gaps from the other cache, read-only on the source
            for f in caches[1].iterdir():
                if f.is_file() and not (cache / f.name).exists():
                    shutil.copy2(f, cache / f.name)
        env = dict(os.environ, WCOS_APPS_DIR=str(pathlib.Path(td) / "apps"), WCOS_APPS_CACHE=str(cache))
        r = subprocess.run(["bash", str(ROOT / "compat/apps/fetch-apps.sh")], env=env, capture_output=True, text=True)
        ok(r.returncode == 0 and "BAD" not in r.stdout, "fetch-apps.sh verifies all pins from the cache (scratch dirs)")
        for b in bundles:
            d = cache / "appdirs" / b["install_dir"]
            ok(d.is_dir() and (d / b["exe"]).is_file(), f"{b['id']}: whole folder extracted to appdirs/{b['install_dir']}")
            ok(not any((d / r).exists() for r in b.get("install_remove", [])), f"{b['id']}: install_remove files are gone from the installed copy")
        if bundles:
            b = bundles[0]
            victim = cache / "appdirs" / (b["install_dir"] + ".tamper")
            import zipfile
            zipfile.ZipFile(cache / b["url"].rsplit("/", 1)[1]).extractall(victim)
            (victim / b["exe"]).write_bytes((victim / b["exe"]).read_bytes() + b"\0")
            man = (ROOT / b["files_manifest"]).read_text()
            files = sorted((q for q in victim.rglob("*") if q.is_file()), key=lambda q: q.relative_to(victim).as_posix().encode())
            got = "".join(f"{hashlib.sha256(q.read_bytes()).hexdigest()}  {q.relative_to(victim).as_posix()}\n" for q in files)
            ok(got != man, f"{b['id']}: tampered {b['exe']} changes the folder manifest")
else:
    print("  skip fetch-apps.sh end-to-end check (pinned downloads not cached)")


# winscp-close contract: it passes only when the process is gone (exit-path recorded), never on a kill, and
# keeps its self-diagnosing evidence (window list, screenshots) for the failure case.
ok("exit-path=$EXITP" in guest and "exit-path=none" in guest, "winscp-close detail line records exit-path=<...|none>")
for _ep in ("dialog-close", "dialog-then-wm_close", "wm_close", "dialog-ok", "dialog-ok-then-wm_close", "wm_close-then-dialog-ok"):
    ok(f"EXITP={_ep}" in guest or f"PRE={_ep}" in guest, f"winscp-close can end with exit-path={_ep}")
ok("winscp-close.png" in guest and "--dump-all" in guest and "--dialog close" in guest and "--dialog ok" in guest, "winscp-close keeps the post-close screenshot, the window list and the dialog steps")
_blk = guest[guest.index("# --- 9. WinSCP GUI"):guest.index("\nsummary\n")]
_pass_lines = [l for l in _blk.splitlines() if "check winscp-close 0" in l]
_gate = _blk[:_blk.index("check winscp-close 0")]
ok(len(_pass_lines) == 1 and "$EXITP" in _pass_lines[0] and "kill $WPID" not in _gate and "wineserver -k" not in _gate, "winscp-close: the only PASS call is the process-gone path (no kill before the verdict)")
ok("wsc_wait" in _blk and "wsc_alive" in _blk, "winscp-close: waits on the WinSCP process itself")
# order: the Login dialog is closed before the main window gets WM_CLOSE, which waits for the window to be enabled and is re-sent once
ok(_blk.index("--dialog close --dialog-wait") < _blk.index("--wait-enabled 8 --close --close-retry") < _blk.index("--dialog ok"), "winscp-close order: Login dialog, then main-window WM_CLOSE (enabled-wait + one retry), then IDOK as the last resort")
ok(_blk.index("exit-path=$EXITP") > 0 and "wsc_digest" in _blk and "wsc_show" in _blk and "cut -c1-300" in _blk, "winscp-close: the detail line puts exit-path and steps first and caps the window list (WinSCP pid, noise classes dropped)")
ok("$(date +%s) - S )) -lt 60" in _blk, "winscp-close: the last-resort step only runs with time left (bounded total)")
_wt = (ROOT / "compat/apps/helpers/wcos-wintext.c").read_text()
ok('L"--dump-all"' in _wt and 'L"--dialog"' in _wt, "wcos-wintext supports --dump-all and --dialog close|ok")
ok(all(f'L"{o}"' in _wt for o in ("--dialog-wait", "--wait-enabled", "--close-retry")), "wcos-wintext supports --dialog-wait, --wait-enabled and --close-retry")
ok("g_main_pid" in _wt and "pid != g_main_pid" in _wt, "wcos-wintext --dialog only acts on a window of the main window's process")

# SumatraPDF contract (section 10): one check, passes only when the title matched AND the process is gone (never on a kill),
# settings go to a writable -appdata dir with update checks off, and the test PDF is generated at test time (no committed or
# third-party document). The generator is run here under dash and its xref table is validated byte for byte.
_sm = [a for a in apps if a["id"].startswith("sumatrapdf-")]
ok(len(_sm) == 1 and _sm[0]["file"] == "SumatraPDF.exe" and _sm[0].get("archive") == "zip" and _sm[0]["kind"] == "gui", "SumatraPDF is pinned once as a zip with its exe member (gui)")
ok(len(_sm) == 1 and _sm[0]["url"].startswith("https://www.sumatrapdfreader.org/dl/rel/") and _sm[0]["version"] in _sm[0]["url"], "SumatraPDF url is the official download link for the pinned version")
_sb = guest[guest.index("# --- 10. SumatraPDF"):guest.index("\nsummary\n")]
_sg = _sb[:_sb.index("check sumatrapdf-open-close 0")]
ok(_sb.count("check sumatrapdf-open-close 0") == 1 and "SGONE" in _sb[_sb.index("if [ $(( rc + tt + SGONE ))"):_sb.index("check sumatrapdf-open-close 0")], "sumatrapdf-open-close: the only PASS call is gated on rc + title + process-gone")
ok("kill $SPID" not in _sg and "wineserver -k" not in _sg and "pkill" not in _sg, "sumatrapdf-open-close: nothing is killed before the verdict")
ok("SumatraPDF process exited without a kill" in _sb and "smp_wait" in _sb and "smp_alive" in _sb, "sumatrapdf-open-close: waits on the SumatraPDF process itself")
ok("-appdata 'Z:\\tmp\\sumatra\\appdata'" in _sb and "CheckForUpdates = false" in _sb, "sumatrapdf-open-close: settings in a writable -appdata dir, update check off")
ok("--close --close-retry" in _sb and "--wait-enabled" in _sb and "sumatrapdf.png" in _sb, "sumatrapdf-open-close: WM_CLOSE with enabled-wait and one retry, screenshot kept")
ok("SKIP" in _sb or "skip sumatrapdf-open-close" in _sb, "sumatrapdf-open-close: SKIP (not counted) when the exe is not in the rootfs")
ok("24 passed, 0 failed" in guest, "guest header documents the expected summary 24/0 with SumatraPDF")
ok(not list(ROOT.glob("compat/apps/**/*.pdf")) and not list(ROOT.glob("kernel/boot/guest/*.pdf")), "no PDF file is committed under compat/apps or kernel/boot/guest")
import tempfile as _tf
_m = re.search(r"^    mkpdf\(\) \{\n.*?^    \}\n", guest, re.S | re.M)
ok(_m is not None, "guest script defines mkpdf()")
if _m:
    with _tf.TemporaryDirectory() as _d:
        _out = pathlib.Path(_d) / "t.pdf"
        subprocess.run([sh, "-c", _m.group(0) + 'mkpdf "$1"', "sh", str(_out)], check=True)
        _b = _out.read_bytes()
        _x = re.search(rb"startxref\n(\d+)\n%%EOF\n$", _b)
        ok(_b.startswith(b"%PDF-1.4\n") and _x is not None and _b[int(_x.group(1)):].startswith(b"xref\n0 6\n"), "mkpdf: header, startxref points at the xref table")
        _offs = [int(o) for o in re.findall(rb"(\d{10}) 00000 n \n", _b)]
        ok(len(_offs) == 5 and all(_b[o:].startswith(f"{i + 1} 0 obj\n".encode()) for i, o in enumerate(_offs)), "mkpdf: all 5 xref offsets point at their objects")
        _ln = re.search(rb"/Length (\d+) >>\nstream\n(.*?)\nendstream", _b, re.S)
        ok(_ln is not None and int(_ln.group(1)) == len(_ln.group(2)) and b"WCOS PDF test page" in _ln.group(2), "mkpdf: stream /Length is exact and the text is WCOS's own")
        _pi = shutil.which("pdfinfo")
        if _pi:
            _r = subprocess.run([_pi, str(_out)], capture_output=True, text=True)
            ok(_r.returncode == 0 and "Pages:           1" in _r.stdout and not _r.stderr.strip(), "mkpdf: poppler pdfinfo reads 1 page with no warnings")
        else:
            print("  skip pdfinfo check (poppler not installed)")

# Guest summary contract: the skip count, if any, comes after "N passed, M failed".
ok("summary $P passed, $F failed${FAILED:+ (failed:$FAILED)}$SKS" in guest, "guest summary keeps '<n> passed, <m> failed' before the skip count")
ok("SKIP" in guest and "notepadpp-x64" in guest, "guest script has Notepad++ checks with SKIP when the app folder is absent")
ok("SKIP" in guest and "notepadpp-x86" in guest and "notepadpp-x86-save-as" in guest, "guest script has 32-bit Notepad++ checks with SKIP when the app folder is absent")

# keepassxc contract: CLI round-trip, GUI window, clean close (no kill before verdict), and clean skip when absent.
_kblk = guest[guest.index("# --- 11. KeePassXC"):guest.index("\nsummary\n")]
for _cname in ("keepassxc-cli-roundtrip", "keepassxc-window", "keepassxc-close"):
    ok(f"check {_cname} 0" in _kblk and f"skip {_cname}" in _kblk, f"{_cname}: has PASS and SKIP paths in wcos-wine-tests.sh")
_kgate = _kblk[:_kblk.index("check keepassxc-close 0")]
ok('kill "$KPID"' not in _kgate and "wineserver -k" not in _kgate, "keepassxc-close: no kill before the PASS verdict")

# windirstat contract: GUI scan + clean close (no kill before verdict), and clean skip when absent.
_wblk = guest[guest.index("# --- 12. WinDirStat"):guest.index("\nsummary\n")]
for _cname in ("windirstat-scan", "windirstat-close"):
    ok(f"check {_cname} 0" in _wblk and f"skip {_cname}" in _wblk, f"{_cname}: has PASS and SKIP paths in wcos-wine-tests.sh")
_wgate = _wblk[:_wblk.index("check windirstat-close 0")]
ok('kill "$WDSPID"' not in _wgate and "wineserver -k" not in _wgate, "windirstat-close: no kill before the PASS verdict")


# peazip contract: bundled 7z round-trip, LCL GUI window, clean close (no kill before verdict), and clean skip when absent.
_pblk = guest[guest.index("# --- 13. PeaZip"):guest.index("\nsummary\n")]
for _cname in ("peazip-archive-roundtrip", "peazip-window", "peazip-close"):
    ok(f"check {_cname} 0" in _pblk and f"skip {_cname}" in _pblk, f"{_cname}: has PASS and SKIP paths in wcos-wine-tests.sh")
_pgate = _pblk[:_pblk.index("check peazip-close 0")]
ok('kill "$PZPID"' not in _pgate and "wineserver -k" not in _pgate, "peazip-close: no kill before the PASS verdict")

# syncthing contract: offline --version + generate + device-id readback, and clean skip when absent.
_sblk = guest[guest.index("# --- 14. Syncthing"):guest.index("\nsummary\n")]
ok("check syncthing-generate-device-id 0" in _sblk and "skip syncthing-generate-device-id" in _sblk, "syncthing-generate-device-id: has PASS and SKIP paths in wcos-wine-tests.sh")
ok("--version" in _sblk and "generate --home" in _sblk and "device-id --home" in _sblk, "syncthing-generate-device-id: exercises --version, generate, and device-id offline")

# cpython contract: offline --version + ctypes + sqlite3 + zipfile/json + OpenSSL round-trip, and clean skip when absent.
_pyblk = guest[guest.index("# --- 15. CPython"):guest.index("\nsummary\n")]
ok("check cpython-stdlib-ctypes-roundtrip 0" in _pyblk and "skip cpython-stdlib-ctypes-roundtrip" in _pyblk, "cpython-stdlib-ctypes-roundtrip: has PASS and SKIP paths in wcos-wine-tests.sh")
ok("--version" in _pyblk and "GetCurrentProcessId" in _pyblk and "sqlite3.connect" in _pyblk and "ssl.OPENSSL_VERSION" in _pyblk, "cpython-stdlib-ctypes-roundtrip: exercises --version, ctypes kernel32, sqlite3, and OpenSSL offline")

# sqlitebrowser-x86 contract: 32-bit Qt5 GUI window, clean close (no kill before verdict), and clean skip when absent.
_db4sblk = guest[guest.index("# --- 16. DB Browser for SQLite"):guest.index("# --- 17. qView")]
for _cname in ("sqlitebrowser-x86-window", "sqlitebrowser-x86-close"):
    ok(f"check {_cname} 0" in _db4sblk and f"skip {_cname}" in _db4sblk, f"{_cname}: has PASS and SKIP paths in wcos-wine-tests.sh")
_db4sgate = _db4sblk[:_db4sblk.index("check sqlitebrowser-x86-close 0")]
ok('kill "$DB4SPID"' not in _db4sgate and "wineserver -k" not in _db4sgate, "sqlitebrowser-x86-close: no kill before the PASS verdict")

# qview-x64 contract: 64-bit Qt 6.8 GUI window, clean close (no kill before verdict), and clean skip when absent.
_qvblk = guest[guest.index("# --- 17. qView"):guest.index("# --- 14. Syncthing")]
for _cname in ("qview-x64-window", "qview-x64-close"):
    ok(f"check {_cname} 0" in _qvblk and f"skip {_cname}" in _qvblk, f"{_cname}: has PASS and SKIP paths in wcos-wine-tests.sh")
_qvgate = _qvblk[:_qvblk.index("check qview-x64-close 0")]
ok('kill "$QVPID"' not in _qvgate and "wineserver -k" not in _qvgate, "qview-x64-close: no kill before the PASS verdict")

# flac-x64 contract: 64-bit audio codec lossless round-trip + metaflac and clean skip when absent.
_flblk = guest[guest.index("# --- 18. FLAC"):]
ok("check flac-x64-roundtrip 0" in _flblk and "skip flac-x64-roundtrip" in _flblk, "flac-x64-roundtrip: has PASS and SKIP paths in wcos-wine-tests.sh")

# Explicit checks=[...] contract: every [[app]] and [[bundle]] declares its exact WCOS-WINE check names
# so trend_report.py --phase2-check never has to guess check names from prose.
_emitted_checks = set(re.findall(r"(?m)^\s*(?:check|skip)\s+([a-z0-9][a-z0-9-]+)\b", guest))
_claimed_checks = {}
for _entry in apps + c.get("bundle", []):
    _cks = _entry.get("checks")
    ok(isinstance(_cks, list) and len(_cks) >= 1 and all(isinstance(x, str) and x for x in _cks),
       f"{_entry['id']}: declares non-empty checks=[...] list")
    if isinstance(_cks, list):
        for _ck in _cks:
            ok(_ck in _emitted_checks, f"{_entry['id']}: check '{_ck}' is emitted by wcos-wine-tests.sh")
            ok(_ck not in _claimed_checks, f"{_entry['id']}: check '{_ck}' is not duplicated with {_claimed_checks.get(_ck)}")
            _claimed_checks[_ck] = _entry["id"]

print(f"test_corpus: {'OK' if not fails else str(fails) + ' failed'}")
sys.exit(1 if fails else 0)
