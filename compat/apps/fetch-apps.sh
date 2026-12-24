#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Download every corpus app (compat/apps/corpus.toml), verify SHA-256, extract archive members,
# verify those, and write the runnable files to the apps dir; extract + verify whole-folder apps
# ([[bundle]]) into <cache>/appdirs/<install_dir>/; build the in-repo helpers.
# Env: WCOS_APPS_DIR   (default kernel/boot/work/apps)       runnable .exe files for the guest image
#      WCOS_APPS_CACHE (default kernel/boot/work/app-cache)  downloaded archives and host tools
# Exit 1 if any pin does not match (the file is then not installed).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DEST="${WCOS_APPS_DIR:-$ROOT/kernel/boot/work/apps}"
CACHE="${WCOS_APPS_CACHE:-$ROOT/kernel/boot/work/app-cache}"
mkdir -p "$DEST" "$CACHE"
python3 - "$ROOT" "$DEST" "$CACHE" <<'PY'
import hashlib, io, pathlib, shutil, subprocess, sys, tarfile, tomllib, zipfile
root, dest, cache = (pathlib.Path(p) for p in sys.argv[1:4])
corpus = tomllib.loads((root / "compat/apps/corpus.toml").read_text())
sha = lambda b: hashlib.sha256(b).hexdigest()
bad = 0

def fetch(url, want):
    f = cache / url.rsplit("/", 1)[1]
    if not f.exists() or sha(f.read_bytes()) != want:
        tmp = f.with_suffix(f.suffix + ".part")
        subprocess.run(["curl", "-fsSL", "--retry", "2", "-o", str(tmp), url], check=True)
        tmp.replace(f)
    data = f.read_bytes()
    return f, data, sha(data) == want

def seven_zip():
    t = corpus["tool"][0]
    exe = cache / "7zz"
    if exe.exists():
        return exe
    f, data, ok = fetch(t["url"], t["sha256"])
    if not ok:
        raise SystemExit("BAD  host tool " + t["id"] + " sha256 mismatch")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:xz") as tf:
        exe.write_bytes(tf.extractfile(t["member"]).read())
    exe.chmod(0o755)
    return exe

for a in corpus["app"]:
    try:
        f, data, ok = fetch(a["url"], a["sha256"])
    except subprocess.CalledProcessError as e:
        print(f"BAD  {a['id']:28} download failed ({e.returncode})"); bad += 1; continue
    if not ok:
        print(f"BAD  {a['id']:28} download sha256 {sha(data)} != pin"); bad += 1; continue
    kind = a.get("archive")
    if kind == "zip":
        out = zipfile.ZipFile(f).read(a["member"])
    elif kind == "7z":
        tmpd = cache / ("x-" + a["id"])
        shutil.rmtree(tmpd, ignore_errors=True)
        subprocess.run([str(seven_zip()), "x", "-y", "-o" + str(tmpd), str(f), a["member"]],
                       check=True, stdout=subprocess.DEVNULL)
        out = (tmpd / a["member"]).read_bytes()
        shutil.rmtree(tmpd, ignore_errors=True)
    else:
        out = data
    if kind and sha(out) != a["member_sha256"]:
        print(f"BAD  {a['id']:28} member {a['member']} sha256 {sha(out)} != pin"); bad += 1; continue
    (dest / a["file"]).write_bytes(out)
    print(f"OK   {a['id']:28} {a['file']:16} {sha(out)}")

# Whole-folder apps ([[bundle]]): extract the verified archive into <cache>/appdirs/<install_dir>/
# and check every file against the committed per-file SHA-256 list (and that nothing is extra).
def folder_manifest(d):
    files = sorted((p for p in d.rglob("*") if p.is_file() and not p.is_symlink()),
                   key=lambda p: p.relative_to(d).as_posix().encode())
    return "".join(f"{sha(p.read_bytes())}  {p.relative_to(d).as_posix()}\n" for p in files)

for b in corpus.get("bundle", []):
    try:
        f, data, ok = fetch(b["url"], b["sha256"])
    except subprocess.CalledProcessError as e:
        print(f"BAD  {b['id']:28} download failed ({e.returncode})"); bad += 1; continue
    if not ok:
        print(f"BAD  {b['id']:28} download sha256 {sha(data)} != pin"); bad += 1; continue
    out = cache / "appdirs" / b["install_dir"]
    tmpd = cache / "appdirs" / (b["install_dir"] + ".part")
    shutil.rmtree(tmpd, ignore_errors=True)
    tmpd.mkdir(parents=True)
    if b.get("archive") == "zip":
        with zipfile.ZipFile(f) as zf:
            for m in zf.infolist():
                n = m.filename.replace("\\", "/")
                if n.startswith("/") or ".." in pathlib.PurePosixPath(n).parts or ":" in n:
                    raise SystemExit(f"BAD  {b['id']}: unsafe path in archive: {m.filename}")
            zf.extractall(tmpd)
    else:
        raise SystemExit(f"BAD  {b['id']}: unsupported archive type {b.get('archive')}")
    want = (root / b["files_manifest"]).read_text()
    got = folder_manifest(tmpd)
    exe = tmpd / b["exe"]
    problems = []
    if got != want:
        wl, gl = set(want.splitlines()), set(got.splitlines())
        problems.append(f"file list differs ({len(gl - wl)} changed/extra, {len(wl - gl)} missing/changed)")
    if not exe.is_file() or sha(exe.read_bytes()) != b["exe_sha256"]:
        problems.append(f"{b['exe']} sha256 mismatch")
    nplug = sum(1 for p in (tmpd / "plugins").rglob("*.dll")) if (tmpd / "plugins").is_dir() else 0
    if "plugins" in b and nplug != b["plugins"]:
        problems.append(f"{nplug} plugin DLLs, expected {b['plugins']}")
    if problems:
        shutil.rmtree(tmpd, ignore_errors=True)
        print(f"BAD  {b['id']:28} " + "; ".join(problems)); bad += 1; continue
    for rel in b.get("install_remove", []):   # verified above; now drop files the read-only install must not have
        q = tmpd / rel
        if q.is_file():
            q.unlink()
    shutil.rmtree(out, ignore_errors=True)
    tmpd.rename(out)
    nfiles = len(got.splitlines())
    size_mb = sum(p.stat().st_size for p in out.rglob("*") if p.is_file()) / 1e6
    print(f"OK   {b['id']:28} appdirs/{b['install_dir']:8} {nfiles} files, {size_mb:.1f} MB, {nplug} plugin DLLs, folder verified")

for h in corpus.get("helper", []):
    cc = shutil.which("x86_64-w64-mingw32-gcc")
    if not cc:
        print(f"SKIP {h['id']:28} (x86_64-w64-mingw32-gcc not installed)"); continue
    subprocess.run([cc, "-O2", "-s", "-Wall", "-municode", "-Wl,--no-insert-timestamp",
                    f"-ffile-prefix-map={root}=.", "-o", str(dest / h["file"]),
                    str(root / h["source"]), "-luser32"], check=True)
    print(f"OK   {h['id']:28} {h['file']:16} built from {h['source']}")
sys.exit(1 if bad else 0)
PY
