#!/usr/bin/env bash
# Download every corpus app (compat/apps/corpus.toml), verify SHA-256, extract archive members,
# verify those, and write the runnable files to the apps dir; build the in-repo helpers.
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

for h in corpus.get("helper", []):
    cc = shutil.which("x86_64-w64-mingw32-gcc")
    if not cc:
        print(f"SKIP {h['id']:28} (x86_64-w64-mingw32-gcc not installed)"); continue
    subprocess.run([cc, "-O2", "-s", "-Wall", "-municode", "-o", str(dest / h["file"]),
                    str(root / h["source"]), "-luser32"], check=True)
    print(f"OK   {h['id']:28} {h['file']:16} built from {h['source']}")
sys.exit(1 if bad else 0)
PY
