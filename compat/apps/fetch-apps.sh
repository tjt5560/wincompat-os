#!/usr/bin/env bash
# Download every corpus app into kernel/boot/work/apps/ and verify SHA-256.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DEST="$ROOT/kernel/boot/work/apps"; mkdir -p "$DEST"
python3 - "$ROOT/compat/apps/corpus.toml" "$DEST" <<'PY'
import hashlib, pathlib, subprocess, sys, tomllib
corpus, dest = sys.argv[1], pathlib.Path(sys.argv[2])
bad = 0
for a in tomllib.loads(pathlib.Path(corpus).read_text())["app"]:
    f = dest / a["url"].rsplit("/", 1)[1]
    if not f.exists() or hashlib.sha256(f.read_bytes()).hexdigest() != a["sha256"]:
        subprocess.run(["curl", "-fsSL", "-o", str(f), a["url"]], check=True)
    h = hashlib.sha256(f.read_bytes()).hexdigest()
    ok = h == a["sha256"]
    bad += not ok
    print(("OK  " if ok else "BAD ") + f"{a['id']:28} {h}")
sys.exit(1 if bad else 0)
PY
