#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""wcos-wintext.exe must build byte-identically (reproducible wintext build): signed images and sha pins need stable bytes.

Checks that fetch-apps.sh passes the reproducibility flags, then (if mingw-w64 is installed) builds the
helper twice from two different source paths with those flags and compares the bytes.
The pass/fail decision is only that the two builds are identical. The SHA-256 itself depends on the mingw-w64
version (the box with GCC 14 gives ea5e07574795..., Ubuntu CI gives d0d952f41d6f...), so the OK line reports the
actual hash of this toolchain, and a separate note line says whether it matches the box pin.
"""
import hashlib, pathlib, re, shutil, subprocess, sys, tempfile

ROOT = pathlib.Path(__file__).resolve().parents[3]
FETCH = (ROOT / "compat/apps/fetch-apps.sh").read_text()
SRC = ROOT / "compat/apps/helpers/wcos-wintext.c"

for flag in ("-Wl,--no-insert-timestamp", "-ffile-prefix-map="):
    assert flag in FETCH, f"fetch-apps.sh lost {flag}"

cc = shutil.which("x86_64-w64-mingw32-gcc")
if not cc:
    print("test_wintext_repro: OK (flags present; build SKIP, mingw-w64 not installed)"); sys.exit(0)

shas = []
for i in range(2):
    with tempfile.TemporaryDirectory() as d:
        d = pathlib.Path(d); (d / f"src{i}").mkdir()
        src = d / f"src{i}" / SRC.name; shutil.copy(SRC, src)
        out = d / "w.exe"
        subprocess.run([cc, "-O2", "-s", "-Wall", "-municode", "-Wl,--no-insert-timestamp",
                        f"-ffile-prefix-map={d}=.", "-o", str(out), str(src), "-luser32"], check=True, cwd=d)
        shas.append(hashlib.sha256(out.read_bytes()).hexdigest())
assert shas[0] == shas[1], f"non-reproducible: {shas}"
PIN = "ea5e07574795"  # box toolchain (mingw-w64 GCC 14); other toolchains legitimately produce other bytes
pin = "matches the pinned build" if shas[0].startswith(PIN) else f"differs from the pinned {PIN} (toolchain-dependent)"
print(f"test_wintext_repro: note: sha256 {shas[0][:12]} {pin}")
print(f"test_wintext_repro: OK (2 builds identical, sha256 {shas[0][:12]})")
