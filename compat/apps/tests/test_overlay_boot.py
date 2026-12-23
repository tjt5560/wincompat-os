#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""overlay-boot.sh: the log verdicts, and one whole run against a stand-in QEMU. Boots nothing."""
import os, pathlib, shutil, subprocess, sys, tempfile
SH = pathlib.Path(__file__).resolve().parents[1] / "overlay-boot.sh"
fails = 0
def ok(c, m):
    global fails
    print(("  ok   " if c else "  FAIL ") + m); fails += not c

def log(avx=0, root="PHASE1-NONROOT: uid 1001 PASS", end="WCOS-WINE: summary 44 passed, 0 failed"):
    return f"WCOS-CPU avx2 {avx} of 4\r\n{root}\r\n{end}\r\n"

with tempfile.TemporaryDirectory() as td:
    td = pathlib.Path(td)
    def judge(text, cpu, kind="suite"):
        (td / "log").write_text(text)
        r = subprocess.run([SH, "--judge", td / "log", "--cpu", cpu, "--kind", kind], capture_output=True, text=True)
        return r.returncode, r.stdout
    OFF = "max,avx2=off"
    bad = log(end="WCOS-WINE: summary 42 passed, 2 failed (failed: a b)")
    for name, args, want in [
        ("clean run with AVX2 off passes", (log(), OFF), 0),
        ("failed checks fail", (bad, OFF), 1),
        ("AVX2 still on is invalid", (log(4), OFF), 2),
        ("a Westmere guest without AVX2 passes", (log(), "Westmere"), 0),
        ("a Westmere guest with AVX2 is invalid", (log(4), "Westmere"), 2),
        ("-cpu max without AVX2 is invalid", (log(0), "max"), 2),
        ("no CPU line is invalid", (log().split("\r\n", 1)[1], OFF), 2),
        ("no non-root marker is invalid", (log(root="PHASE1-NONROOT: uid 0 FAIL"), OFF), 2),
        ("no summary is invalid", (log(end=""), OFF), 2),
        ("zero checks do not pass", (log(end="WCOS-WINE: summary 0 passed, 0 failed"), OFF), 1),
        ("clean probe passes", (log(4, "PROBE uid=1001 wine", "PROBE total ok=6 crash=0 other=0"), "max", "probe"), 0),
        ("crashing probe fails", (log(4, "PROBE uid=1001 wine", "PROBE total ok=0 crash=6 other=0"), "max", "probe"), 1),
    ]:
        rc, out = judge(*args); ok(rc == want, f"{name} (exit {rc})")

    fake = td / "bin"; fake.mkdir(); q = fake / "qemu-system-x86_64"
    q.write_text('#!/bin/sh\n[ "$1" = --version ] && { echo fake; exit 0; }\nprintf "%s\\n" "$@" > "$ARGS"\n'
                 'echo "WCOS-CPU avx2 0 of 4"; echo "PHASE1-NONROOT: uid 1001 PASS"; echo "WCOS-WINE: summary 44 passed, 0 failed"\n')
    q.chmod(0o755)
    if shutil.which("mkfs.ext4") is None:
        m = fake / "mkfs.ext4"
        m.write_text('#!/bin/sh\nexit 0\n')
        m.chmod(0o755)
    for f in ("k", "img", "ov"): (td / f).write_text(f)
    env = dict(os.environ, PATH=f"{fake}:{os.environ['PATH']}", ARGS=str(td / "args"), WCOS_KERNEL=str(td / "k"), WINE_IMG=str(td / "img"))
    cmd = [SH, "--overlay", td / "ov", "--out", td / "out", "--cpu", OFF]
    r = subprocess.run(cmd, env=env, capture_output=True, text=True)
    a = (td / "args").read_text().splitlines() if (td / "args").exists() else []
    ok(r.returncode == 0 and "OVERLAY-BOOT: PASS" in (td / "out/verdict.txt").read_text(), f"stand-in run passes and saves its verdict {r.stdout}{r.stderr}")
    ok("-snapshot" in a and OFF in a and any("ov,format=raw,if=virtio,readonly=on" in x for x in a), "CPU model passed on; images protected")
    ok(subprocess.run(cmd, env=env, capture_output=True).returncode == 64, "an existing output directory is refused")
print("test_overlay_boot:", "OK" if not fails else f"{fails} failed"); sys.exit(bool(fails))
