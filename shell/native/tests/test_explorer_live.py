#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Headless labwc host smoke test for wcos-explorer (launch, 0 network attempts, clean exit).

    python3 shell/native/tests/test_explorer_live.py [--bin PATH] [--idle 2] [--out DIR]

Uses the seccomp network guard from testing/smoke/shell_quiet.py so any non-local socket or
io_uring attempt is caught and refused. Exits 77 if labwc or the binary is unavailable.
"""
import argparse
import os
import pathlib
import shutil
import signal
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
NATIVE = HERE.parent
SHELL_DIR = NATIVE.parent
ROOT = SHELL_DIR.parent
sys.path.insert(0, str(ROOT / "testing" / "smoke"))

import shell_quiet  # noqa: E402

SKIP = 77


def default_binary():
    candidates = [
        NATIVE / "target" / "release" / "wcos-explorer",
        pathlib.Path("<box>/wcos-shell-build/target/release/wcos-explorer"),
    ]
    for c in candidates:
        if os.access(c, os.X_OK):
            return str(c)
    return str(candidates[0])


def run_inside_labwc(binary, sample_dir, idle_s, shot_path):
    """Run inside labwc -S under shell_quiet.guarded; exits 0 iff wcos-explorer launches and exits cleanly."""
    proc = subprocess.Popen(
        [binary, sample_dir],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    deadline = time.monotonic() + idle_s
    while time.monotonic() < deadline:
        rc = proc.poll()
        if rc is not None:
            out = proc.stdout.read() if proc.stdout else ""
            print(f"EXPLORER-LIVE: exited early rc={rc}: {out.strip()}", file=sys.stderr, flush=True)
            return 1
        time.sleep(0.1)

    if shot_path and shutil.which("grim"):
        subprocess.run(["grim", shot_path], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    proc.send_signal(signal.SIGTERM)
    try:
        out, _ = proc.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate(timeout=5)
        print("EXPLORER-LIVE: did not exit on SIGTERM", file=sys.stderr, flush=True)
        return 1

    # Clean exit (0) or clean termination by SIGTERM (-15 / 143).
    if proc.returncode not in (0, -signal.SIGTERM, 128 + signal.SIGTERM):
        print(
            f"EXPLORER-LIVE: unexpected exit rc={proc.returncode}: {out.strip()}",
            file=sys.stderr,
            flush=True,
        )
        return 1

    print(f"EXPLORER-LIVE: launched and exited cleanly (rc={proc.returncode})", flush=True)
    return 0


def main():
    p = argparse.ArgumentParser(description="Headless labwc zero-network smoke test for wcos-explorer")
    p.add_argument("--bin", dest="binary", default=default_binary(), help="path to wcos-explorer binary")
    p.add_argument("--idle", type=float, default=2.0, help="seconds to keep wcos-explorer open")
    p.add_argument("--out", default="", help="optional directory for a grim screenshot")
    p.add_argument("--_inner", nargs=3, metavar=("BIN", "DIR", "SHOT"), help=argparse.SUPPRESS)
    args = p.parse_args()

    if args._inner:
        return run_inside_labwc(args._inner[0], args._inner[1], args.idle, args._inner[2] or None)

    missing = []
    if not shutil.which("labwc"):
        missing.append("labwc")
    if not os.access(args.binary, os.X_OK):
        missing.append(f"executable wcos-explorer at {args.binary}")
    if missing:
        print(f"SKIP: missing {', '.join(missing)}")
        return SKIP

    # Control check: confirm the seccomp network guard catches a real network lookup.
    _, ctrl_seen = shell_quiet.guarded(
        [
            sys.executable,
            "-c",
            "import socket\ntry: socket.getaddrinfo('wcos.invalid', 80)\nexcept OSError: pass",
        ],
        limit=15,
    )
    if not ctrl_seen:
        print("EXPLORER-LIVE: FAIL - seccomp network guard control lookup was not caught", file=sys.stderr)
        return 1

    shot_path = ""
    if args.out:
        os.makedirs(args.out, exist_ok=True)
        shot_path = str(pathlib.Path(args.out) / "explorer.png")

    with tempfile.TemporaryDirectory(prefix="wcos-explorer-live-") as td:
        home = pathlib.Path(td) / "home"
        runtime = pathlib.Path(td) / "run"
        sample = home / "Documents"
        sample.mkdir(parents=True)
        runtime.mkdir(mode=0o700)
        (sample / "notes.txt").write_text("hello wcos\n", encoding="utf-8")
        (sample / "Subfolder").mkdir()

        env = os.environ.copy()
        env.pop("DISPLAY", None)
        env.pop("XAUTHORITY", None)
        env.pop("LD_PRELOAD", None)
        env.update(
            {
                "HOME": str(home),
                "XDG_RUNTIME_DIR": str(runtime),
                "XDG_CONFIG_HOME": str(home / ".config"),
                "XDG_DATA_HOME": str(home / ".local" / "share"),
                "XDG_STATE_HOME": str(home / ".local" / "state"),
                "WLR_BACKENDS": "headless",
                "WLR_RENDERER": "pixman",
                "GSK_RENDERER": "cairo",
                "WLR_LIBINPUT_NO_DEVICES": "1",
            }
        )
        inner = (
            f"{sys.executable} {pathlib.Path(__file__).resolve()} "
            f"--idle {args.idle} --_inner {args.binary} {sample} {shot_path!r}"
        )
        rc, attempts = shell_quiet.guarded(
            ["labwc", "-C", str(SHELL_DIR / "session" / "labwc"), "-S", inner],
            env=env,
            limit=max(30, int(args.idle) + 25),
        )

    print(f"  binary: {args.binary}")
    print(f"  network: {len(attempts)} attempts in the session; the control lookup made {len(ctrl_seen)}")
    for a in attempts:
        print(f"  network attempt: {a}", file=sys.stderr)
    if rc != 0:
        print(f"EXPLORER-LIVE: FAIL (labwc session rc={rc})", file=sys.stderr)
        return 1
    if attempts:
        print(f"EXPLORER-LIVE: FAIL ({len(attempts)} network attempt(s))", file=sys.stderr)
        return 1
    print("EXPLORER-LIVE: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
