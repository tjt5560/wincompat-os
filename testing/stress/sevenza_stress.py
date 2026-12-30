#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host stress runner for the pinned 7za under `wcos-peload --run`.

Loops one phase (encode or decode) N times with one threading mode (-mmt1 or
7za's default) and records, for every run, the exit code, the signal name if the
process was killed, the last stderr and stdout lines, the duration in whole
milliseconds and the byte check. Decode runs extract the same reference archive
every time and compare every file with `cmp`; encode runs create a new archive
and, for -mmt1, compare it with the reference archive byte for byte (single-thread
LZMA2 output is deterministic). A JSON summary (integers only) is written next to
the per-run logs. By default `wcos-peload` is built from the committed
compat/peloader/src at --source-rev, so uncommitted edits don't leak into a batch.

Exit codes: 0 every run passed, 1 at least one run failed, 2 setup refused
(missing or mismatched pinned binary, build failure, bad arguments).
Never touches the network; results belong in a git-ignored folder.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import shutil
import signal
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
SEVENZA = ROOT / "kernel/boot/work/apps/7za.exe"
SEVENZA_SHA256 = "dd3757f31c97e33776f2590317d4fb12f2da075db3dbb1e3f94d0f2a01d84ffa"
SCHEMA = "wcos.testing.sevenza_stress.v1"
PAYLOAD_SIZE = 300 * 1024
# Fixed mtime (2026-01-01 00:00 UTC): 7z stores it, so archives from separate batches can match byte for byte.
PAYLOAD_MTIME = 1767225600
TAIL = 12
THREADS = {"mmt1": ["-mmt1"], "default": []}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_payload(folder: Path) -> list[str]:
    folder.mkdir(parents=True, exist_ok=True)
    rng = random.Random(0x7A7A)
    files = {"big.bin": rng.randbytes(PAYLOAD_SIZE), "hello.txt": b"hello wcos peloader\n",
             "lines.txt": b"".join(b"line %05d\n" % i for i in range(2000))}
    for name, data in files.items():
        (folder / name).write_bytes(data)
        os.utime(folder / name, (PAYLOAD_MTIME, PAYLOAD_MTIME))
    return sorted(files)


def build_peload(rev: str, work: Path) -> Path:
    src = work / "src"
    src.mkdir()
    arch = subprocess.run(["git", "-C", str(ROOT), "archive", rev, "compat/peloader/src"],
                          capture_output=True, timeout=120)
    if arch.returncode:
        raise SystemExit(f"setup: git archive {rev} failed: {arch.stderr.decode(errors='replace')[-300:]}")
    subprocess.run(["tar", "-x", "-C", str(src)], input=arch.stdout, check=True, timeout=120)
    s = src / "compat/peloader/src"
    out = work / "wcos-peload"
    res = subprocess.run(["gcc", "-O2", "-g", "-std=c11", "-Wall", "-Wextra", "-Wno-unused-parameter", "-Werror",
                          f"-I{s}", *(str(s / n) for n in ("pe.c", "loader.c", "win32.c", "main.c")), "-o", str(out)],
                         capture_output=True, text=True, timeout=300)
    if res.returncode:
        raise SystemExit(f"setup: build failed: {res.stderr[-600:]}")
    return out


def tail(text: str) -> list[str]:
    return text.splitlines()[-TAIL:]


def run_7za(peload: Path, sevenza: Path, args: list[str], cwd: Path, timeout: int) -> dict:
    start = time.monotonic()
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/nonexistent", "LC_ALL": "C"}
    try:
        res = subprocess.run([str(peload), "--run", str(sevenza), *args], cwd=cwd, capture_output=True,
                             text=True, errors="replace", timeout=timeout, env=env)
        rc, out, err, timed_out = res.returncode, res.stdout, res.stderr, False
    except subprocess.TimeoutExpired as exc:
        rc, timed_out = None, True
        out = (exc.stdout or b"").decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = (exc.stderr or b"").decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
    sig = signal.Signals(-rc).name if rc is not None and rc < 0 and -rc in {s.value for s in signal.Signals} else None
    return {"args": args, "exit_code": rc, "signal": sig, "timed_out": timed_out,
            "duration_ms": int((time.monotonic() - start) * 1000),
            "stderr_tail": tail(err), "stdout_tail": tail(out), "_stdout": out, "_stderr": err}


def make_reference(peload: Path, sevenza: Path, payload: Path, names: list[str], out: Path, timeout: int) -> Path:
    """Create the shared reference archive with -mmt1 and prove it with one clean extract + cmp."""
    for attempt in range(1, 6):
        ref = out / "reference.7z"
        ref.unlink(missing_ok=True)
        r = run_7za(peload, sevenza, ["a", "-t7z", "-mmt1", str(ref), *names], payload, timeout)
        if r["exit_code"] != 0:
            continue
        chk = out / f"reference-check-{attempt}"
        x = run_7za(peload, sevenza, ["x", "-mmt1", f"-o{chk}", str(ref)], out, timeout)
        ok = x["exit_code"] == 0 and all(
            subprocess.run(["cmp", "-s", str(payload / n), str(chk / n)]).returncode == 0 for n in names)
        shutil.rmtree(chk, ignore_errors=True)
        if ok:
            return ref
    raise SystemExit("setup: could not make a verified reference archive in 5 attempts")


def one_run(i: int, phase: str, threads: str, ctx: dict) -> dict:
    work = ctx["out"] / f"run{i:03d}"
    work.mkdir()
    names, payload = ctx["names"], ctx["payload"]
    if phase == "decode":
        r = run_7za(ctx["peload"], ctx["sevenza"], ["x", *THREADS[threads], "-y", f"-o{work / 'x'}", str(ctx["ref"])],
                    work, ctx["timeout"])
        mism = [n for n in names if r["exit_code"] == 0 and
                subprocess.run(["cmp", "-s", str(payload / n), str(work / "x" / n)]).returncode != 0]
        byte_check = "skipped" if r["exit_code"] != 0 else ("match" if not mism else "mismatch")
        r["mismatched_files"] = mism
    else:
        arc = work / "out.7z"
        r = run_7za(ctx["peload"], ctx["sevenza"], ["a", "-t7z", *THREADS[threads], str(arc), *names], payload,
                    ctx["timeout"])
        if r["exit_code"] != 0 or not arc.is_file():
            byte_check = "skipped"
        elif threads == "mmt1":
            byte_check = "match" if sha256(arc) == ctx["ref_sha256"] else "mismatch"
        else:
            byte_check = "not_compared"
        r["archive_sha256"] = sha256(arc) if arc.is_file() else None
    (work / "stdout.log").write_text(r.pop("_stdout"), encoding="utf-8")
    (work / "stderr.log").write_text(r.pop("_stderr"), encoding="utf-8")
    shutil.rmtree(work / "x", ignore_errors=True)
    (work / "out.7z").unlink(missing_ok=True)
    r.update(run=i, byte_check=byte_check,
             passed=r["exit_code"] == 0 and byte_check in ("match", "not_compared"))
    return r


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--runs", type=int, default=30)
    ap.add_argument("--phase", choices=["encode", "decode"], required=True)
    ap.add_argument("--threads", choices=sorted(THREADS), required=True)
    ap.add_argument("--out", type=Path, required=True, help="empty or new git-ignored folder")
    ap.add_argument("--reference", type=Path, help="reuse this reference .7z (same archive across batches)")
    ap.add_argument("--source-rev", default="HEAD")
    ap.add_argument("--peload", type=Path, help="use this wcos-peload instead of building one")
    ap.add_argument("--sevenza", type=Path, default=SEVENZA)
    ap.add_argument("--expect-sha256", default=SEVENZA_SHA256)
    ap.add_argument("--timeout", type=int, default=180)
    os.umask(0o077)
    a = ap.parse_args(argv)
    if not 1 <= a.runs <= 1000:
        print("setup: --runs must be 1..1000", file=sys.stderr)
        return 2
    if not a.sevenza.is_file():
        print("setup: pinned 7za.exe is not staged", file=sys.stderr)
        return 2
    if sha256(a.sevenza) != a.expect_sha256:
        print("setup: 7za.exe does not match the pinned SHA-256", file=sys.stderr)
        return 2
    out = a.out.resolve()
    if out.exists() and any(out.iterdir()):
        print("setup: --out must be empty or new", file=sys.stderr)
        return 2
    out.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        with tempfile.TemporaryDirectory(prefix="wcos-7za-stress-build-") as td:
            peload = a.peload.resolve() if a.peload else build_peload(a.source_rev, Path(td))
            if a.peload is None:
                kept = out / "wcos-peload"
                shutil.copy2(peload, kept)
                peload = kept
            payload = out / "payload"
            names = write_payload(payload)
            if a.reference:
                ref = out / "reference.7z"
                shutil.copy2(a.reference, ref)
            else:
                ref = make_reference(peload, a.sevenza.resolve(), payload, names, out, a.timeout)
            ctx = {"out": out, "peload": peload, "sevenza": a.sevenza.resolve(), "payload": payload, "names": names,
                   "ref": ref, "ref_sha256": sha256(ref), "timeout": a.timeout}
            runs = [one_run(i, a.phase, a.threads, ctx) for i in range(1, a.runs + 1)]
    except SystemExit as exc:
        print(str(exc), file=sys.stderr)
        return 2
    rev = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--short", a.source_rev],
                         capture_output=True, text=True).stdout.strip() if a.peload is None else None
    failed = [r for r in runs if not r["passed"]]
    sigs: dict[str, int] = {}
    for r in failed:
        key = r["signal"] or ("timeout" if r["timed_out"] else f"exit {r['exit_code']}")
        if r["exit_code"] == 0:
            key = f"bytes {r['byte_check']}"
        sigs[key] = sigs.get(key, 0) + 1
    summary = {"schema": SCHEMA, "phase": a.phase, "threads": a.threads, "runs": a.runs,
               "passed": a.runs - len(failed), "failed": len(failed),
               "failure_rate": f"{len(failed)}/{a.runs}",
               "failure_kinds": dict(sorted(sigs.items())),
               "failed_runs": [r["run"] for r in failed],
               "sevenza_sha256": sha256(a.sevenza), "reference_sha256": ctx["ref_sha256"],
               "peload_source_rev": rev, "peload_sha256": sha256(peload), "results": runs}
    (out / "summary.json").write_text(json.dumps(summary, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"7za stress {a.phase}/{a.threads}: {summary['passed']}/{a.runs} passed, "
          f"failures {summary['failure_rate']} {summary['failure_kinds']}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
