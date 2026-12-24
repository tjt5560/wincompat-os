#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Benchmark: how long the scan engine takes to load a large SYNTHETIC rule set (YARA + SHA-256).

Everything is generated here from a fixed seed: random strings and random hashes that describe no real malware.
For each size it starts the real sandboxed worker, as the broker does, and reports
  start_ms     Engine.start(): process start, rule compile, hash load, warm-up, sandbox, hello
  compile_ms, hashes_ms, save_ms, load_ms, compiled_mb
               the parts, measured in a separate process; load_ms is loading the already compiled rules
  scan_ms      one 1 MiB clean file through the worker (median of 5)
  peak_mb      the worker's peak memory (VmHWM) after start and scans
and it checks that the LAST rule and the LAST hash detect their own marker file, so a set that was only partly
loaded cannot produce a number.

  measure_engine_load.py [--sizes RULES:HASHES,...] [--runs N] [--json FILE] [--allow-busy]

A run is refused while the machine is busy (load average, or a QEMU/compiler/image job), because the times would be
wrong. File caches are warm. See docs/security/ENGINE_LOAD_BENCHMARK.md.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import random
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PROTO = os.path.dirname(HERE)
sys.path.insert(0, PROTO)
import wcos_broker as wb  # noqa: E402
import wcos_scan as ws  # noqa: E402

DEFAULT_SIZES = "0:0,1000:10000,5000:50000,10000:100000,20000:180000,50000:180000"
SEED = 20261222
RULE_MARKER = b"WCOS harmless benchmark marker: last rule"
HASH_MARKER = b"WCOS harmless benchmark marker: last hash\n"
LAST_RULE, LAST_HASH = "WCOS_Bench_Last_Rule", "bench-last"
HEAVY = ("qemu-system", "cc1", "cc1plus", "rustc", "ld.lld", "mmdebstrap", "zstd", "mksquashfs", "mke2fs")
ALPHA = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"


def _text(r, n):
    return "".join(r.choice(ALPHA) for _ in range(n))


def _hex(r, n):
    return " ".join(f"{b:02X}" for b in r.randbytes(n))


def make_rule(r: random.Random, i: int) -> str:
    """One synthetic rule. Of every 10: 4 text, 3 hex with a wildcard and a jump, 1 wide+nocase, 1 regex,
    1 text plus an MZ header check."""
    kind = i % 10
    if kind < 4:
        s = "".join(f'        $s{k} = "{_text(r, r.randint(12, 32))}"\n' for k in range(4))
        cond = "2 of them"
    elif kind < 7:
        s = "".join(f"        $h{k} = {{ {_hex(r, 8)} ?? {_hex(r, 6)} [2-6] {_hex(r, 6)} }}\n" for k in range(2))
        cond = "any of them"
    elif kind == 7:
        s = "".join(f'        $w{k} = "{_text(r, 16)}" wide ascii nocase\n' for k in range(2))
        cond = "all of them"
    elif kind == 8:
        s = f"        $r0 = /{_text(r, 10)}[0-9]{{2,6}}\\.{_text(r, 6)}/\n"
        cond = "$r0"
    else:
        s = "".join(f'        $s{k} = "{_text(r, 20)}"\n' for k in range(3))
        cond = "uint16(0) == 0x5A4D and all of them"
    return f"rule WCOS_Bench_{i:06d}\n{{\n    strings:\n{s}    condition:\n        {cond}\n}}\n"


def write_set(folder: str, n_rules: int, n_hashes: int, seed: int = SEED) -> tuple[str, str]:
    """Write bench.yar and hashes.json with exactly n_rules and n_hashes entries, markers last. 0 and 0 give the
    shipped test set instead."""
    if n_rules == 0 and n_hashes == 0:
        return ws.DEFAULT_RULES, ws.DEFAULT_HASHES
    if n_rules < 1 or n_hashes < 1:
        raise ValueError("a synthetic set needs at least one rule and one hash")
    r = random.Random(seed)
    rules, hashes = os.path.join(folder, "bench.yar"), os.path.join(folder, "hashes.json")
    with open(rules, "w", encoding="ascii") as f:
        for i in range(n_rules - 1):
            f.write(make_rule(r, i))
        f.write(f'rule {LAST_RULE}\n{{\n    strings:\n        $m = "{RULE_MARKER.decode()}"\n    condition:\n        $m\n}}\n')
    table = {}
    while len(table) < n_hashes - 1:
        table[r.randbytes(32).hex()] = f"bench-{len(table):06d}"
    table[hashlib.sha256(HASH_MARKER).hexdigest()] = LAST_HASH
    with open(hashes, "w", encoding="ascii") as f:
        json.dump({"format": "wcos-hash-list-v1", "note": "synthetic benchmark data", "sha256": table}, f)
    return rules, hashes


def parts(rules: str, hashes: str, tmp: str) -> dict:
    """Runs in its own process (--parts)."""
    def ms(fn):
        t = time.perf_counter()
        out = fn()
        return out, round((time.perf_counter() - t) * 1000, 1)
    compiled, c = ms(lambda: ws.compile_rules([rules], explicit=True))
    table, h = ms(lambda: ws.load_hashes(hashes, required=True))
    saved = os.path.join(tmp, "compiled.bin")
    _, s = ms(lambda: compiled.save(saved))
    loaded, ld = ms(lambda: ws.yara.load(saved))
    out = {"rules_loaded": sum(1 for _ in compiled), "hashes_loaded": len(table), "compile_ms": c, "hashes_ms": h,
           "save_ms": s, "load_ms": ld, "compiled_mb": round(os.path.getsize(saved) / 2**20, 1)}
    if sum(1 for _ in loaded) != out["rules_loaded"]:
        raise RuntimeError("compiled rules did not load back completely")
    return out


def _scan(eng, path: str) -> tuple[dict, float]:
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    try:
        t = time.perf_counter()
        return eng.scan_fd(fd, os.path.basename(path)), (time.perf_counter() - t) * 1000
    finally:
        os.close(fd)


def peak_mb(pid: int) -> float:
    with open(f"/proc/{pid}/status", encoding="ascii", errors="replace") as f:
        return round(next(int(x.split()[1]) for x in f if x.startswith("VmHWM:")) / 1024, 1)


def measure(n_rules: int, n_hashes: int, runs: int, seed: int = SEED, startup_timeout: float = 600.0) -> dict:
    tmp = tempfile.mkdtemp(prefix="wcos-bench-")
    try:
        rules, hashes = write_set(tmp, n_rules, n_hashes, seed)
        files = {"rule.txt": b"x " + RULE_MARKER + b" y", "hash.txt": HASH_MARKER,
                 "clean.bin": random.Random(seed + 1).randbytes(1 << 20)}
        for name, data in files.items():
            with open(os.path.join(tmp, name), "wb") as f:
                f.write(data)
        starts, scans, peaks, pp = [], [], [], []
        for _ in range(runs):
            cp = subprocess.run([sys.executable, "-B", os.path.abspath(__file__), "--parts", rules, hashes, tmp],
                                capture_output=True, text=True, check=True)
            pp.append(json.loads(cp.stdout))
            eng = wb.Engine(rules=[rules], hashes=hashes, startup_timeout=startup_timeout)
            try:
                t = time.perf_counter()
                eng.start()
                starts.append(round((time.perf_counter() - t) * 1000, 1))
                if n_rules:
                    for name, want in (("rule.txt", {"engine": "yara", "name": LAST_RULE}),
                                       ("hash.txt", {"engine": "sha256", "name": LAST_HASH})):
                        res, _ms = _scan(eng, os.path.join(tmp, name))
                        if res["verdict"] != "malicious" or want not in res["detections"]:
                            raise RuntimeError(f"{name}: the last entry did not detect its marker: {res}")
                for _i in range(5):
                    res, took = _scan(eng, os.path.join(tmp, "clean.bin"))
                    if res["verdict"] != "clean":
                        raise RuntimeError(f"clean file was not clean: {res}")
                    scans.append(took)
                peaks.append(peak_mb(eng.proc.pid))
            finally:
                eng.close()
        out = {"rules": pp[0]["rules_loaded"], "hashes": pp[0]["hashes_loaded"], "runs": runs,
               "rules_file_mb": round(os.path.getsize(rules) / 2**20, 2),
               "hashes_file_mb": round(os.path.getsize(hashes) / 2**20, 2),
               "start_ms": statistics.median(starts), "start_min_ms": min(starts), "start_max_ms": max(starts)}
        if n_rules and (out["rules"], out["hashes"]) != (n_rules, n_hashes):
            raise RuntimeError(f"asked for {n_rules}/{n_hashes}, loaded {out['rules']}/{out['hashes']}")
        for k in ("compile_ms", "hashes_ms", "save_ms", "load_ms", "compiled_mb"):
            out[k] = round(statistics.median(p[k] for p in pp), 1)
        out["scan_ms"], out["peak_mb"] = round(statistics.median(scans), 1), max(peaks)
        return out
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def busy_reason() -> str | None:
    """Why timings would be unreliable right now, or None."""
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            with open(f"/proc/{pid}/comm", encoding="utf-8", errors="replace") as f:
                comm = f.read().strip()
        except OSError:
            continue
        if comm.startswith(HEAVY):
            return f"{comm} is running"
    load, cpus = os.getloadavg()[0], os.cpu_count() or 1
    return f"load average {load:.1f} on {cpus} CPUs" if load > max(1.5, cpus / 4) else None


def parse_sizes(text: str) -> list[tuple[int, int]]:
    out = []
    for item in text.split(","):
        a, sep, b = item.partition(":")
        if not (sep and a.isdigit() and b.isdigit()) or (int(a) == 0) != (int(b) == 0):
            raise argparse.ArgumentTypeError(f"bad size {item!r}: use RULES:HASHES, both 0 for the shipped set")
        out.append((int(a), int(b)))
    return out


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["--parts"]:
        print(json.dumps(parts(*argv[1:])))
        return 0
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sizes", type=parse_sizes, default=parse_sizes(DEFAULT_SIZES))
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--json")
    ap.add_argument("--allow-busy", action="store_true", help="run anyway; the result is marked as busy")
    a = ap.parse_args(argv)
    if a.runs < 1:
        ap.error("--runs must be at least 1")
    if ws.yara is None:
        print("measure_engine_load: the yara module is not installed", file=sys.stderr)
        return 2
    rows, busy = [], []
    for n, h in a.sizes:
        why = busy_reason()
        if why and not a.allow_busy:
            print(f"measure_engine_load: refusing to time {n}:{h}: {why}", file=sys.stderr)
            return 3
        rows.append(measure(n, h, a.runs))
        busy += [w for w in (why, next((x for x in [busy_reason()] if x and "running" in x), None)) if w]
        print(json.dumps(rows[-1]), flush=True)
    doc = {"seed": SEED, "kernel": platform.release(), "machine": platform.machine(), "cpus": os.cpu_count(),
           "python": platform.python_version(), "yara": ws.yara.__version__, "busy": sorted(set(busy)), "results": rows}
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=1)
    if busy:
        print("WARNING: another job ran during this benchmark, do not quote these times: " + "; ".join(sorted(set(busy))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
