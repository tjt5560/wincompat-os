# SPDX-License-Identifier: MPL-2.0
"""Shared helpers for the fuzz targets: byte-level mutation and a runner that uses atheris when it is
installed and asked for, and otherwise a deterministic, seeded mutation loop (default; used by smoke).

  python3 tests/fuzz_<target>.py [--iterations N] [--seed S]          seeded loop (default 1214)
  python3 tests/fuzz_<target>.py --atheris [-- atheris args...]       coverage-guided, needs atheris
  WCOS_FUZZ_ENGINE=atheris python3 tests/fuzz_<target>.py             same, via environment
"""
import argparse
import os
import random
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

INTERESTING = (0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 255)
INTERESTING32 = (0, 1, 0x7F, 0x80, 0xFF, 0x7FFF, 0x8000, 0xFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF)


def mutate(rnd: random.Random, seed: bytes, rounds: int | None = None) -> bytes:
    d = bytearray(seed)
    for _ in range(rounds or rnd.randint(1, 8)):
        if not d:
            d = bytearray(rnd.randbytes(rnd.randint(1, 64)))
        k = rnd.randrange(9)
        i = rnd.randrange(len(d))
        if k == 0:
            d[i] = rnd.randrange(256)
        elif k == 1:
            d[i] ^= 1 << rnd.randrange(8)
        elif k == 2:
            d[i] = rnd.choice(INTERESTING)
        elif k == 3 and len(d) - i >= 4:                       # havoc a 32-bit field (lengths, offsets, counts)
            d[i:i + 4] = rnd.choice(INTERESTING32).to_bytes(4, rnd.choice(("little", "big")))
        elif k == 4:
            del d[i:i + rnd.randint(1, 32)]
        elif k == 5:
            d[i:i] = rnd.randbytes(rnd.randint(1, 32))
        elif k == 6:
            j = rnd.randrange(len(d))
            d[i:i] = d[j:j + rnd.randint(1, 64)]               # duplicate a block
        elif k == 7:
            d = d[:max(1, i)]                                  # truncate
        else:
            d[i:i + 2] = d[i:i + 2][::-1]
    return bytes(d)


def run(name: str, fuzz_one, seeds, description: str = "", default_iterations: int = 30000,
        default_max_seconds: float = 60.0, report_rate: bool = False, warn_below_rate: float | None = None,
        warn_hint: str = "") -> int:
    """fuzz_one(data: bytes) must return normally for every input (it asserts its own invariants).
    The seeded loop derives each input from one of seeds; atheris feeds it raw bytes that the target
    maps onto a seed itself (see the target's fuzz_one)."""
    ap = argparse.ArgumentParser(description=description)
    ap.add_argument("--iterations", type=int, default=int(os.environ.get("WCOS_FUZZ_ITERATIONS", str(default_iterations))))
    ap.add_argument("--seed", type=int, default=int(os.environ.get("WCOS_FUZZ_SEED", "1214")))
    ap.add_argument("--atheris", action="store_true")
    ap.add_argument("--max-seconds", type=float, default=float(os.environ.get("WCOS_FUZZ_SECONDS", str(default_max_seconds))))
    args, rest = ap.parse_known_args()
    if args.atheris or os.environ.get("WCOS_FUZZ_ENGINE") == "atheris":
        try:
            import atheris  # type: ignore
        except ImportError:
            print(f"{name}: atheris requested but not installed; falling back to the seeded loop", file=sys.stderr)
        else:
            atheris.Setup([sys.argv[0]] + [a for a in rest if a != "--"], fuzz_one)
            atheris.Fuzz()
            return 0
    rnd = random.Random(args.seed)
    t0 = time.monotonic()
    n = 0
    for n in range(1, args.iterations + 1):
        seed = seeds[rnd.randrange(len(seeds))]
        data = mutate(rnd, seed)
        try:
            fuzz_one(data)
        except Exception:
            path = os.path.join(os.environ.get("TMPDIR", "/tmp"), f"{name}-crash-{args.seed}-{n}.bin")
            with open(path, "wb") as f:
                f.write(data)
            print(f"{name} FAILED at iteration {n} (seed {args.seed}); input saved to {path}", file=sys.stderr)
            raise
        if time.monotonic() - t0 > args.max_seconds:
            break
    elapsed = time.monotonic() - t0
    if not report_rate:
        print(f"{name} OK: seed {args.seed}, {n} inputs in {elapsed:.1f} s, no crashes, hangs or invariant violations")
        return 0
    rate = n / elapsed if elapsed > 0 else float(n)
    stopped = f", stopped at the {args.max_seconds:g} s cap before {args.iterations} inputs" if n < args.iterations else ""
    print(f"{name} OK ({n} inputs in {elapsed:.1f} s, {rate:.0f}/s{stopped}): seed {args.seed}, "
          f"no crashes, hangs or invariant violations")
    if warn_below_rate is not None and rate < warn_below_rate:
        print(f"{name} WARN: {rate:.0f} inputs/s is below the {warn_below_rate:g}/s floor; the run is still valid "
              f"but much slower than expected{': ' + warn_hint if warn_hint else ''}")
    return 0
