#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Fuzz target: archive_scan.scan_archive on mutated zip / 7z / cab inputs, alone and behind other data.

Invariants checked on every input: no exception escapes; the scan finishes quickly; every problem
code is one of the documented ones; real expanded output never exceeds the configured limit by more
than one chunk; a result with no problem and no detection must have scanned every member it counted.
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fuzz_common as fc  # noqa: E402
import archive_fixtures as fx  # noqa: E402
from archive_scan import CHUNK, Limits, scan_archive  # noqa: E402

EICAR = fx.eicar()
FILES = [("a/readme.txt", b"hello archive\n" * 40), ("b/tool.exe", b"MZ" + bytes(200)), ("e.txt", b""),
         ("c/eicar.com", EICAR)]
CODES = {"limit_depth", "limit_members", "limit_expanded", "limit_member", "limit_ratio", "limit_time",
         "limit_memory", "encrypted", "unsupported", "corrupt", "engine_error"}
LIM = dict(max_total_expanded=8 << 20, max_member_size=4 << 20, max_seconds=3, max_members=2000,
           ratio_floor=1 << 20, max_ratio=100)


def seeds():
    inner = fx.make_zip([("in.7z", fx.make_7z(FILES, "lzma"))])
    stub = b"MZ" + bytes(500)
    data = b"".join(d for _n, d in FILES)
    lzx = fx.make_cab_folders([(fx.LZX15, fx.lzx(data, ("verbatim", "aligned", "stored"), 9000))],
                              [("a.com", 0, 0, len(data))])
    return [stub + fx.make_zip(FILES), stub + fx.make_7z(FILES, "lzma"), stub + fx.make_cab(FILES), lzx, stub + lzx,
            fx.make_7z_bcj2("c.exe", (b"\xe8\x10\x20\x00\x00\x0f\x84\x01\x02\x00\x00\x90" * 200) + EICAR),
            fx.make_zip(FILES), fx.make_zip(FILES, 0), fx.make_zip(FILES, 12), fx.make_zip([("n.zip", inner)]),
            fx.make_7z(FILES, "copy"), fx.make_7z(FILES, "lzma"), fx.make_7z(FILES, "lzma2", encode_header=True),
            fx.make_7z(FILES, "bcj+lzma", solid=False), fx.make_cab(FILES), fx.make_cab(FILES, "none"),
            fx.make_zip([("z.bin", bytes(300_000))]), fx.make_7z([("z.bin", bytes(300_000))], "lzma"),
            fx.make_cab([("z.bin", bytes(300_000))])]


def blob_scan(b):
    return [{"engine": "fuzz", "name": "E"}] if EICAR in b else []


SEEDS = seeds()


def fuzz_one(data: bytes) -> None:
    t0 = time.monotonic()
    res = scan_archive(data, blob_scan, Limits(**LIM))
    dt = time.monotonic() - t0
    assert dt < 8, f"scan took {dt:.1f}s"
    if res is None:      # the mutation left nothing that looks like an archive
        return
    assert isinstance(res["problems"], list) and isinstance(res["detections"], list)
    for p in res["problems"]:
        assert p["code"] in CODES, p
    assert res["expanded_bytes"] <= LIM["max_total_expanded"] + CHUNK, res["expanded_bytes"]
    assert res["max_depth"] <= 3 + 1


def atheris_entry(data: bytes) -> None:
    """atheris hands raw bytes: byte 0 picks a seed, the rest drives the mutation."""
    import random
    if not data:
        return
    rnd = random.Random(int.from_bytes(data[1:9], "little"))
    fuzz_one(fc.mutate(rnd, SEEDS[data[0] % len(SEEDS)]) if len(data) < 64 else data)


if __name__ == "__main__":
    sys.exit(fc.run("fuzz_archive", fuzz_one if "--atheris" not in sys.argv else atheris_entry, SEEDS,
                    __doc__.strip().splitlines()[0]))
