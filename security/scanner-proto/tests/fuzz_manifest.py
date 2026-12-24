#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Fuzz target: signed-definition manifest, signature file and key file parsers.

Layers, all fed mutated bytes:
  1. definitions.parse_manifest / parse_sig_file / parse_key_file  -> a value, or DefinitionsError; nothing else
  2. verify_and_parse(mutated manifest, original signature)        -> must NEVER succeed unless the bytes are unchanged
  3. verify_and_parse(mutated manifest, fresh valid signature)     -> accepted manifests must satisfy every schema rule
"""
import base64
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fuzz_common as fc  # noqa: E402
import definitions as d  # noqa: E402
import defs_fixtures as fx  # noqa: E402

KEY = fx.TestKey(use_openssl=d._backend_name() != "cryptography")
KEYS = {KEY.key_id: KEY.pub}
import tempfile  # noqa: E402
_T = tempfile.mkdtemp(prefix="wcos-fuzz-manifest-")
fx.make_set(_T, KEY, sequence=7)
with open(os.path.join(_T, "manifest.json"), "rb") as f:
    MANIFEST = f.read()
with open(os.path.join(_T, "manifest.sig"), "rb") as f:
    SIG = f.read()
import shutil  # noqa: E402
shutil.rmtree(_T, ignore_errors=True)
KEYFILE = ("ed25519 " + base64.b64encode(KEY.pub).decode() + "\n").encode()
COMPACT = json.dumps(json.loads(MANIFEST), separators=(",", ":")).encode()
DEEP = b'{"format":' + b"[" * 200 + b"]" * 200 + b"}"


def structured_variants():
    """Field-level mutations so the byte mutator starts near valid, not at garbage."""
    base = json.loads(MANIFEST)
    odd = [None, True, False, 0, -1, 1, 2 ** 31, 2 ** 53, 2 ** 53 + 1, 1.5, "", "x", "0" * 64, "A" * 64, [], {}, [[]], "rules/../x.yar", "/x"]
    out = []
    for k in base:
        if k == "files":
            continue
        for v in odd:
            out.append(json.dumps({**base, k: v}).encode())
        out.append(json.dumps({kk: vv for kk, vv in base.items() if kk != k}).encode())
    for k in base["files"][0]:
        for v in odd:
            f0 = {**base["files"][0], k: v}
            out.append(json.dumps({**base, "files": [f0] + base["files"][1:]}).encode())
    out.append(json.dumps({**base, "extra": 1}).encode())
    out.append(json.dumps({**base, "files": base["files"] + base["files"][:1]}).encode())
    return out


SEEDS = [MANIFEST, COMPACT, SIG, KEYFILE, DEEP, b"{}", b"[]", b"", b"null",
         json.dumps({**json.loads(MANIFEST), "files": json.loads(MANIFEST)["files"] * 20}).encode()] + structured_variants()


def sig_for(manifest: bytes) -> bytes:
    return f"{d.SIG_MAGIC} {KEY.key_id} {base64.b64encode(KEY.sign(d.DOMAIN + manifest)).decode()}\n".encode()


def check_manifest(m: dict) -> None:
    assert m["format"] == 1 and m["type"] == "wcos-definitions"
    assert type(m["sequence"]) is int and 1 <= m["sequence"] <= d.MAX_SEQUENCE
    assert d.KEY_ID_RE.match(m["key_id"]) and m["key_id"] == KEY.key_id
    assert d.parse_ts(m["created"]) < d.parse_ts(m["expires"])
    assert 1 <= len(m["files"]) <= d.MAX_FILES and len({f["path"] for f in m["files"]}) == len(m["files"])
    assert "hashes.json" in {f["path"] for f in m["files"]}
    for f in m["files"]:
        assert d.PATH_RE.match(f["path"]) and ".." not in f["path"] and not f["path"].startswith("/")
        assert type(f["size"]) is int and 0 <= f["size"] <= d.MAX_FILE_SIZE
        assert len(f["sha256"]) == 64 and set(f["sha256"]) <= set("0123456789abcdef")


def expect(fn, *a):
    """Return fn(*a), or None if it rejected the input the documented way. Anything else propagates."""
    try:
        return fn(*a)
    except d.DefinitionsError as e:
        assert e.code and isinstance(str(e), str)
        return None


def fuzz_one(data: bytes) -> None:
    t0 = time.monotonic()
    m = expect(d.parse_manifest, data)
    if m is not None:
        check_manifest_shape(m)
    expect(d.parse_sig_file, data)
    expect(d.parse_key_file, data)
    # a signature over the original must not validate any other bytes
    if data != MANIFEST:
        assert expect(d.verify_and_parse, data, SIG, KEYS) is None
    # a valid signature over the mutated bytes: accepted manifests are well-formed, rejections are DefinitionsError
    if len(data) <= 200_000:
        m = expect(d.verify_and_parse, data, sig_for(data), KEYS)
        if m is not None:
            check_manifest(m)
    # a mutated signature file over the original manifest must never verify
    if data != SIG:
        assert expect(d.verify_and_parse, MANIFEST, data, KEYS) is None
    assert time.monotonic() - t0 < 5, "parser took too long"


def check_manifest_shape(m: dict) -> None:
    assert isinstance(m, dict) and isinstance(m["files"], list) and m["format"] == 1


def atheris_entry(data: bytes) -> None:
    import random
    if not data:
        return
    rnd = random.Random(int.from_bytes(data[1:9], "little"))
    fuzz_one(fc.mutate(rnd, SEEDS[data[0] % len(SEEDS)]) if len(data) < 64 else data)


if __name__ == "__main__":
    # 30000 inputs stays the target; a 20 s wall-clock cap keeps a slow host (e.g. the openssl CLI backend,
    # about 3 process spawns per input) from eating the smoke entry's 120 s timeout. The input count and
    # rate are always printed, and a rate below 1000/s prints a WARN line, so a slowdown stays visible.
    sys.exit(fc.run("fuzz_manifest", fuzz_one if "--atheris" not in sys.argv else atheris_entry, SEEDS,
                    __doc__.strip().splitlines()[0], default_max_seconds=20.0, report_rate=True,
                    warn_below_rate=1000,
                    warn_hint="check the Ed25519 backend (WCOS_ED25519_BACKEND; the openssl CLI fallback "
                              "spawns a process per signature and verification)"))
