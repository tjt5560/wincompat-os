#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Fuzz target: broker.json config parsing and SIGHUP fail-closed reload.

Three layers, all fed mutated bytes:
  1. wcos_dbus.Config.parse(data)          -> valid Config satisfying every invariant, or ValueError; never anything else
  2. wcos_dbus.read_config(path)           -> rejects > CONFIG_MAX bytes, matches Config.parse, never leaks fds
  3. SecurityService.reload_config()       -> returns ("reloaded"|"rejected", str), never raises; rejected reloads
                                              leave the previous Config and VerdictCache objects untouched (fail closed)
"""
import atexit
import json
import math
import os
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PROTO = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, PROTO)
import fuzz_common as fc  # noqa: E402
import wcos_dbus as wd  # noqa: E402

with open(os.path.join(PROTO, "dbus", "broker.example.json"), "rb") as _f:
    EXAMPLE = _f.read()

FULL_DOC = {
    "allow_uids": [0, 1000, 65534],
    "allow_gids": [0, 100, 1000],
    "broker_uid": 1000,
    "max_file_size": 268435456,
    "max_pending": 8,
    "queue_timeout": 5.0,
    "ready_wait": 20.0,
    "engine_timeout": 20.0,
    "cache_entries": 4096,
    "rules": ["/etc/wcos/rules.yar"],
    "hashes": "/etc/wcos/hashes.json",
    "defs_version": "local-0123456789abcdef",
    "exclusions": {"paths": ["/var/cache/build"], "extensions": [".pdb"], "app_ids": ["builder"]},
}


def structured_variants() -> list[bytes]:
    """Field-level mutations so the byte mutator starts near valid JSON."""
    odd = [
        None, True, False, 0, -1, 1, 2**32 - 1, 2**32, 10**400, 1.5, -0.1,
        "", "x", "bad\x00path", [], {}, [[]], [0, -1], [0, True], [0, 2**32],
        ["ok", "nul\x00"], [123],
    ]
    out = [
        EXAMPLE,
        json.dumps(FULL_DOC).encode(),
        json.dumps(FULL_DOC, separators=(",", ":")).encode(),
        b"{}",
        b"[]",
        b"",
        b"null",
        b'{"allow_uids": [0], "allow_uids": [1]}',
        b'{"queue_timeout": NaN}',
        b'{"ready_wait": Infinity}',
        b'{"engine_timeout": -Infinity}',
        b'{"queue_timeout": 1e500}',
        b'{"allow_uid": [0]}',
        b'{"exclusions": {"paths": ["/"]}}',
        b'{"exclusions": {"paths": ["/var/../etc"]}}',
        b'{"exclusions": {"extensions": ["*.exe"]}}',
        b'{"exclusions": {"app_ids": ["unknown"]}}',
        b'{"exclusions": {"bogus": []}}',
        b'{"defs_version": "\xff\xfe"}',
        b'{"allow_uids": ' + b"[" * 250 + b"]" * 250 + b"}",
        b'{"allow_uids": [' + b" " * (wd.CONFIG_MAX + 8) + b"]}",
    ]
    for k in FULL_DOC:
        for v in odd:
            out.append(json.dumps({**FULL_DOC, k: v}).encode())
        out.append(json.dumps({kk: vv for kk, vv in FULL_DOC.items() if kk != k}).encode())
    return out


SEEDS = structured_variants()

_TMP = tempfile.mkdtemp(prefix="wcos-fuzz-broker-cfg-")
atexit.register(shutil.rmtree, _TMP, True)
_CFG_PATH = os.path.join(_TMP, "broker.json")


class StubEngine:
    def __init__(self):
        self.rules = []
        self.hashes = None
        self.timeout = 20.0
        self.max_file_mb = 256


def open_fds() -> int:
    return len(os.listdir("/proc/self/fd"))


def check_config(c: wd.Config) -> None:
    assert isinstance(c, wd.Config)
    assert isinstance(c.allow_uids, set) and all(type(x) is int and 0 <= x < 2**32 for x in c.allow_uids)
    assert isinstance(c.allow_gids, set) and all(type(x) is int and 0 <= x < 2**32 for x in c.allow_gids)
    assert type(c.broker_uid) is int and 0 <= c.broker_uid < 2**32
    assert type(c.max_file_size) is int and c.max_file_size >= 0
    assert type(c.max_pending) is int and c.max_pending >= 0
    assert type(c.cache_entries) is int and c.cache_entries >= 0
    for k in ("queue_timeout", "ready_wait", "engine_timeout"):
        v = getattr(c, k)
        assert type(v) is float and math.isfinite(v) and v >= 0.0
    assert isinstance(c.rules, list) and all(isinstance(x, str) and "\x00" not in x for x in c.rules)
    assert c.hashes is None or (isinstance(c.hashes, str) and "\x00" not in c.hashes)
    assert c.defs_version is None or (isinstance(c.defs_version, str) and "\x00" not in c.defs_version)


def same_config(a: wd.Config, b: wd.Config) -> bool:
    return all(getattr(a, k) == getattr(b, k) for k in wd.Config.FIELDS)


def fuzz_one(data: bytes) -> None:
    t0 = time.monotonic()
    before_fds = open_fds()

    # Layer 1: Config.parse
    parsed = None
    try:
        parsed = wd.Config.parse(data)
    except ValueError:
        pass
    else:
        check_config(parsed)

    # Layer 2: read_config on a regular file
    with open(_CFG_PATH, "wb") as f:
        f.write(data)
    read_cfg = None
    try:
        read_cfg = wd.read_config(_CFG_PATH)
    except ValueError:
        pass
    else:
        assert len(data) <= wd.CONFIG_MAX, "read_config accepted file larger than CONFIG_MAX"
        check_config(read_cfg)

    if len(data) <= wd.CONFIG_MAX:
        assert (parsed is None) == (read_cfg is None), "Config.parse and read_config disagreed"
        if parsed is not None:
            assert same_config(parsed, read_cfg)
    else:
        assert read_cfg is None, "read_config must reject files larger than CONFIG_MAX"

    # Layer 3: SecurityService.reload_config fail-closed invariant
    initial = wd.Config(allow_uids=[1000], max_pending=4, cache_entries=16)
    svc = wd.SecurityService(initial, engine=StubEngine())
    svc.config_path = _CFG_PATH
    old_cfg, old_cache = svc.cfg, svc.cache
    status, detail = svc.reload_config()
    assert status in ("reloaded", "rejected") and isinstance(detail, str)
    if read_cfg is None:
        assert status == "rejected"
        assert svc.cfg is old_cfg and svc.cache is old_cache
    else:
        assert status == "reloaded"
        check_config(svc.cfg)
        assert same_config(svc.cfg, read_cfg)
        assert svc.engine.timeout == read_cfg.engine_timeout
        assert svc.cache.entries == read_cfg.cache_entries

    assert open_fds() <= before_fds, "file descriptor leak"
    assert time.monotonic() - t0 < 5.0, "config parser took too long"


def atheris_entry(data: bytes) -> None:
    import random
    if not data:
        return
    if len(data) < 64:
        rnd = random.Random(int.from_bytes(data[1:9], "little"))
        data = fc.mutate(rnd, SEEDS[data[0] % len(SEEDS)])
    fuzz_one(data)


if __name__ == "__main__":
    sys.exit(fc.run(
        "fuzz_broker_config",
        fuzz_one if "--atheris" not in sys.argv else atheris_entry,
        SEEDS,
        __doc__.strip().splitlines()[0],
    ))
