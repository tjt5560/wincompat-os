#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""M2 fuzz target for fanotify / BPF-LSM event parsing and Wine process-map consumer."""
import io
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import event_consumer as ec
import fuzz_common

MAX_MAP = 16

SEEDS = [
    json.dumps({
        "schema": "wcos.security.event.v1",
        "source": "bpf_lsm",
        "kind": "exec",
        "ts": 1700000000.0,
        "pid": 1001,
        "ppid": 100,
        "uid": 1000,
        "comm": "wine64-preloader",
        "path": "/home/user/.wine/drive_c/app.exe",
        "wine": {
            "pid": 1001,
            "prefix": "/home/user/.wine",
            "wineserver_pid": 900,
            "pe_path": "C:\\app.exe",
        },
    }).encode("utf-8") + b"\n",
    json.dumps({
        "schema": "wcos.security.event.v1",
        "source": "fanotify",
        "kind": "close_write",
        "ts": 1700000001.5,
        "pid": 1001,
        "uid": 1000,
        "path": "/home/user/Documents/report.docx",
    }).encode("utf-8") + b"\n",
    json.dumps({
        "schema": "wcos.security.event.v1",
        "source": "fanotify",
        "kind": "open_exec_perm",
        "ts": 1700000002.0,
        "pid": 1002,
        "uid": 1000,
        "path": "/tmp/dropper.exe",
    }).encode("utf-8") + b"\n",
    json.dumps({
        "schema": "wcos.security.event.v1",
        "source": "bpf_lsm",
        "kind": "fork",
        "ts": 1700000003.0,
        "pid": 1001,
        "child_pid": 1002,
        "uid": 1000,
    }).encode("utf-8") + b"\n" + json.dumps({
        "schema": "wcos.security.event.v1",
        "source": "bpf_lsm",
        "kind": "exit",
        "ts": 1700000004.0,
        "pid": 1002,
        "uid": 1000,
    }).encode("utf-8") + b"\n",
    b"{}\n[]\nnull\n123\n\"str\"\n\x00\xff\xfe\n",
]


def fuzz_one(data: bytes) -> None:
    # 1) Single-line parser: must either return a normalized dict or raise ValueError.
    try:
        rec = ec.parse_producer_line(data)
    except ValueError:
        pass
    else:
        assert isinstance(rec, dict), f"expected dict, got {type(rec)}"
        assert "source" in rec and "kind" in rec

    # 2) Full streaming consumer with bounded WineProcessMap.
    consumer = ec.EventConsumer(max_wine_entries=MAX_MAP)
    summary = consumer.consume_jsonl_stream(io.BytesIO(data))
    assert isinstance(summary, dict)
    assert len(consumer.wine_map) <= MAX_MAP, f"WineProcessMap exceeded cap: {len(consumer.wine_map)} > {MAX_MAP}"
    assert summary["records"] >= 0
    assert summary["malformed_lines"] >= 0
    assert summary["alerts_emitted"] >= 0
    assert summary["wine_tracked"] == len(consumer.wine_map)


if __name__ == "__main__":
    raise SystemExit(fuzz_common.run(
        "fuzz_event_consumer",
        fuzz_one,
        SEEDS,
        description="Fuzz fanotify/BPF-LSM event parsing and Wine process-map consumer",
        default_iterations=2500,
        default_max_seconds=15.0,
    ))
