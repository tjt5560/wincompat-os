#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""M2 fuzz target for the clean-room AMSI-compatible broker stub."""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import amsi_stub as amsi
import fuzz_common

EICAR = b"".join((
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}",
    b"$EICAR-STANDARD-",
    b"ANTIVIRUS-TEST-FILE!$H+H*",
))

SEEDS = [
    b"\x00PowerShell\x00script.ps1\x00Write-Host 'hello'",
    b"\x01WineScript\x00test.vbs\x00" + EICAR,
    b"\x02bad\r\n\x00app\x00../../etc/passwd\x00" + b"A" * 128,
    b"\x03app\x00content\x00" + json.dumps({"verdict": "clean", "detections": []}).encode("utf-8"),
    b"\x04app\x00content\x00" + json.dumps({"verdict": "malicious", "detections": [{"rule": "EICAR"}]}).encode("utf-8"),
    b"\x05app\x00content\x00" + json.dumps({"verdict": "error", "error": "timeout"}).encode("utf-8"),
    b"\x06\xff\xfe\x00\x00" + b"\x00" * 64,
]


def _check_verdict_invariants(v: amsi.AmsiScanVerdict) -> None:
    assert isinstance(v, amsi.AmsiScanVerdict)
    d = v.to_dict()
    assert isinstance(d, dict)
    for field in ("app_name", "content_name"):
        val = d[field]
        assert isinstance(val, str)
        assert "\x00" not in val and "\r" not in val and "\n" not in val
        assert len(val) <= 256
    assert isinstance(v.allowed, bool)
    assert isinstance(v.amsi_result, int)
    assert amsi.amsi_result_is_blocked(v.amsi_result) == (not v.allowed)


def fuzz_one(data: bytes) -> None:
    mode = (data[0] % 6) if data else 0
    rest = data[1:] if len(data) > 1 else b""
    parts = rest.split(b"\x00", 2)
    app_name = parts[0].decode("utf-8", "replace") if len(parts) > 0 else ""
    content_name = parts[1].decode("utf-8", "replace") if len(parts) > 1 else ""
    payload = parts[2] if len(parts) > 2 else rest

    # 1) Fuzz _map_engine_reply directly with arbitrary JSON / non-dict objects.
    stub_noop = amsi.AmsiBrokerStub(scan_fn=lambda fd, label: {"verdict": "clean", "detections": []})
    try:
        parsed = json.loads(payload.decode("utf-8", "replace"))
    except Exception:
        parsed = payload.decode("utf-8", "replace")
    safe_app = amsi._sanitize_label(app_name, "amsi-app")
    safe_content = amsi._sanitize_label(content_name, "amsi-buffer")
    v_map = stub_noop._map_engine_reply(parsed, safe_app, safe_content, "sess-fuzz", True)
    _check_verdict_invariants(v_map)
    # Fail-closed invariant: only an explicit clean dict with empty list detections may ever allow.
    is_explicit_clean = (
        isinstance(parsed, dict)
        and parsed.get("verdict") == "clean"
        and isinstance(parsed.get("detections", []), list)
        and len(parsed.get("detections", [])) == 0
    )
    if not is_explicit_clean:
        assert v_map.allowed is False, f"fail-closed violated for reply={parsed!r}: {v_map!r}"

    # 2) Fuzz scan_buffer across engine behaviors (clean, malware, error, malformed, crash, oversize).
    if mode == 0:
        def engine(fd, label):
            return {"verdict": "clean", "detections": []}
        must_block = False
    elif mode == 1:
        def engine(fd, label):
            return {"verdict": "malicious", "detections": [{"rule": "FUZZ_RULE"}]}
        must_block = True
    elif mode == 2:
        def engine(fd, label):
            return {"verdict": "error", "error": "engine_unavailable"}
        must_block = True
    elif mode == 3:
        def engine(fd, label):
            return parsed
        must_block = not is_explicit_clean
    elif mode == 4:
        def engine(fd, label):
            raise RuntimeError("simulated broker crash")
        must_block = True
    else:
        def engine(fd, label):
            return {"verdict": "clean", "detections": []}
        must_block = len(payload) > 32

    max_bytes = 32 if mode == 5 else 65536
    stub = amsi.AmsiBrokerStub(scan_fn=engine, max_buffer_bytes=max_bytes)
    v_buf = stub.scan_buffer(payload, app_name=app_name, content_name=content_name)
    _check_verdict_invariants(v_buf)
    if must_block or len(payload) > max_bytes:
        assert v_buf.allowed is False, f"mode={mode} failed open: {v_buf!r}"

    # 3) Fuzz scan_memfd with a real sealed memfd (and invalid fd on mode 4).
    if mode == 4:
        v_fd = stub.scan_memfd(-1, app_name=app_name, content_name=content_name)
        _check_verdict_invariants(v_fd)
        assert v_fd.allowed is False
    else:
        fd, _sealed = amsi._create_sealed_memfd(payload[:4096])
        try:
            v_fd = stub.scan_memfd(fd, app_name=app_name, content_name=content_name)
            _check_verdict_invariants(v_fd)
            if must_block or len(payload[:4096]) > max_bytes:
                assert v_fd.allowed is False
        finally:
            os.close(fd)


if __name__ == "__main__":
    raise SystemExit(fuzz_common.run(
        "fuzz_amsi_stub",
        fuzz_one,
        SEEDS,
        description="Fuzz AMSI-compatible broker stub (label sanitization, reply mapping, fail-closed)",
        default_iterations=2500,
        default_max_seconds=15.0,
    ))
