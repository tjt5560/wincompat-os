#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only end-to-end check from synthetic security events to Security Center receipts."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
PRIVATE = (
    "192.0.2.44",
    "2001:db8::44",
    "8443",
    "synthetic-user",
    "private-tool",
    "person@example.invalid",
    "corrupt-private-marker",
)


class CheckError(Exception):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise CheckError(message)


def event(kind: str, pid: int = 100, **kw) -> dict:
    rec = {
        "schema": "wcos.security.event.v1",
        "ts": 1734470400,
        "source": "bpf_lsm",
        "kind": kind,
        "pid": pid,
        "app_id": "app-example.scope",
    }
    rec.update(kw)
    return rec


def encode(records: list) -> bytes:
    return b"".join(
        (r if isinstance(r, bytes) else json.dumps(r).encode("utf-8")) + b"\n"
        for r in records
    )


def no_private(data: bytes | str, label: str) -> None:
    text = data.decode("utf-8", errors="replace") if isinstance(data, bytes) else data
    for value in PRIVATE:
        require(value not in text, f"{label} contains private synthetic data")


def run_check() -> dict:
    checks: dict[str, bool] = {}
    result = {"result": "fail", "host_only": True, "checks": checks}
    try:
        with tempfile.TemporaryDirectory(prefix="wcos-event-receipts-check-") as td:
            base = Path(td).resolve()
            env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
            env.update({"HOME": str(base), "TMPDIR": str(base), "PYTHONDONTWRITEBYTECODE": "1"})

            def run(script: str, args: list[str], data: bytes = b"") -> subprocess.CompletedProcess:
                return subprocess.run(
                    [sys.executable, "-B", "-W", "error::ResourceWarning", str(HERE / script), *args],
                    input=data, cwd=str(base), env=env, capture_output=True, timeout=30, check=False,
                )

            def consume(store: Path, records: list, expected: int) -> dict:
                r = run("event_consumer.py", ["-", "--receipts-store", str(store)], encode(records))
                require(r.returncode == expected, f"event consumer exited {r.returncode}, expected {expected}")
                doc = json.loads(r.stdout)
                require(isinstance(doc, dict), "event consumer summary is not an object")
                require(doc.get("receipt_write_failures") == 0, "event consumer failed to write a receipt")
                return doc

            def status(store: Path) -> dict:
                args = ["--receipts-store", str(store)]
                for flag in ("broker-status", "defs-dir", "keys-dir", "quarantine-dir", "alerts-log", "exclusions-file"):
                    args.extend(["--" + flag, str(base / ("unused-" + flag))])
                before = store.read_bytes() if store.is_file() and not store.is_symlink() else None
                existed = os.path.lexists(store)
                r = run("security_center_status.py", args)
                require(r.returncode == 0, f"status command exited {r.returncode}")
                require(os.path.lexists(store) == existed, "status command created or removed the receipts store")
                if before is not None:
                    require(store.read_bytes() == before, "status command changed the receipts store")
                doc = json.loads(r.stdout)
                require(isinstance(doc, dict) and isinstance(doc.get("app_receipts"), dict),
                        "status report has no app receipts section")
                no_private(json.dumps(doc["app_receipts"]), "status receipts")
                return doc

            def degraded(store: Path, reason: str) -> None:
                doc = status(store)
                section = doc["app_receipts"]
                require(doc.get("overall") == "degraded", "overall status is not degraded")
                require(reason in doc.get("reasons", []), f"status does not report {reason}")
                require(
                    section.get("status") == "degraded"
                    and section.get("reason") == reason
                    and section.get("fail_closed") is True
                    and section.get("read_only") is True
                    and section.get("receipts") == []
                    and section.get("total_count") == 0
                    and section.get("returned_count") == 0
                    and section.get("by_event_type") == {}
                    and section.get("by_outcome") == {},
                    f"receipts section is not fail-closed for {reason}",
                )

            def healthy(store: Path, expected: list[dict]) -> None:
                doc = status(store)
                section = doc["app_receipts"]
                require(section.get("status") == "ok" and section.get("fail_closed") is False,
                        "valid receipts are not reported as ok")
                require(not any(str(r).startswith("app_receipts_") for r in doc.get("reasons", [])),
                        "valid receipts added a degraded reason")
                require(section.get("total_count") == len(expected), "unexpected receipt count")
                rows = section.get("receipts")
                require(isinstance(rows, list) and len(rows) == len(expected), "unexpected displayed receipts")
                for want in expected:
                    require(any(all(row.get(k) == v for k, v in want.items()) for row in rows),
                            "expected receipt is missing from status")

            store = base / "receipts" / "receipts.jsonl"
            invalid = [
                b"{broken",
                event("connect", schema="wrong"),
                event("connect", pid=0),
                event("connect", dst_addr="192.0.2.44", dst_port=0, proto="tcp"),
                event("connect", dst_addr="192.0.2.44"),
                event("connect", unknown_field="synthetic"),
            ]
            summary = consume(store, invalid, 0)
            require(summary.get("malformed_lines") == len(invalid) and summary.get("receipts_written") == 0,
                    "invalid events were not all rejected")
            require(not store.parent.exists(), "invalid events created a receipts store")
            degraded(store, "app_receipts_missing")
            checks["invalid_events_create_nothing"] = True
            checks["missing_store_degraded"] = True

            valid = [
                event("connect", dst_addr="192.0.2.44", dst_port=8443, proto="tcp"),
                event("connect", pid=101, ts=1734470401, app_id="person@example.invalid",
                      dst_addr="2001:db8::44", dst_port=8443, proto="udp"),
                event("exec", pid=200, ts=1734470402,
                      exe="/home/synthetic-user/Downloads/private-tool",
                      path="/home/synthetic-user/Downloads/private-tool"),
            ]
            summary = consume(store, valid, 1)
            require(summary.get("records") == 3 and summary.get("receipts_written") == 3
                    and summary.get("malformed_lines") == 0 and summary.get("alerts_emitted") == 1,
                    "valid events did not produce the expected receipts")
            saved = store.read_bytes()
            no_private(saved, "receipts store")
            expected = [
                {"app_id": "app-example.scope", "event_type": "network_egress", "outcome": "info",
                 "summary": "Network connection attempt (TCP, destination redacted)"},
                {"app_id": "unknown", "event_type": "network_egress", "outcome": "info",
                 "summary": "Network connection attempt (UDP, destination redacted)"},
                {"app_id": "app-example.scope", "event_type": "file_touch_summary", "outcome": "info",
                 "summary": "Behavioural alert WCOS-BEH-003 (severity: medium)"},
            ]
            healthy(store, expected)
            checks["redacted_receipts_in_status"] = True

            summary = consume(store, invalid, 0)
            require(summary.get("malformed_lines") == len(invalid) and summary.get("receipts_written") == 0,
                    "invalid events were not all rejected for an existing store")
            require(store.read_bytes() == saved, "invalid events changed the existing receipts store")
            healthy(store, expected)
            checks["invalid_events_preserve_store"] = True

            # The status reader must also redact private text already present in a stored receipt.
            first = json.loads(saved.splitlines()[0])
            first["summary"] = "Synthetic /home/synthetic-user 192.0.2.44 person@example.invalid"
            redaction = base / "redaction.jsonl"
            redaction.write_text(json.dumps(first) + "\n", encoding="utf-8")
            doc = status(redaction)
            section = doc["app_receipts"]
            require(section.get("status") == "ok" and section.get("total_count") == 1,
                    "status did not read the stored receipt for redaction")
            text = section["receipts"][0].get("summary", "")
            require(all(marker in text for marker in ("<redacted-path>", "<redacted-ip>", "<redacted-email>")),
                    "status did not redact stored receipt text")
            checks["stored_receipt_text_redacted"] = True

            corrupt = base / "corrupt.jsonl"
            for data in (
                b"{corrupt-private-marker\n",
                saved + b"{corrupt-private-marker\n",
                b'{"schema":"wrong"}\n',
                b"\xff\xfe\n",
            ):
                corrupt.write_bytes(data)
                degraded(corrupt, "app_receipts_invalid")
            checks["corrupt_store_degraded"] = True

            link = base / "link.jsonl"
            link.symlink_to(store)
            degraded(link, "app_receipts_invalid")
            require(store.read_bytes() == saved, "symlinked receipts target changed")
            checks["symlinked_store_degraded"] = True

            healthy(store, expected)
            checks["restored_store_readable"] = True
        result["result"] = "pass"
    except (CheckError, OSError, ValueError, KeyError, IndexError, TypeError, subprocess.SubprocessError) as exc:
        result["error"] = str(exc) if isinstance(exc, CheckError) else f"check failed: {type(exc).__name__}"
    return result


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.parse_args(argv)
    result = run_check()
    print(json.dumps(result, sort_keys=True))
    return 0 if result["result"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
