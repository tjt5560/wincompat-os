# SPDX-License-Identifier: MPL-2.0
"""M2 BPF-LSM / fanotify event consumer & Wine process-map enricher (wcos.security.event.v1).

Implements docs/security/EVENT_PRODUCER_CONTRACT.md:
  - Strictly validates local wcos.security.event.v1 producer records.
  - Maintains an LRU-bounded WineProcessMap (pid, wineserver_pid, prefix, pe_path)
    with fork inheritance and exit cleanup.
  - Adapts native Linux and Wine events into ProcessEvent records for
    BehaviouralEvaluator and behavioural_cli.py (Security Center UI v1).
  - Local-only, zero network I/O, bounded memory under high-volume event streams.
"""
from __future__ import annotations

import argparse
import collections
import contextlib
import dataclasses
import fcntl
import hashlib
import importlib.util
import ipaddress
import json
import logging
import math
import os
import posixpath
import re
import stat
import sys
import tempfile
from pathlib import Path
from typing import BinaryIO

import behavioural_cli as bcli
import behavioural_rules as br

_PII_PATH_RE = re.compile(
    r"(?:(?:/home|/Users|/run/media|/media|/mnt)/[^/\\\s'\"`:;,\)\]]+|/root(?:[/\\][^/\\\s'\"`:;,\)\]]+)?(?![A-Za-z0-9_-])|[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s'\"`:;,\)\]]+)",
    re.IGNORECASE,
)


def _scrub_user_path(text: object) -> str:
    def _core(text: object) -> str:
        return _PII_PATH_RE.sub("/<user-dir>", str(text))
    out = str(text)
    if "%" in out or "\\" in out or "&" in out:
        def _pct_tok(m: re.Match[str]) -> str:
            tok = m.group(0)
            if "%" not in tok and "\\" not in tok and "&" not in tok:
                return tok
            dec = tok
            for _ in range(3):
                nxt = re.sub(r"%(?:[uU]00)?([0-9A-Fa-f]{2})", lambda hm: chr(int(hm.group(1), 16)) if 0x21 <= int(hm.group(1), 16) <= 0x7E else hm.group(0), dec)
                if "&" in nxt:
                    nxt = re.sub(r"(?i)&#(?:92|x5c);|&bsol;", "\\\\", nxt)
                    nxt = re.sub(r"(?i)&#(?:47|x2f);|&sol;", "/", nxt)
                if nxt == dec:
                    break
                dec = nxt
            sub = _core(dec)
            if sub != dec:
                return sub
            if "\\" in dec:
                norm = dec.replace("\\", "/")
                sub_norm = _core(norm)
                if sub_norm != norm:
                    return sub_norm
            return tok
        out = re.sub(r"\S+", _pct_tok, out)
    return _core(out)


def _assert_writable_parent(path: str) -> None:
    parent = os.path.dirname(os.path.abspath(path)) or "/"
    cur = parent
    while True:
        try:
            st = os.lstat(cur)
            break
        except FileNotFoundError:
            nxt = os.path.dirname(cur)
            if nxt == cur:
                raise PermissionError(f"parent directory does not exist: {_scrub_user_path(parent)}")
            cur = nxt
    if not stat.S_ISDIR(st.st_mode) or (st.st_mode & 0o222) == 0:
        raise PermissionError(f"read-only or unwritable output directory: {_scrub_user_path(cur)}")
    is_ro = False
    try:
        sv = os.statvfs(cur)
        f_flag = getattr(sv, "f_flag", None)
        if isinstance(f_flag, int) and (f_flag & getattr(os, "ST_RDONLY", 1)):
            is_ro = True
    except OSError:
        pass
    if is_ro:
        raise PermissionError(f"read-only filesystem for output directory: {_scrub_user_path(cur)}")
    if not os.access(cur, os.W_OK | os.X_OK):
        raise PermissionError(f"read-only or unwritable output directory: {_scrub_user_path(cur)}")


SCHEMA_V1 = "wcos.security.event.v1"
VALID_SOURCES = frozenset({"bpf_lsm", "fanotify"})
VALID_PRODUCER_KINDS = frozenset({
    "exec", "fork", "exit", "rename", "unlink", "connect", "write", "open_exec_perm",
})
ALLOWED_PRODUCER_KEYS = frozenset({
    "schema", "seq", "ts", "source", "kind", "pid", "ppid", "uid",
    "app_id", "exe", "path", "dst_path", "bytes_written", "ring_drops", "wine", "process_start_time", "boot_id",
})
_BOOT_ID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
ALLOWED_WINE_KEYS = frozenset({"pid", "wineserver_pid", "prefix", "pe_path"})


@dataclasses.dataclass(frozen=True)
class WineProcessInfo:
    """Wine process-map attribution entry for one Linux PID."""
    pid: int
    wineserver_pid: int
    prefix: str
    pe_path: str

    def app_id(self) -> str:
        cleaned = "".join(ch for ch in self.pe_path if ord(ch) >= 0x20 and ord(ch) != 0x7F)
        norm = cleaned.replace("\\", "/")
        base = posixpath.basename(norm).strip().lower()
        if not base:
            base = "unknown.exe"
        return f"wine:{base}"[:64]


class WineProcessMap:
    """LRU-bounded process map attributing Wine PIDs to prefix, wineserver, and PE path."""

    def __init__(self, max_entries: int = 1024):
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 1 or max_entries > 65536:
            raise ValueError("max_entries must be between 1 and 65536")
        self.max_entries = max_entries
        self._entries: collections.OrderedDict[int, WineProcessInfo] = collections.OrderedDict()
        self.evictions = 0

    def __len__(self) -> int:
        return len(self._entries)

    def get(self, pid: int) -> WineProcessInfo | None:
        info = self._entries.get(pid)
        if info is not None:
            self._entries.move_to_end(pid)
        return info

    def put(self, info: WineProcessInfo) -> None:
        if isinstance(info.pid, bool) or not isinstance(info.pid, int) or info.pid < 1:
            raise ValueError("wine process pid must be a positive integer")
        if info.pid in self._entries:
            self._entries.move_to_end(info.pid)
        elif len(self._entries) >= self.max_entries:
            self._entries.popitem(last=False)
            self.evictions += 1
        self._entries[info.pid] = info

    def inherit_fork(self, parent_pid: int, child_pid: int) -> WineProcessInfo | None:
        parent = self.get(parent_pid)
        if parent is None:
            return None
        child = WineProcessInfo(
            pid=child_pid,
            wineserver_pid=parent.wineserver_pid,
            prefix=parent.prefix,
            pe_path=parent.pe_path,
        )
        self.put(child)
        return child

    def remove(self, pid: int) -> bool:
        return self._entries.pop(pid, None) is not None


def _parse_wine_obj(raw: object, expected_pid: int) -> WineProcessInfo | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ValueError("field 'wine' must be an object or null")
    unknown = set(raw.keys()) - ALLOWED_WINE_KEYS
    if unknown:
        raise ValueError(f"unknown wine field(s): {sorted(unknown)}")
    for req in ("pid", "wineserver_pid", "prefix", "pe_path"):
        if req not in raw:
            raise ValueError(f"missing required wine field {req!r}")
    wpid = raw["pid"]
    ws_pid = raw["wineserver_pid"]
    if isinstance(wpid, bool) or not isinstance(wpid, int) or wpid <= 0:
        raise ValueError("wine.pid must be a positive integer")
    if wpid != expected_pid:
        raise ValueError(f"wine.pid ({wpid}) must match event pid ({expected_pid})")
    if isinstance(ws_pid, bool) or not isinstance(ws_pid, int) or ws_pid <= 0:
        raise ValueError("wine.wineserver_pid must be a positive integer")
    prefix = raw["prefix"]
    pe_path = raw["pe_path"]
    if (
        not isinstance(prefix, str)
        or not prefix
        or any(ord(c) < 0x20 or ord(c) == 0x7F for c in prefix)
    ):
        raise ValueError("wine.prefix must be a non-empty string without control chars")
    if not isinstance(pe_path, str) or any(ord(c) < 0x20 or ord(c) == 0x7F for c in pe_path):
        raise ValueError("wine.pe_path must be a string without control chars")
    return WineProcessInfo(
        pid=wpid,
        wineserver_pid=ws_pid,
        prefix=prefix[:br.MAX_PATH_LEN],
        pe_path=pe_path[:br.MAX_PATH_LEN],
    )


def parse_producer_record(obj: dict) -> dict:
    """Validate one parsed wcos.security.event.v1 dictionary."""
    if not isinstance(obj, dict):
        raise ValueError("producer record must be a dict")
    unknown = set(obj.keys()) - ALLOWED_PRODUCER_KEYS
    if unknown:
        raise ValueError(f"unknown producer field(s): {sorted(unknown)}")
    if obj.get("schema") != SCHEMA_V1:
        raise ValueError(f"schema must be {SCHEMA_V1!r}")
    source = obj.get("source")
    if not isinstance(source, str) or source not in VALID_SOURCES:
        raise ValueError(f"source must be one of {sorted(VALID_SOURCES)}")
    kind = obj.get("kind")
    if not isinstance(kind, str) or kind not in VALID_PRODUCER_KINDS:
        raise ValueError(f"kind must be one of {sorted(VALID_PRODUCER_KINDS)}")
    ts = obj.get("ts")
    if isinstance(ts, bool) or not isinstance(ts, (int, float)) or not math.isfinite(ts):
        raise ValueError("ts must be a finite number")
    pid = obj.get("pid")
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        raise ValueError("pid must be a positive integer")

    for int_key in ("seq", "ppid", "uid", "bytes_written", "ring_drops"):
        val = obj.get(int_key, 0)
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            raise ValueError(f"{int_key} must be a non-negative integer")
    if "process_start_time" in obj:
        start = obj["process_start_time"]
        if isinstance(start, bool) or not isinstance(start, int) or start < 0:
            raise ValueError("process_start_time must be a non-negative integer")
    if "boot_id" in obj:
        boot = obj["boot_id"]
        if not isinstance(boot, str) or not _BOOT_ID_RE.fullmatch(boot):
            raise ValueError("boot_id must be a lowercase UUID")
    for str_key in ("app_id", "exe", "path", "dst_path"):
        val = obj.get(str_key, "")
        if not isinstance(val, str) or any(ord(c) < 0x20 or ord(c) == 0x7F for c in val):
            raise ValueError(f"{str_key} must be a string without control chars")

    wine = _parse_wine_obj(obj.get("wine"), expected_pid=pid)
    return {
        "schema": SCHEMA_V1,
        "seq": obj.get("seq", 0),
        "ts": float(ts),
        "source": source,
        "kind": kind,
        "pid": pid,
        "ppid": obj.get("ppid", 0),
        "uid": obj.get("uid", 0),
        "app_id": obj.get("app_id", "unknown"),
        "exe": obj.get("exe", ""),
        "path": obj.get("path", ""),
        "dst_path": obj.get("dst_path", ""),
        "bytes_written": obj.get("bytes_written", 0),
        "ring_drops": obj.get("ring_drops", 0),
        "wine": wine,
    }


def parse_producer_line(raw: bytes, max_line_bytes: int = bcli.MAX_LINE_BYTES) -> dict:
    obj = bcli._loads_strict_object(raw, max_line_bytes=max_line_bytes)
    return parse_producer_record(obj)


_NETWORK_KEYS = ("dst_addr", "dst_port", "proto")


def _load_app_receipts():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "app_receipts.py")
    spec = importlib.util.spec_from_file_location("wcos_event_consumer_app_receipts", path)
    if spec is None or spec.loader is None:
        raise ImportError("cannot load app receipts module")
    mod = importlib.util.module_from_spec(spec)
    previous = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = previous
    return mod


def _receipt_record(raw_obj: dict) -> tuple[dict, dict | None]:
    """Validate a record and the optional documented network metadata."""
    if not isinstance(raw_obj, dict):
        return parse_producer_record(raw_obj), None
    present = [key for key in _NETWORK_KEYS if key in raw_obj]
    base = {key: value for key, value in raw_obj.items() if key not in _NETWORK_KEYS}
    rec = parse_producer_record(base)
    if not present:
        return rec, None
    if rec["kind"] != "connect" or rec["source"] != "bpf_lsm":
        raise ValueError("network metadata is only valid for bpf_lsm connect events")
    if len(present) != len(_NETWORK_KEYS):
        raise ValueError("connect metadata requires dst_addr, dst_port, and proto")
    addr = raw_obj["dst_addr"]
    port = raw_obj["dst_port"]
    proto = raw_obj["proto"]
    if not isinstance(addr, str) or "%" in addr:
        raise ValueError("dst_addr must be an IP address")
    try:
        ipaddress.ip_address(addr)
    except ValueError:
        raise ValueError("dst_addr must be an IP address") from None
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("dst_port must be an integer between 1 and 65535")
    if not isinstance(proto, str) or proto not in ("tcp", "udp"):
        raise ValueError("proto must be tcp or udp")
    return rec, {"proto": proto, "port": port}


def _receipt_app(ar, app_id: str) -> tuple[str, str]:
    value = app_id or "unknown"
    if value.startswith("wine:"):
        value = "wine." + value[5:]
    value = value.strip().lower()
    if ar.scrub_text(value, max_len=ar.MAX_LABEL_LEN) != value:
        value = "unknown"
    try:
        aid = ar.normalize_app_id(value)
    except ValueError:
        aid = "unknown"
    return aid, aid


WINE_MAPPING_SCHEMA = "wcos.wine.mapping.v1"
WINE_MAPPING_MAX_BYTES = 1024 * 1024
WINE_MAPPING_MAX_ENTRIES = 4096


def _mapping_int(value: object, name: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"wine mapping {name} must be an integer >= {minimum}")
    return value


def _mapping_text(value: object, name: str) -> str:
    if not isinstance(value, str) or not value or len(value) > br.MAX_PATH_LEN:
        raise ValueError(f"wine mapping {name} must be a non-empty bounded string")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        raise ValueError(f"wine mapping {name} contains control characters")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError(f"wine mapping {name} is not valid UTF-8") from None
    return value


def _mapping_time(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("wine mapping validity time must be a finite non-negative number")
    try:
        result = float(value)
    except OverflowError:
        raise ValueError("wine mapping validity time is out of range") from None
    if not math.isfinite(result) or result < 0:
        raise ValueError("wine mapping validity time must be a finite non-negative number")
    return result


def _read_private_mapping(path: str | os.PathLike) -> bytes:
    value = os.fspath(path)
    if not isinstance(value, str) or not value or any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        raise ValueError("invalid wine mapping path")
    if ".." in value.split("/"):
        raise ValueError("wine mapping path must not contain '..'")
    absolute = value if value.startswith("/") else os.path.join(os.getcwd(), value)
    parts = [part for part in absolute.split("/") if part not in ("", ".")]
    if not parts:
        raise ValueError("invalid wine mapping path")
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    trusted = {0, os.geteuid()}
    fd = os.open("/", directory_flags)
    try:
        for part in parts[:-1]:
            next_fd = os.open(part, directory_flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        parent = os.fstat(fd)
        if parent.st_uid not in trusted or stat.S_IMODE(parent.st_mode) != 0o700:
            raise ValueError("wine mapping directory must be private (0700) and owned by root or the current user")
        file_fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd)
        try:
            st = os.fstat(file_fd)
            if (not stat.S_ISREG(st.st_mode) or st.st_uid not in trusted
                    or stat.S_IMODE(st.st_mode) != 0o600 or st.st_nlink != 1):
                raise ValueError("wine mapping must be a private regular file (0600) owned by root or the current user")
            chunks = []
            total = 0
            while total <= WINE_MAPPING_MAX_BYTES:
                chunk = os.read(file_fd, min(65536, WINE_MAPPING_MAX_BYTES + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            if total > WINE_MAPPING_MAX_BYTES:
                raise ValueError("wine mapping exceeds maximum size")
            return b"".join(chunks)
        finally:
            os.close(file_fd)
    finally:
        os.close(fd)


class TrustedWineMapping:
    """Snapshot of a private mapping supplied by the trusted compatibility launcher."""

    def __init__(self, path: str | os.PathLike):
        data = _read_private_mapping(path)
        self.path = os.fspath(path)

        def pairs(items):
            result = {}
            for key, value in items:
                if key in result:
                    raise ValueError("wine mapping contains a duplicate JSON key")
                result[key] = value
            return result

        def constant(_token):
            raise ValueError("wine mapping contains a non-finite number")

        try:
            doc = json.loads(data.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)
        except UnicodeDecodeError:
            raise ValueError("wine mapping is not valid UTF-8") from None
        if not isinstance(doc, dict) or set(doc) != {"schema", "boot_id", "processes"}:
            raise ValueError("wine mapping must contain schema, boot_id, and processes")
        if doc["schema"] != WINE_MAPPING_SCHEMA:
            raise ValueError("unsupported wine mapping schema")
        boot = doc["boot_id"]
        if not isinstance(boot, str) or not _BOOT_ID_RE.fullmatch(boot):
            raise ValueError("wine mapping boot_id is invalid")
        self.boot_id = boot
        processes = doc["processes"]
        if not isinstance(processes, list) or len(processes) > WINE_MAPPING_MAX_ENTRIES:
            raise ValueError("wine mapping processes must be a bounded list")
        self.entries: dict[tuple[int, int], list] = {}
        required = {"pid", "process_start_time", "uid", "wineserver_pid", "prefix", "pe_path"}
        for entry in processes:
            if (not isinstance(entry, dict) or not required <= set(entry)
                    or set(entry) - required - {"valid_from", "valid_until"}):
                raise ValueError("wine mapping process has missing or unknown fields")
            pid = _mapping_int(entry["pid"], "pid", 1)
            start = _mapping_int(entry["process_start_time"], "process_start_time")
            uid = _mapping_int(entry["uid"], "uid")
            server = _mapping_int(entry["wineserver_pid"], "wineserver_pid", 1)
            prefix = _mapping_text(entry["prefix"], "prefix")
            pe_path = _mapping_text(entry["pe_path"], "pe_path")
            if (not prefix.startswith("/") or prefix.startswith("//")
                    or posixpath.normpath(prefix) != prefix):
                raise ValueError("wine mapping prefix must be a normalized absolute POSIX path")
            if not (pe_path.startswith("/") or re.match(r"^[A-Za-z]:[\\/]", pe_path)
                    or pe_path.startswith("\\\\")):
                raise ValueError("wine mapping pe_path must be an absolute path")
            base = pe_path.replace("\\", "/").rsplit("/", 1)[-1].strip()
            if base in ("", ".", ".."):
                raise ValueError("wine mapping pe_path must name a program")
            begin = _mapping_time(entry["valid_from"]) if "valid_from" in entry else -math.inf
            end = _mapping_time(entry["valid_until"]) if "valid_until" in entry else math.inf
            if begin >= end:
                raise ValueError("wine mapping validity interval is empty")
            self.entries.setdefault((pid, start), []).append(
                (begin, end, uid, WineProcessInfo(pid, server, prefix, pe_path)))
        for entries in self.entries.values():
            entries.sort(key=lambda item: item[0])
            for previous, current in zip(entries, entries[1:]):
                if previous[1] > current[0]:
                    raise ValueError("wine mapping contains overlapping entries for one process")

    def lookup(self, raw: dict, rec: dict) -> WineProcessInfo | None:
        if raw.get("boot_id") != self.boot_id or "process_start_time" not in raw or "uid" not in raw:
            return None
        for begin, end, uid, info in self.entries.get((rec["pid"], raw["process_start_time"]), ()):
            if begin <= rec["ts"] < end:
                return info if rec["uid"] == uid else None
        return None


class EventConsumer:
    """Consumes wcos.security.event.v1 records, maintains WineProcessMap, and feeds BehaviouralEvaluator."""

    def __init__(
        self,
        evaluator: br.BehaviouralEvaluator | None = None,
        max_wine_entries: int = 1024,
        *,
        receipts_store: str | os.PathLike | None = None,
        wine_mapping: str | os.PathLike | None = None,
    ):
        self.wine_mapping = TrustedWineMapping(wine_mapping) if wine_mapping is not None else None
        self._mapping_seen: collections.OrderedDict[int, tuple] = collections.OrderedDict()
        self.evaluator = evaluator or br.BehaviouralEvaluator()
        self.wine_map = WineProcessMap(max_entries=max_wine_entries)
        self.stats: collections.Counter = collections.Counter()
        self.total_ring_drops = 0
        self.receipts_store = None
        self._receipts_module = None
        if receipts_store is not None:
            path = os.fspath(receipts_store)
            if not isinstance(path, str) or not path.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in path):
                raise ValueError("invalid receipts_store path")
            self.receipts_store = path
            self.stats["receipts_written"] = 0
            self.stats["receipt_write_failures"] = 0
            self.last_receipt_error = ""

    def _record_receipt(
        self, rec: dict, wine: WineProcessInfo | None, *,
        event_type: str, resource: str, summary: str, alert: dict | None = None,
    ) -> None:
        if self.receipts_store is None or rec["ts"] < 0:
            return
        try:
            if self._receipts_module is None:
                self._receipts_module = _load_app_receipts()
            ar = self._receipts_module
            if wine is not None:
                app_id = wine.app_id()
            elif alert is not None and alert.get("app_id"):
                app_id = alert["app_id"]
            else:
                app_id = rec["app_id"] or "unknown"
            aid, name = _receipt_app(ar, app_id)
            receipt = ar.build_receipt(
                app_id=aid,
                app_name=name,
                event_type=event_type,
                resource=resource,
                outcome="info",
                summary=summary,
                timestamp_unix=int(rec["ts"]),
            )
            staged = getattr(self, "_staged", None)
            if staged is not None:
                staged["receipts"].append(receipt)
            else:
                ar.append_receipt(Path(self.receipts_store), receipt)
            self.stats["receipts_written"] += 1
        except Exception:
            self.stats["receipt_write_failures"] += 1
            self.last_receipt_error = "receipt_write_failed"
            try:
                logging.getLogger(__name__).warning(
                    "app receipt write failed (receipt_write_failures=%d)",
                    self.stats["receipt_write_failures"],
                )
            except Exception:
                pass

    def _record_alerts(self, rec: dict, wine: WineProcessInfo | None, alerts: list[dict]) -> None:
        if self.receipts_store is None:
            return
        for alert in alerts:
            try:
                rule = alert.get("rule_id", "")
                severity = alert.get("severity", "")
                if not isinstance(rule, str) or not re.fullmatch(r"WCOS-BEH-[0-9]{3}", rule):
                    rule = "unknown"
                if not isinstance(severity, str) or severity not in ("low", "medium", "high", "critical"):
                    severity = "unknown"
            except Exception:
                rule = "unknown"
                severity = "unknown"
            self._record_receipt(
                rec, wine,
                event_type="file_touch_summary",
                resource=rec["kind"],
                summary=f"Behavioural alert {rule} (severity: {severity})",
                alert=alert if isinstance(alert, dict) else None,
            )

    def consume_record(self, raw_obj: dict) -> tuple[br.ProcessEvent | None, list[dict]]:
        """Validate and consume one producer dict; returns (adapted ProcessEvent or None, alert dicts)."""
        network = None
        if self.receipts_store is None:
            rec = parse_producer_record(raw_obj)
        else:
            rec, network = _receipt_record(raw_obj)
        self.stats["records"] += 1
        self.stats[f"source:{rec['source']}"] += 1
        self.stats[f"kind:{rec['kind']}"] += 1
        if rec["ring_drops"] > 0:
            self.total_ring_drops += rec["ring_drops"]

        pid = rec["pid"]
        kind = rec["kind"]
        wine: WineProcessInfo | None = rec["wine"]
        mapped_write = self.wine_mapping is not None and rec["source"] == "fanotify" and kind == "write"

        if kind == "exit":
            self._mapping_seen.pop(pid, None)
            if self.wine_map.remove(pid):
                self.stats["wine_exited"] += 1
            pe = br.ProcessEvent(ts=rec["ts"], kind="exit", pid=pid, uid=rec["uid"])
            self.evaluator.process(pe)
            return pe, []

        if mapped_write:
            # The trusted snapshot is authoritative for fanotify writes in this mode.
            wine = self.wine_mapping.lookup(raw_obj, rec)
            self.wine_map.remove(pid)
            if wine is not None:
                self.stats["wine_attributed"] += 1
                self.stats["wine_mapping_attributed"] += 1
            else:
                self.stats["wine_mapping_unattributed"] += 1
                if rec["app_id"].lower().startswith("wine:"):
                    rec["app_id"] = "unknown"
            identity = (raw_obj.get("boot_id"), raw_obj.get("process_start_time"), rec["uid"], wine)
            previous = self._mapping_seen.get(pid)
            if previous != identity:
                states = getattr(self.evaluator, "_pids", None)
                if isinstance(states, dict):
                    states.pop(pid, None)
            self._mapping_seen[pid] = identity
            self._mapping_seen.move_to_end(pid)
            if len(self._mapping_seen) > 65536:
                self._mapping_seen.popitem(last=False)
        elif wine is not None:
            self.wine_map.put(wine)
            self.stats["wine_attributed"] += 1
        elif kind == "fork" and rec["ppid"] > 0:
            wine = self.wine_map.inherit_fork(rec["ppid"], pid)
            if wine is not None:
                self.stats["wine_inherited"] += 1
        else:
            wine = self.wine_map.get(pid)
            if wine is not None:
                self.stats["wine_attributed"] += 1

        if self.wine_mapping is not None and not mapped_write:
            # Another event may change the evaluator's identity for this PID.
            self._mapping_seen.pop(pid, None)

        if kind == "connect" and self.receipts_store is not None:
            summary = "Network connection attempt"
            if network is not None:
                summary += f" ({network['proto'].upper()}, destination redacted)"
            self._record_receipt(
                rec, wine, event_type="network_egress", resource="network", summary=summary,
            )
            return None, []
        if kind in ("fork", "connect"):
            return None, []

        mapped_kind = "exec" if kind == "open_exec_perm" else kind
        app_id = wine.app_id() if wine is not None else (rec["app_id"] or "unknown")
        exe = (wine.pe_path if (wine is not None and wine.pe_path) else rec["exe"])

        pe = br.ProcessEvent(
            ts=rec["ts"],
            kind=mapped_kind,
            pid=pid,
            ppid=rec["ppid"],
            uid=rec["uid"],
            app_id=app_id,
            exe=exe,
            path=rec["path"],
            dst_path=rec["dst_path"],
            bytes_written=rec["bytes_written"],
        )

        alert_dicts: list[dict] = []
        for alert in self.evaluator.process(pe):
            d = alert.to_dict()
            if wine is not None:
                ev_map = dict(d["evidence"])
                ev_map["wine_prefix"] = wine.prefix
                ev_map["wineserver_pid"] = wine.wineserver_pid
                ev_map["wine_pe_path"] = wine.pe_path
                d["evidence"] = ev_map
            alert_dicts.append(d)
        self._record_alerts(rec, wine, alert_dicts)
        return pe, alert_dicts

    def consume_jsonl_stream(
        self,
        stream: BinaryIO,
        events_out_path: str | None = None,
        alerts_out_path: str | None = None,
        max_line_bytes: int = bcli.MAX_LINE_BYTES,
        max_lines: int = bcli.MAX_LINES_DEFAULT,
    ) -> dict:
        """Consume a bounded JSONL stream of wcos.security.event.v1 records."""
        if isinstance(max_line_bytes, bool) or not isinstance(max_line_bytes, int) or max_line_bytes < 1 or max_line_bytes > 1_048_576:
            raise ValueError("max_line_bytes must be between 1 and 1048576")
        if isinstance(max_lines, bool) or not isinstance(max_lines, int) or max_lines < 1 or max_lines > 10_000_000:
            raise ValueError("max_lines must be between 1 and 10000000")
        malformed = 0
        alerts_emitted = 0
        if self.receipts_store is not None:
            for output in (events_out_path, alerts_out_path):
                if output is None:
                    continue
                same = (
                    os.path.abspath(output) == os.path.abspath(self.receipts_store)
                    or os.path.realpath(output) == os.path.realpath(self.receipts_store)
                )
                if not same:
                    try:
                        same = os.path.samefile(output, self.receipts_store)
                    except OSError:
                        pass
                if same:
                    raise ValueError("receipts_store must be different from stream output files")
        if self.wine_mapping is not None:
            for output in (events_out_path, alerts_out_path, self.receipts_store):
                if output is not None and _cli_same_file(self.wine_mapping.path, os.fspath(output)):
                    raise ValueError("wine mapping must be different from output files")
        if events_out_path is not None:
            _assert_writable_parent(events_out_path)
        if alerts_out_path is not None:
            _assert_writable_parent(alerts_out_path)
        staged = getattr(self, "_staged", None)

        def open_output(path: str, key: str):
            if staged is None:
                return bcli._open_output_nosymlink(path)
            _check_rotated_output(path)
            return staged[key]

        ev_fh = open_output(events_out_path, "events") if events_out_path is not None else None
        try:
            al_fh = open_output(alerts_out_path, "alerts") if alerts_out_path is not None else None
        except Exception:
            if ev_fh is not None and staged is None:
                ev_fh.close()
            raise
        try:
            for _, raw, err in bcli.iter_bounded_lines(
                stream, max_line_bytes=max_line_bytes, max_lines=max_lines
            ):
                if err is not None or raw is None:
                    malformed += 1
                    continue
                try:
                    obj = bcli._loads_strict_object(raw, max_line_bytes=max_line_bytes)
                    pe, alerts = self.consume_record(obj)
                except ValueError:
                    malformed += 1
                    continue
                if ev_fh is not None and pe is not None:
                    ev_fh.write(json.dumps(dataclasses.asdict(pe), separators=(",", ":"), sort_keys=True, allow_nan=False) + "\n")
                for a in alerts:
                    alerts_emitted += 1
                    if al_fh is not None:
                        al_fh.write(json.dumps(a, separators=(",", ":"), sort_keys=True, allow_nan=False) + "\n")
        finally:
            if staged is None:
                if ev_fh is not None:
                    ev_fh.close()
                if al_fh is not None:
                    al_fh.close()

        summary = {
            "records": self.stats["records"],
            "malformed_lines": malformed,
            "alerts_emitted": alerts_emitted,
            "ring_drops": self.total_ring_drops,
            "wine_tracked": len(self.wine_map),
            "wine_evictions": self.wine_map.evictions,
            "wine_attributed": self.stats["wine_attributed"],
            "wine_inherited": self.stats["wine_inherited"],
        }
        if self.wine_mapping is not None:
            summary["wine_mapping_attributed"] = self.stats["wine_mapping_attributed"]
            summary["wine_mapping_unattributed"] = self.stats["wine_mapping_unattributed"]
        if self.receipts_store is not None:
            summary["receipts_written"] = self.stats["receipts_written"]
            summary["receipt_write_failures"] = self.stats["receipt_write_failures"]
            summary["last_receipt_error"] = self.last_receipt_error
        return summary


CLI_MAX_INPUT_BYTES = 64 * 1024 * 1024


def _cli_same_file(a: str, b: str) -> bool:
    if os.path.abspath(a) == os.path.abspath(b) or os.path.realpath(a) == os.path.realpath(b):
        return True
    try:
        return os.path.samefile(a, b)
    except OSError:
        return False


def _rotation_files(base: str) -> list[str]:
    return ([base] + [f"{base}.{i}" for i in range(1, 16)]
            + [base + ".rotation", base + ".cursor", base + ".consumer-pending"]
            + [os.path.join(os.path.dirname(base), "." + os.path.basename(base) + ".consumer-pending.tmp")])


def _rotation_encode(doc: dict) -> bytes:
    body = {k: v for k, v in doc.items() if k != "checksum"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    body["checksum"] = hashlib.sha256(canonical).hexdigest()
    data = json.dumps(body, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    if len(data) >= 4096:
        raise ValueError("rotation metadata too large")
    return data + b" " * (4096 - len(data) - 1) + b"\n"


def _rotation_read(fd: int) -> tuple[int, dict]:
    raw = os.pread(fd, 8193, 0)
    if len(raw) != 8192:
        raise ValueError("invalid rotation metadata")
    valid = []
    for i in range(2):
        slot = raw[i * 4096:(i + 1) * 4096]
        try:
            doc = json.loads(slot.decode("ascii"))
            if (isinstance(doc, dict) and type(doc.get("generation")) is int
                    and doc["generation"] >= 0 and _rotation_encode(doc) == slot):
                valid.append((i, doc))
        except (ValueError, UnicodeError, TypeError, RecursionError):
            continue
    if not valid:
        raise ValueError("invalid rotation metadata")
    return max(valid, key=lambda item: item[1]["generation"])


class _RotatedInput:
    """Snapshot unconsumed records and commit the cursor after successful processing."""

    def __init__(self, stack: contextlib.ExitStack, base: str):
        if not base or base == "-":
            raise ValueError("--rotated requires an event file path")
        absolute = bcli._assert_safe_path(base, label="input")
        parts = [p for p in absolute.split(os.sep) if p]
        if not parts:
            raise ValueError("invalid rotated input")
        directory = os.open(os.sep, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            for part in parts[:-1]:
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                              dir_fd=directory)
                os.close(directory)
                directory = nxt
        except BaseException:
            os.close(directory)
            raise
        self.directory = directory
        self.name = parts[-1]
        self.seen: set[tuple[int, int]] = set()
        stack.callback(os.close, directory)
        parent = os.fstat(directory)
        self.owner = parent.st_uid
        if (stat.S_IMODE(parent.st_mode) != 0o700
                or (os.geteuid() != 0 and parent.st_uid != os.geteuid())):
            raise ValueError("rotated input requires a private directory")
        self.stack = stack
        self.cursor_fd = self._open(self.name + ".cursor", writable=True)
        try:
            fcntl.flock(self.cursor_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("another consumer is reading this rotated input") from None
        self.meta_fd = self._open(self.name + ".rotation")
        fcntl.flock(self.meta_fd, fcntl.LOCK_SH)
        stack.callback(fcntl.flock, self.meta_fd, fcntl.LOCK_UN)

    def _open(self, name: str, writable: bool = False) -> int:
        fd = os.open(name, (os.O_RDWR if writable else os.O_RDONLY) |
                     os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY,
                     dir_fd=self.directory)
        self.stack.callback(os.close, fd)
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o600
                or st.st_nlink != 1 or st.st_uid != self.owner):
            raise ValueError("rotated input must contain private regular files")
        identity = (st.st_dev, st.st_ino)
        if identity in self.seen:
            raise ValueError("rotated input files overlap")
        self.seen.add(identity)
        return fd

    def snapshot(self, buffered: BinaryIO, max_bytes: int, max_lines: int) -> dict:
        _, meta = _rotation_read(self.meta_fd)
        _, cursor = _rotation_read(self.cursor_fd)
        meta_keys = {"schema", "generation", "stream", "count", "segments",
                     "lost_segments", "lost_events", "clearing", "checksum"}
        if set(meta) != meta_keys or meta["schema"] != "wcos.security.event-rotation.v1":
            raise ValueError("invalid rotation metadata")
        stream = meta["stream"]
        count = meta["count"]
        if (not isinstance(stream, str) or not re.fullmatch("[0-9a-f]{32}", stream)
                or type(count) is not int or not 2 <= count <= 16
                or type(meta["clearing"]) is not bool):
            raise ValueError("invalid rotation metadata")
        for key in ("lost_segments", "lost_events"):
            if type(meta[key]) is not int or meta[key] < 0:
                raise ValueError("invalid rotation metadata")
        segments = meta["segments"]
        if not isinstance(segments, list) or not 1 <= len(segments) <= count:
            raise ValueError("invalid rotation segments")
        slots = set()
        previous = -1
        for seg in segments:
            if not isinstance(seg, dict) or set(seg) != {"slot", "start"}:
                raise ValueError("invalid rotation segments")
            slot, start = seg["slot"], seg["start"]
            if (type(slot) is not int or not 0 <= slot < count or slot in slots
                    or type(start) is not int or start < 0 or start <= previous):
                raise ValueError("invalid rotation segments")
            slots.add(slot)
            previous = start
        if (set(cursor) != {"schema", "generation", "stream", "offset", "checksum"}
                or cursor["schema"] != "wcos.security.event-cursor.v1"
                or cursor["stream"] != stream or type(cursor["offset"]) is not int
                or cursor["offset"] < 0):
            raise ValueError("invalid event consumer cursor")

        # Validate unused segments too, without treating their contents as events.
        for slot in range(count):
            if slot not in slots:
                self._open(self.name if slot == 0 else f"{self.name}.{slot}")

        offset = cursor["offset"]
        position = max(offset, segments[0]["start"])
        skipped = max(0, segments[0]["start"] - offset)
        total = 0
        lines = 0
        remaining = 0
        stopped = False

        for index, seg in enumerate(segments):
            name = self.name if seg["slot"] == 0 else f"{self.name}.{seg['slot']}"
            fd = self._open(name)
            size = os.fstat(fd).st_size
            if size > CLI_MAX_INPUT_BYTES:
                raise ValueError("event segment exceeds size limit")
            cleared = meta["clearing"] and index == len(segments) - 1
            logical = seg["start"]
            with os.fdopen(os.dup(fd), "rb") as source:
                read_bytes = 0
                while not cleared and read_bytes < size:
                    line = source.readline(min(size - read_bytes, CLI_MAX_INPUT_BYTES))
                    if not line or not line.endswith(b"\n"):
                        raise ValueError("event segment ends with an incomplete record")
                    read_bytes += len(line)
                    if logical >= position:
                        if not stopped and total + len(line) <= max_bytes and lines < max_lines:
                            buffered.write(line)
                            total += len(line)
                            lines += 1
                            position = logical + 1
                        else:
                            if lines == 0 and total == 0:
                                raise ValueError(f"input exceeds maximum of {max_bytes} bytes")
                            stopped = True
                            remaining += 1
                    logical += 1
            if index + 1 < len(segments) and logical != segments[index + 1]["start"]:
                raise ValueError("rotated event segments are inconsistent")
        end = logical
        if offset > end:
            raise ValueError("event consumer cursor is ahead of retained events")
        buffered.seek(0)
        self.cursor = cursor
        self.next_offset = position
        return {
            "rotation_consumed": lines,
            "rotation_remaining": remaining,
            "rotation_lost_events": skipped,
        }

    def commit(self) -> None:
        if self.next_offset == self.cursor["offset"]:
            return
        active, current = _rotation_read(self.cursor_fd)
        if current != self.cursor:
            raise ValueError("event consumer cursor changed")
        doc = dict(current, generation=current["generation"] + 1, offset=self.next_offset)
        data = _rotation_encode(doc)
        target = 1 - active
        offset = 0
        while offset < len(data):
            n = os.pwrite(self.cursor_fd, data[offset:], target * 4096 + offset)
            if n <= 0:
                raise OSError("could not save event consumer cursor")
            offset += n
        os.fsync(self.cursor_fd)


_PENDING_MAX_BYTES = 512 * 1024 * 1024


def _sync_directory(path: str) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        if n <= 0:
            raise OSError("short write while saving consumer output")
        view = view[n:]


def _check_rotated_output(path: str) -> str:
    absolute = bcli._assert_safe_path(path, label="output")
    try:
        st = os.lstat(absolute)
    except FileNotFoundError:
        return absolute
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"output is not a regular file: {_scrub_user_path(path)}")
    return absolute


def _atomic_rotated_output(path: str, content: str, stream: str) -> None:
    absolute = _check_rotated_output(path)
    parent = os.path.dirname(absolute)
    os.makedirs(parent, mode=0o700, exist_ok=True)
    tag = hashlib.sha256((stream + "\0" + absolute).encode("utf-8", "surrogateescape")).hexdigest()[:24]
    temporary = os.path.join(parent, f".wcos-consumer-{tag}.tmp")
    try:
        st = os.lstat(temporary)
    except FileNotFoundError:
        pass
    else:
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid()
                or stat.S_IMODE(st.st_mode) != 0o600 or st.st_nlink != 1):
            raise ValueError("unsafe temporary consumer output")
        os.unlink(temporary)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        try:
            os.fchmod(fd, 0o600)
            _write_all(fd, content.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        _check_rotated_output(absolute)
        os.replace(temporary, absolute)
        _sync_directory(parent)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary)
        raise


class _ConsumerRecovery:
    """Durable record of a rotated batch, saved before any of its output is published."""

    def __init__(self, rotated: "_RotatedInput"):
        self.rotated = rotated
        self.directory = rotated.directory
        self.name = rotated.name + ".consumer-pending"
        self.temporary = "." + self.name + ".tmp"

    def _private(self, st: os.stat_result) -> None:
        if (not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o600
                or st.st_nlink != 1 or st.st_uid != self.rotated.owner):
            raise ValueError("consumer recovery file must be a private regular file")

    def load(self) -> dict | None:
        try:
            st = os.stat(self.temporary, dir_fd=self.directory, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            self._private(st)
            os.unlink(self.temporary, dir_fd=self.directory)

        try:
            fd = os.open(self.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                         dir_fd=self.directory)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            self._private(st)
            if st.st_size > _PENDING_MAX_BYTES:
                raise ValueError("consumer recovery file is too large")
            raw = fh.read(_PENDING_MAX_BYTES + 1)
        try:
            envelope = json.loads(raw.decode("utf-8"))
            if not isinstance(envelope, dict) or set(envelope) != {"batch", "checksum"}:
                raise ValueError("invalid consumer recovery file")
            batch = envelope["batch"]
            encoded = json.dumps(batch, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
            if hashlib.sha256(encoded).hexdigest() != envelope["checksum"]:
                raise ValueError("invalid consumer recovery file")
        except (UnicodeError, ValueError, RecursionError) as exc:
            raise ValueError("invalid consumer recovery file") from exc
        keys = {"schema", "stream", "transaction", "start", "generation", "next",
                "outputs", "receipts_store", "receipts", "receipts_done",
                "receipts_prepared", "summary"}
        if not isinstance(batch, dict) or set(batch) != keys or batch["schema"] != "wcos.security.consumer-pending.v1":
            raise ValueError("invalid consumer recovery file")
        for key in ("start", "generation", "next"):
            if type(batch[key]) is not int or batch[key] < 0:
                raise ValueError("invalid consumer recovery file")
        if batch["next"] <= batch["start"]:
            raise ValueError("invalid consumer recovery file")
        if (not isinstance(batch["stream"], str) or not re.fullmatch("[0-9a-f]{32}", batch["stream"])
                or not isinstance(batch["transaction"], str)
                or not re.fullmatch("[0-9a-f]{32}", batch["transaction"])):
            raise ValueError("invalid consumer recovery file")
        if not isinstance(batch["outputs"], dict) or not set(batch["outputs"]) <= {"events", "alerts"}:
            raise ValueError("invalid consumer recovery file")
        for output in batch["outputs"].values():
            if (not isinstance(output, dict) or set(output) != {"path", "content", "done"}
                    or not isinstance(output["path"], str) or not os.path.isabs(output["path"])
                    or not isinstance(output["content"], str) or type(output["done"]) is not bool):
                raise ValueError("invalid consumer recovery file")
        store = batch["receipts_store"]
        if store is not None and (not isinstance(store, str) or not os.path.isabs(store)):
            raise ValueError("invalid consumer recovery file")
        if (not isinstance(batch["receipts"], list) or type(batch["receipts_done"]) is not bool
                or not isinstance(batch["summary"], dict)
                or (batch["receipts_prepared"] is not None and not isinstance(batch["receipts_prepared"], dict))):
            raise ValueError("invalid consumer recovery file")
        if batch["receipts"] and store is None:
            raise ValueError("invalid consumer recovery file")
        return batch

    def save(self, batch: dict) -> None:
        encoded = json.dumps(batch, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        envelope = b'{"batch":' + encoded + b',"checksum":"' + hashlib.sha256(encoded).hexdigest().encode("ascii") + b'"}'
        if len(envelope) > _PENDING_MAX_BYTES:
            raise ValueError("consumer recovery file is too large")
        fd = os.open(self.temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=self.directory)
        try:
            try:
                if os.geteuid() == 0 and self.rotated.owner != 0:
                    os.fchown(fd, self.rotated.owner, -1)
                os.fchmod(fd, 0o600)
                _write_all(fd, envelope)
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(self.temporary, self.name, src_dir_fd=self.directory, dst_dir_fd=self.directory)
            os.fsync(self.directory)
        except BaseException:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(self.temporary, dir_fd=self.directory)
            raise

    def remove(self) -> None:
        os.unlink(self.name, dir_fd=self.directory)
        os.fsync(self.directory)

    def validate_destinations(self, batch: dict, args: argparse.Namespace) -> None:
        destinations = [output["path"] for output in batch["outputs"].values()]
        if batch["receipts_store"] is not None:
            destinations.append(batch["receipts_store"])
        for i, destination in enumerate(destinations):
            for protected in _rotation_files(args.input):
                if _cli_same_file(protected, destination):
                    raise ValueError("consumer recovery output overlaps rotated input")
            try:
                st = os.stat(destination)
            except FileNotFoundError:
                pass
            else:
                if (st.st_dev, st.st_ino) in self.rotated.seen:
                    raise ValueError("consumer recovery output overlaps rotated input")
            if args.wine_map is not None and _cli_same_file(args.wine_map, destination):
                raise ValueError("wine mapping must be different from output files")
            for other in destinations[:i]:
                if _cli_same_file(other, destination):
                    raise ValueError("consumer recovery outputs overlap")

    def finish(self, batch: dict) -> dict:
        for key in ("events", "alerts"):
            output = batch["outputs"].get(key)
            if output is not None and not output["done"]:
                _atomic_rotated_output(output["path"], output["content"], batch["stream"])
                output["done"] = True
                self.save(batch)

        if batch["receipts"] and not batch["receipts_done"]:
            ar = _load_app_receipts()
            path = Path(batch["receipts_store"])
            written = 0
            failed = 0

            def prepare(info: dict) -> None:
                batch["receipts_prepared"] = info
                self.save(batch)

            try:
                if ar.receipt_batch_applied(path, batch["stream"], batch["transaction"],
                                            batch["receipts_prepared"]):
                    failed = sum(1 for receipt in batch["receipts"] if ar.validate_receipt(receipt))
                    written = len(batch["receipts"]) - failed
                else:
                    written, failed = ar.append_receipt_batch(
                        path, batch["receipts"], stream=batch["stream"],
                        transaction=batch["transaction"], prepare=prepare)
            except Exception:
                # An error after the atomic replacement must not cause a second append.
                try:
                    applied = ar.receipt_batch_applied(path, batch["stream"], batch["transaction"],
                                                       batch["receipts_prepared"])
                except Exception:
                    if batch["receipts_prepared"] is not None:
                        raise
                    applied = False
                if applied:
                    failed = sum(1 for receipt in batch["receipts"] if ar.validate_receipt(receipt))
                    written = len(batch["receipts"]) - failed
                else:
                    written = 0
                    failed = len(batch["receipts"])
            summary = batch["summary"]
            summary["receipts_written"] = summary.get("receipts_written", 0) + written
            summary["receipt_write_failures"] = summary.get("receipt_write_failures", 0) + failed
            if failed:
                summary["last_receipt_error"] = "receipt_write_failed"
                logging.getLogger(__name__).warning(
                    "app receipt write failed (receipt_write_failures=%d)",
                    summary["receipt_write_failures"])
            batch["receipts_done"] = True
            self.save(batch)

        self.rotated.cursor = dict(self.rotated.cursor)
        self.rotated.next_offset = batch["next"]
        self.rotated.commit()
        self.cleanup(batch)
        return batch["summary"]

    def cleanup(self, batch: dict) -> None:
        if batch["receipts"] and batch["receipts_store"] is not None:
            try:
                ar = _load_app_receipts()
                ar.finish_receipt_batch(Path(batch["receipts_store"]), batch["stream"], batch["transaction"])
            except Exception:
                # The cursor is committed; a leftover marker cannot cause another append.
                pass
        self.remove()


def main(argv: list[str] | None = None) -> int:
    """Consume a bounded JSONL event stream on the host and print a JSON summary."""
    p = argparse.ArgumentParser(
        description="WCOS host-only security event consumer",
        allow_abbrev=False,
    )
    p.add_argument("input", nargs="?", default="-", help="Path to events JSONL file, or '-' for stdin (default)")
    p.add_argument("--receipts-store", help="Optional path to append redacted app activity receipts")
    p.add_argument("--wine-map", metavar="PATH", help="Optional private trusted Wine process mapping file")
    p.add_argument("--events-out", help="Optional path to write normalized events as JSONL")
    p.add_argument("--alerts-out", help="Optional path to write behavioural alerts as JSONL")
    p.add_argument("--max-lines", type=int, default=bcli.MAX_LINES_DEFAULT, help="Maximum input lines")
    p.add_argument("--max-line-bytes", type=int, default=bcli.MAX_LINE_BYTES, help="Maximum bytes per line")
    p.add_argument("--max-input-bytes", type=int, default=CLI_MAX_INPUT_BYTES, help="Maximum total input bytes")
    p.add_argument("--rotated", action="store_true",
                   help="Read unconsumed records from the input's retained rotation segments in order")
    p.add_argument("--strict", action="store_true", help="Exit 2 if any malformed line is encountered")
    args = p.parse_args(argv)

    try:
        if not 1 <= args.max_lines <= 10_000_000:
            raise ValueError("--max-lines must be between 1 and 10000000")
        if not 1 <= args.max_line_bytes <= 1_048_576:
            raise ValueError("--max-line-bytes must be between 1 and 1048576")
        if not 1 <= args.max_input_bytes <= CLI_MAX_INPUT_BYTES:
            raise ValueError(f"--max-input-bytes must be between 1 and {CLI_MAX_INPUT_BYTES}")

        consumer = EventConsumer() if args.receipts_store is None else EventConsumer(receipts_store=args.receipts_store)
        if args.wine_map is not None:
            consumer = EventConsumer(receipts_store=args.receipts_store, wine_mapping=args.wine_map)
        outputs = []
        for label, value in (
            ("events output", args.events_out),
            ("alerts output", args.alerts_out),
            ("receipts store", args.receipts_store),
        ):
            if value is None:
                continue
            if label != "receipts store":
                bcli._assert_safe_path(value, label=label)
            if args.input != "-":
                if _cli_same_file(args.input, value):
                    raise ValueError(f"{label} must be different from input")
            if args.rotated:
                if args.input == "-":
                    raise ValueError("--rotated requires an event file path")
                for rotated_path in _rotation_files(args.input):
                    if _cli_same_file(rotated_path, value):
                        raise ValueError(f"{label} must be different from rotated input")
            if args.wine_map is not None and _cli_same_file(args.wine_map, value):
                raise ValueError(f"{label} must be different from wine mapping")
            for other_label, other in outputs:
                if _cli_same_file(other, value):
                    raise ValueError(f"{label} must be different from {other_label}")
            outputs.append((label, value))

        with contextlib.ExitStack() as stack:
            rotated = None
            # Check total limits before writing any output. The anonymous file is private
            # and is removed when closed.
            buffered = stack.enter_context(tempfile.TemporaryFile(mode="w+b"))
            rotation_summary = {}
            recovered = False
            recovery = None
            if args.rotated:
                rotated = _RotatedInput(stack, args.input)
                recovery = _ConsumerRecovery(rotated)
                pending = recovery.load()
                if pending is not None:
                    _, cursor = _rotation_read(rotated.cursor_fd)
                    _, meta = _rotation_read(rotated.meta_fd)
                    if (set(cursor) != {"schema", "generation", "stream", "offset", "checksum"}
                            or cursor["schema"] != "wcos.security.event-cursor.v1"
                            or cursor["stream"] != pending["stream"]
                            or meta.get("stream") != pending["stream"]):
                        raise ValueError("consumer recovery file does not match rotated input")
                    if cursor["offset"] == pending["start"] and cursor["generation"] == pending["generation"]:
                        recovery.validate_destinations(pending, args)
                        requested = {
                            "events": args.events_out,
                            "alerts": args.alerts_out,
                        }
                        for key, value in requested.items():
                            saved = pending["outputs"].get(key)
                            if value is not None and (saved is None or not _cli_same_file(value, saved["path"])):
                                raise ValueError("interrupted consumer batch used different output files")
                        if args.receipts_store is not None and (
                                pending["receipts_store"] is None
                                or not _cli_same_file(args.receipts_store, pending["receipts_store"])):
                            raise ValueError("interrupted consumer batch used a different receipts store")
                        rotated.cursor = cursor
                        previous_umask = os.umask(0o077)
                        try:
                            summary = recovery.finish(pending)
                        finally:
                            os.umask(previous_umask)
                        summary["rotation_recovered"] = True
                        recovered = True
                    elif (cursor["offset"] == pending["next"]
                          and cursor["generation"] == pending["generation"] + 1):
                        recovery.cleanup(pending)
                    else:
                        raise ValueError("consumer recovery file does not match event cursor")
                if not recovered:
                    rotation_summary = rotated.snapshot(buffered, args.max_input_bytes, args.max_lines)
                source = None
            elif args.input == "-":
                source = sys.stdin.buffer
            else:
                source = stack.enter_context(bcli._open_input_nosymlink(args.input))
            total = 0
            lines = 0
            last = b""
            while source is not None:
                chunk = source.read(min(65536, args.max_input_bytes - total + 1))
                if not chunk:
                    break
                total += len(chunk)
                if total > args.max_input_bytes:
                    raise ValueError(f"input exceeds maximum of {args.max_input_bytes} bytes")
                lines += chunk.count(b"\n")
                last = chunk[-1:]
                if lines + (1 if last != b"\n" else 0) > args.max_lines:
                    raise ValueError(f"input exceeds maximum of {args.max_lines} lines")
                buffered.write(chunk)
            if rotated is not None:
                # Recheck output aliases against the files actually opened.
                for label, value in outputs:
                    try:
                        st = os.stat(value)
                    except FileNotFoundError:
                        continue
                    if (st.st_dev, st.st_ino) in rotated.seen:
                        raise ValueError(f"{label} must be different from rotated input")
            buffered.seek(0)
            if not recovered:
                transactional = rotated is not None and rotated.next_offset > rotated.cursor["offset"]
                previous_umask = os.umask(0o077)
                try:
                    if transactional:
                        staged = {
                            "events": stack.enter_context(tempfile.TemporaryFile(mode="w+t", encoding="utf-8")),
                            "alerts": stack.enter_context(tempfile.TemporaryFile(mode="w+t", encoding="utf-8")),
                            "receipts": [],
                        }
                        consumer._staged = staged
                    try:
                        summary = consumer.consume_jsonl_stream(
                            buffered,
                            events_out_path=args.events_out,
                            alerts_out_path=args.alerts_out,
                            max_line_bytes=args.max_line_bytes,
                            max_lines=args.max_lines,
                        )
                    finally:
                        consumer._staged = None
                    if transactional:
                        saved_outputs = {}
                        for key, value in (("events", args.events_out), ("alerts", args.alerts_out)):
                            if value is not None:
                                staged[key].seek(0)
                                saved_outputs[key] = {
                                    "path": os.path.abspath(value),
                                    "content": staged[key].read(),
                                    "done": False,
                                }
                        summary.update(rotation_summary)
                        if args.receipts_store is not None:
                            summary["receipts_written"] = 0
                        batch = {
                            "schema": "wcos.security.consumer-pending.v1",
                            "stream": rotated.cursor["stream"],
                            "transaction": os.urandom(16).hex(),
                            "start": rotated.cursor["offset"],
                            "generation": rotated.cursor["generation"],
                            "next": rotated.next_offset,
                            "outputs": saved_outputs,
                            "receipts_store": os.path.abspath(args.receipts_store) if args.receipts_store is not None else None,
                            "receipts": staged["receipts"],
                            "receipts_done": False,
                            "receipts_prepared": None,
                            "summary": summary,
                        }
                        recovery.validate_destinations(batch, args)
                        recovery.save(batch)
                        summary = recovery.finish(batch)
                    elif rotated is not None:
                        rotated.commit()
                        summary.update(rotation_summary)
                finally:
                    os.umask(previous_umask)
    except (OSError, ValueError, RecursionError) as exc:
        print(f"error: {_scrub_user_path(exc)}", file=sys.stderr)
        return 2

    print(json.dumps(summary, sort_keys=True, allow_nan=False))
    if summary.get("receipt_write_failures", 0):
        return 3
    if args.strict and summary["malformed_lines"]:
        return 2
    return 1 if summary["alerts_emitted"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
