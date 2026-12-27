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

import collections
import dataclasses
import json
import math
import os
import posixpath
import re
import stat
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
    "app_id", "exe", "path", "dst_path", "bytes_written", "ring_drops", "wine",
})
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


class EventConsumer:
    """Consumes wcos.security.event.v1 records, maintains WineProcessMap, and feeds BehaviouralEvaluator."""

    def __init__(
        self,
        evaluator: br.BehaviouralEvaluator | None = None,
        max_wine_entries: int = 1024,
    ):
        self.evaluator = evaluator or br.BehaviouralEvaluator()
        self.wine_map = WineProcessMap(max_entries=max_wine_entries)
        self.stats: collections.Counter = collections.Counter()
        self.total_ring_drops = 0

    def consume_record(self, raw_obj: dict) -> tuple[br.ProcessEvent | None, list[dict]]:
        """Validate and consume one producer dict; returns (adapted ProcessEvent or None, alert dicts)."""
        rec = parse_producer_record(raw_obj)
        self.stats["records"] += 1
        self.stats[f"source:{rec['source']}"] += 1
        self.stats[f"kind:{rec['kind']}"] += 1
        if rec["ring_drops"] > 0:
            self.total_ring_drops += rec["ring_drops"]

        pid = rec["pid"]
        kind = rec["kind"]
        wine: WineProcessInfo | None = rec["wine"]

        if kind == "exit":
            if self.wine_map.remove(pid):
                self.stats["wine_exited"] += 1
            pe = br.ProcessEvent(ts=rec["ts"], kind="exit", pid=pid, uid=rec["uid"])
            self.evaluator.process(pe)
            return pe, []

        if wine is not None:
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
        if events_out_path is not None:
            _assert_writable_parent(events_out_path)
        if alerts_out_path is not None:
            _assert_writable_parent(alerts_out_path)
        ev_fh = bcli._open_output_nosymlink(events_out_path) if events_out_path is not None else None
        try:
            al_fh = bcli._open_output_nosymlink(alerts_out_path) if alerts_out_path is not None else None
        except Exception:
            if ev_fh is not None:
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
            if ev_fh is not None:
                ev_fh.close()
            if al_fh is not None:
                al_fh.close()

        return {
            "records": self.stats["records"],
            "malformed_lines": malformed,
            "alerts_emitted": alerts_emitted,
            "ring_drops": self.total_ring_drops,
            "wine_tracked": len(self.wine_map),
            "wine_evictions": self.wine_map.evictions,
            "wine_attributed": self.stats["wine_attributed"],
            "wine_inherited": self.stats["wine_inherited"],
        }
