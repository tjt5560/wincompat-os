# SPDX-License-Identifier: MPL-2.0
"""M2 Behavioural Rules v1 — clean-room, local-only, explainable event-stream evaluator.

Consumes structured process/file events (as produced by a fanotify / BPF-LSM monitor or
replay harness) and emits structured ``suspicious`` alerts with human-readable reasons
and bounded evidence. Never uploads anything, never mutates files, and bounds all
per-PID and global state so an event flood cannot OOM the daemon.
"""
from __future__ import annotations

import collections
import dataclasses
import math
import os
import posixpath
import re

MAX_PATH_LEN = 512
MAX_EVIDENCE_PATHS = 5

VALID_KINDS = frozenset({"write", "rename", "unlink", "exec", "exit"})

# Standard user document, media, database, and archive extensions monitored by WCOS-BEH-001.
DOCUMENT_EXTS = frozenset({
    ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".odt", ".ods", ".odp", ".pdf", ".rtf", ".txt", ".md", ".csv",
    ".jpg", ".jpeg", ".png", ".bmp", ".tiff",
    ".kdbx", ".zip", ".7z", ".sqlite", ".db",
})

# Build/compile/editor-swap artifacts excluded from rapid-document-rewrite bursts.
IGNORED_BUILD_EXTS = frozenset({
    ".o", ".obj", ".d", ".pyc", ".pyo", ".tmp", ".swp", ".swo",
    ".lock", ".class", ".a", ".so", ".dll", ".pdb", ".dep", ".stamp",
    ".c", ".cc", ".cpp", ".h", ".hpp", ".rs", ".py", ".go", ".js", ".ts",
})

# Path segments indicating build trees, caches, or scratch directories.
IGNORED_DIR_SEGMENTS = frozenset({
    ".cache", ".git", "__pycache__", "node_modules", "build", "target", "dist", "out",
})

IGNORED_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/", "/proc/", "/sys/")

# Linux + Wine/Windows startup and autorun persistence locations (lowercase normalized).
PERSISTENCE_DIR_SUBSTRINGS = (
    "/.config/autostart/",
    "/etc/xdg/autostart/",
    "/.config/systemd/user/",
    "/etc/systemd/system/",
    "/etc/cron.d/",
    "/etc/cron.daily/",
    "/etc/cron.hourly/",
    "/etc/cron.weekly/",
    "/var/spool/cron/",
    "/start menu/programs/startup/",
)

PERSISTENCE_EXACT_SUFFIXES = (
    "/.bashrc",
    "/.profile",
    "/.bash_profile",
    "/.zshrc",
    "/etc/rc.local",
)

TEMP_EXEC_SUBSTRINGS = (
    "/downloads/",
    "/appdata/local/temp/",
)

TEMP_EXEC_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/")

EXEC_EXTS = frozenset({
    "", ".exe", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".scr", ".sh", ".bin",
})


@dataclasses.dataclass(frozen=True)
class ProcessEvent:
    """One structured process or file event from the monitor stream."""
    ts: float
    kind: str
    pid: int
    ppid: int = 0
    uid: int = 0
    app_id: str = "unknown"
    exe: str = ""
    path: str = ""
    dst_path: str = ""
    bytes_written: int = 0

    def __post_init__(self):
        if isinstance(self.ts, bool) or not isinstance(self.ts, (int, float)) or not math.isfinite(self.ts):
            raise ValueError(f"invalid event timestamp {self.ts!r}")
        if self.kind not in VALID_KINDS:
            raise ValueError(f"unknown event kind {self.kind!r}")
        if isinstance(self.pid, bool) or not isinstance(self.pid, int) or self.pid <= 0:
            raise ValueError(f"invalid pid {self.pid!r}")
        for fname in ("ppid", "uid", "bytes_written"):
            v = getattr(self, fname)
            if isinstance(v, bool) or not isinstance(v, int) or v < 0:
                raise ValueError(f"invalid {fname} {v!r}")
        for fname in ("app_id", "exe", "path", "dst_path"):
            v = getattr(self, fname)
            if not isinstance(v, str):
                raise ValueError(f"invalid {fname}: must be string")


@dataclasses.dataclass(frozen=True)
class BehaviouralAlert:
    """Structured explainable alert emitted by BehaviouralEvaluator."""
    rule_id: str
    rule_name: str
    severity: str
    pid: int
    uid: int
    app_id: str
    exe: str
    ts: float
    reason: str
    evidence: dict
    verdict: str = "suspicious"

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity,
            "pid": self.pid,
            "uid": self.uid,
            "app_id": self.app_id,
            "exe": self.exe,
            "ts": self.ts,
            "reason": self.reason,
            "evidence": dict(self.evidence),
        }

    def to_redacted_dict(self) -> dict:
        d = self.to_dict()
        d["exe"] = _scrub_user_path(d["exe"])
        d["reason"] = _scrub_user_path(d["reason"])
        ev_clean: dict = {}
        for k, v in d["evidence"].items():
            if isinstance(v, str):
                ev_clean[k] = _scrub_user_path(v)
            elif isinstance(v, list):
                ev_clean[k] = [_scrub_user_path(x) if isinstance(x, str) else x for x in v]
            else:
                ev_clean[k] = v
        d["evidence"] = ev_clean
        return d


@dataclasses.dataclass(frozen=True)
class RuleConfig:
    """Thresholds and memory bounds for BehaviouralEvaluator."""
    doc_window_s: float = 10.0
    doc_threshold: int = 12
    alert_cooldown_s: float = 30.0
    max_tracked_pids: int = 1024
    max_events_per_pid: int = 128
    max_alert_history: int = 256
    trusted_app_ids: frozenset = frozenset()

    def __post_init__(self):
        if isinstance(self.doc_window_s, bool) or not isinstance(self.doc_window_s, (int, float)) or self.doc_window_s <= 0 or self.doc_window_s > 86400.0 or not math.isfinite(self.doc_window_s):
            raise ValueError("doc_window_s must be positive, finite, and <= 86400")
        if isinstance(self.doc_threshold, bool) or not isinstance(self.doc_threshold, int) or self.doc_threshold < 2 or self.doc_threshold > 8192:
            raise ValueError("doc_threshold must be between 2 and 8192")
        if isinstance(self.alert_cooldown_s, bool) or not isinstance(self.alert_cooldown_s, (int, float)) or self.alert_cooldown_s < 0 or self.alert_cooldown_s > 86400.0 or not math.isfinite(self.alert_cooldown_s):
            raise ValueError("alert_cooldown_s must be non-negative, finite, and <= 86400")
        caps = {
            "max_tracked_pids": 65536,
            "max_events_per_pid": 8192,
            "max_alert_history": 8192,
        }
        for bname, cap in caps.items():
            bv = getattr(self, bname)
            if isinstance(bv, bool) or not isinstance(bv, int) or bv < 1 or bv > cap:
                raise ValueError(f"{bname} must be between 1 and {cap}")
        if not isinstance(self.trusted_app_ids, (set, frozenset, tuple, list)):
            raise ValueError("trusted_app_ids must be a collection of strings")
        for tid in self.trusted_app_ids:
            if not isinstance(tid, str) or not tid.strip() or len(tid) > 128 or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in tid):
                raise ValueError(f"invalid trusted_app_id: {tid!r}")


def _clean_label(raw: str, max_len: int = MAX_PATH_LEN) -> str:
    if not isinstance(raw, str):
        return ""
    return "".join(ch for ch in raw if ord(ch) >= 0x20 and ord(ch) != 0x7F).strip()[:max_len]


_USER_PATH_RE = re.compile(r"(?:(?:/home|/Users|/run/media|/media|/mnt)/[^/\\\s'\"`:;,)\]]+|/root(?:[/\\][^/\\\s'\"`:;,)\]]+)?(?![A-Za-z0-9_-]))", re.IGNORECASE)
_WIN_USER_PATH_RE = re.compile(r"[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[^\\/\s'\"`:;,)\]]+", re.IGNORECASE)


def _scrub_user_path(text: object) -> str:
    def _core(text: object) -> str:
        out = _USER_PATH_RE.sub("/<user-dir>", str(text))
        return _WIN_USER_PATH_RE.sub("/<user-dir>", out)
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


def _norm_path(raw: str) -> str:
    """Normalize POSIX or Wine backslash paths into a bounded slash-separated string."""
    if not isinstance(raw, str) or not raw or len(raw) > MAX_PATH_LEN * 4:
        return ""
    s = raw[:MAX_PATH_LEN]
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in s):
        return ""
    s = s.replace("\\", "/")
    if s.startswith("/"):
        return posixpath.normpath(s)
    return s


def _split_ext(path_lower: str) -> str:
    base = posixpath.basename(path_lower)
    dot = base.rfind(".")
    if dot <= 0:
        return ""
    return base[dot:]


def _is_ignored_build_path(norm: str) -> bool:
    low = norm.lower()
    if any(low.startswith(pref) for pref in IGNORED_PREFIXES):
        return True
    parts = low.split("/")
    if any(part in IGNORED_DIR_SEGMENTS for part in parts[:-1]):
        return True
    ext = _split_ext(low)
    if ext in IGNORED_BUILD_EXTS:
        return True
    return False


def _is_document_path(norm: str) -> bool:
    if not norm or _is_ignored_build_path(norm):
        return False
    low = norm.lower()
    ext = _split_ext(low)
    if ext in DOCUMENT_EXTS:
        return True
    # Catch ransomware double-extension renames like report.docx.locked / photo.jpg.enc.
    base = posixpath.basename(low)
    if ext and len(base) > len(ext):
        prev_ext = _split_ext(base[:-len(ext)])
        if prev_ext in DOCUMENT_EXTS:
            return True
    return False


def _match_persistence_target(norm: str) -> str | None:
    if not norm:
        return None
    low = norm.lower()
    if any(low.startswith(pref) for pref in IGNORED_PREFIXES):
        return None
    for sub in PERSISTENCE_DIR_SUBSTRINGS:
        if sub in low:
            # For systemd unit dirs, only flag unit/timer/socket/path files.
            if "systemd" in sub:
                ext = _split_ext(low)
                if ext not in (".service", ".timer", ".socket", ".path"):
                    return None
            return sub.strip("/")
    for suf in PERSISTENCE_EXACT_SUFFIXES:
        if low.endswith(suf):
            return suf.lstrip("/")
    return None


def _is_temp_exec_target(norm: str) -> bool:
    if not norm:
        return False
    low = norm.lower()
    ext = _split_ext(low)
    if ext not in EXEC_EXTS:
        return False
    if any(low.startswith(pref) for pref in TEMP_EXEC_PREFIXES):
        return True
    if any(sub in low for sub in TEMP_EXEC_SUBSTRINGS):
        return True
    return False


class _PidState:
    __slots__ = ("doc_events", "last_alert_ts", "exe", "app_id", "uid")

    def __init__(self, max_events: int):
        # Bounded deque of (ts, normalized_doc_path)
        self.doc_events: collections.deque = collections.deque(maxlen=max_events)
        self.last_alert_ts: dict[str, float] = {}
        self.exe: str = ""
        self.app_id: str = "unknown"
        self.uid: int = 0


class BehaviouralEvaluator:
    """Stateful, memory-bounded behavioural rule evaluator for process/file event streams."""

    def __init__(self, cfg: RuleConfig | None = None):
        self.cfg = cfg or RuleConfig()
        self._pids: collections.OrderedDict[int, _PidState] = collections.OrderedDict()
        self.recent_alerts: collections.deque[BehaviouralAlert] = collections.deque(
            maxlen=self.cfg.max_alert_history
        )
        self.stats: collections.Counter = collections.Counter()

    @property
    def tracked_pid_count(self) -> int:
        return len(self._pids)

    def _get_state(self, ev: ProcessEvent) -> _PidState:
        st = self._pids.get(ev.pid)
        if st is not None:
            self._pids.move_to_end(ev.pid)
        else:
            if len(self._pids) >= self.cfg.max_tracked_pids:
                self._pids.popitem(last=False)
                self.stats["pids_evicted"] += 1
            st = _PidState(self.cfg.max_events_per_pid)
            self._pids[ev.pid] = st
        if ev.exe:
            st.exe = _norm_path(ev.exe) or _clean_label(ev.exe, max_len=MAX_PATH_LEN)
        if ev.app_id:
            cleaned_app = _clean_label(ev.app_id, max_len=64)
            if cleaned_app:
                st.app_id = cleaned_app
        st.uid = ev.uid
        return st

    def _in_cooldown(self, st: _PidState, rule_id: str, ts: float) -> bool:
        prev = st.last_alert_ts.get(rule_id)
        if prev is None:
            return False
        if ts < prev:
            return False
        return (ts - prev) < self.cfg.alert_cooldown_s

    def _emit(self, st: _PidState, alert: BehaviouralAlert) -> BehaviouralAlert:
        st.last_alert_ts[alert.rule_id] = alert.ts
        self.recent_alerts.append(alert)
        self.stats["alerts"] += 1
        self.stats[f"rule:{alert.rule_id}"] += 1
        return alert

    def process(self, ev: ProcessEvent) -> list[BehaviouralAlert]:
        if not isinstance(ev, ProcessEvent):
            raise TypeError("ev must be a ProcessEvent")
        """Evaluate one event and return any alerts triggered (0 or more)."""
        if not isinstance(ev, ProcessEvent):
            raise TypeError("expected ProcessEvent")
        self.stats["events"] += 1
        if ev.kind == "exit":
            if self._pids.pop(ev.pid, None) is not None:
                self.stats["pids_exited"] += 1
            return []

        st = self._get_state(ev)
        if st.app_id in self.cfg.trusted_app_ids:
            self.stats["trusted_skipped"] += 1
            return []

        alerts: list[BehaviouralAlert] = []
        path = _norm_path(ev.path)
        dst = _norm_path(ev.dst_path)

        # Rule 1: WCOS-BEH-001 — rapid multi-document rewrite/rename/unlink burst
        if ev.kind in ("write", "rename", "unlink"):
            target_doc = None
            if _is_document_path(path):
                target_doc = path
            elif ev.kind == "rename" and _is_document_path(dst):
                target_doc = dst
            if target_doc is not None:
                cutoff = ev.ts - self.cfg.doc_window_s
                while st.doc_events and st.doc_events[0][0] < cutoff:
                    st.doc_events.popleft()
                st.doc_events.append((ev.ts, target_doc))
                distinct = list(dict.fromkeys(p for _, p in st.doc_events))
                if len(distinct) >= self.cfg.doc_threshold and not self._in_cooldown(st, "WCOS-BEH-001", ev.ts):
                    alerts.append(self._emit(st, BehaviouralAlert(
                        rule_id="WCOS-BEH-001",
                        rule_name="rapid_document_rewrite",
                        severity="high",
                        pid=ev.pid,
                        uid=st.uid,
                        app_id=st.app_id,
                        exe=st.exe,
                        ts=ev.ts,
                        reason=(
                            f"Process pid={ev.pid} ({st.exe or 'unknown'}) modified "
                            f"{len(distinct)} distinct user documents within {self.cfg.doc_window_s:.1f}s "
                            f"(threshold {self.cfg.doc_threshold})"
                        ),
                        evidence={
                            "distinct_documents": len(distinct),
                            "window_s": self.cfg.doc_window_s,
                            "threshold": self.cfg.doc_threshold,
                            "sample_paths": distinct[:MAX_EVIDENCE_PATHS],
                        },
                    )))

        # Rule 2: WCOS-BEH-002 — startup/autorun persistence write or rename
        if ev.kind in ("write", "rename"):
            pers_path = dst if (ev.kind == "rename" and dst) else path
            loc = _match_persistence_target(pers_path)
            if loc is not None and not self._in_cooldown(st, "WCOS-BEH-002", ev.ts):
                alerts.append(self._emit(st, BehaviouralAlert(
                    rule_id="WCOS-BEH-002",
                    rule_name="startup_persistence_write",
                    severity="high",
                    pid=ev.pid,
                    uid=st.uid,
                    app_id=st.app_id,
                    exe=st.exe,
                    ts=ev.ts,
                    reason=(
                        f"Process pid={ev.pid} ({st.exe or 'unknown'}) wrote to startup/autorun "
                        f"persistence location '{loc}': {pers_path}"
                    ),
                    evidence={
                        "action": ev.kind,
                        "location": loc,
                        "path": pers_path,
                    },
                )))

        # Rule 3: WCOS-BEH-003 — execution from user-writable temp or Downloads directory
        if ev.kind == "exec" and _is_temp_exec_target(path):
            if not self._in_cooldown(st, "WCOS-BEH-003", ev.ts):
                alerts.append(self._emit(st, BehaviouralAlert(
                    rule_id="WCOS-BEH-003",
                    rule_name="suspicious_temp_exec",
                    severity="medium",
                    pid=ev.pid,
                    uid=st.uid,
                    app_id=st.app_id,
                    exe=st.exe or path,
                    ts=ev.ts,
                    reason=(
                        f"Process pid={ev.pid} executed binary from user-writable temp/download "
                        f"location: {path}"
                    ),
                    evidence={
                        "path": path,
                        "ppid": ev.ppid,
                    },
                )))

        return alerts

    def process_stream(self, events) -> list[BehaviouralAlert]:
        """Evaluate an iterable of ProcessEvent objects and return all emitted alerts."""
        out: list[BehaviouralAlert] = []
        for ev in events:
            out.extend(self.process(ev))
        return out
