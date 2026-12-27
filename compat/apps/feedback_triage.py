#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline tester feedback aggregator & triage tool for wcos-compat-report-v1 files.

Zero network imports. Safely ingests a directory or list of report JSON files
(O_NOFOLLOW, S_ISREG, <= 16 KiB cap, refusing symlinks/FIFOs//dev|/proc|/sys),
validates every report fail-closed via compat_report.load_and_verify_report_file(),
cross-references compat_center.json into:
  - confirmed_works
  - known_unstable
  - new_regression   (Works corpus app reported unstable/broken)
  - unknown_app
and emits deterministic clean-room JSON + Markdown triage summaries (zero PII/paths).
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import errno
import json
import os
import re

_USER_PATH_RE = re.compile(
    r"(?:/(?:home|Users|run/media|media|mnt)/[^/\s:\x27\x22\)\]]+|/root(?:[\\/][^\\/\s:\x27\x22\)\]]*)?(?![A-Za-z0-9_-])|[A-Za-z]:[\\/]+Users[\\/]+[^\\/\s:\x27\x22\)\]]+)",
    re.IGNORECASE,
)



def _scrub_pct_tokens(text: str, scrub_fn) -> str:
    if "%" not in text and "\\" not in text and "&" not in text:
        return text

    def _dec(m):
        tok = m.group(0)
        if "%" not in tok and "\\" not in tok and "&" not in tok:
            return tok
        decoded = tok
        if "%" in tok or "&" in tok:
            for _ in range(3):
                next_dec = decoded
                if "%" in next_dec:
                    next_dec = re.sub(
                        r"%[uU]00([0-9A-Fa-f]{2})",
                        lambda h: chr(int(h.group(1), 16)) if 0x20 <= int(h.group(1), 16) <= 0x7E else h.group(0),
                        next_dec,
                    )
                    next_dec = re.sub(
                        r"%([0-9A-Fa-f]{2})",
                        lambda h: chr(int(h.group(1), 16)) if 0x20 <= int(h.group(1), 16) <= 0x7E else h.group(0),
                        next_dec,
                    )
                if "&" in next_dec:
                    next_dec = re.sub(
                        r"&#(?:(\d{1,7})|[xX]([0-9A-Fa-f]{1,6}));",
                        lambda h: (
                            chr(int(h.group(1), 10) if h.group(1) else int(h.group(2), 16))
                            if 0x20 <= (int(h.group(1), 10) if h.group(1) else int(h.group(2), 16)) <= 0x7E
                            else h.group(0)
                        ),
                        next_dec,
                    )
                    next_dec = re.sub(r"&bsol;", lambda _h: "\\", next_dec, flags=re.IGNORECASE)
                    next_dec = re.sub(r"&sol;", "/", next_dec, flags=re.IGNORECASE)
                if next_dec == decoded:
                    break
                decoded = next_dec
        if decoded != tok:
            scrubbed = scrub_fn(decoded)
            if scrubbed != decoded:
                return scrubbed
        if "\\" in decoded and not (len(decoded) >= 2 and decoded[0].isalpha() and decoded[1] == ":"):
            norm = decoded.replace("\\", "/")
            scrubbed_norm = scrub_fn(norm)
            if scrubbed_norm != norm:
                return scrubbed_norm
        return tok

    return re.sub(r"(?:&#?[A-Za-z0-9]+;|[^\s\"'()\[\]{}<>,;=])+", _dec, text)

def _scrub_user_path_raw(text: object) -> str:
    """Redact personal home-directory prefixes before printing diagnostics."""
    return _USER_PATH_RE.sub("<user-path>", str(text))
import pathlib
import secrets
import stat
import sys
from typing import Any, Sequence

def _scrub_user_path(text: object) -> str:
    return _scrub_user_path_raw(_scrub_pct_tokens(str(text), _scrub_user_path_raw))

SCHEMA_VERSION = "wcos-compat-feedback-triage-v1"
REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
DEFAULT_COMPAT_CENTER = REPO_ROOT / "compat" / "apps" / "compat_center.json"
DEFAULT_COMPAT_REPORT = REPO_ROOT / "compat" / "apps" / "compat_report.py"

FORBIDDEN_SYSTEM_PREFIXES = ("/dev", "/proc", "/sys")
MAX_REPORT_BYTES = 16 * 1024  # 16 KiB fail-closed cap per report file
BUCKETS = ("confirmed_works", "known_unstable", "new_regression", "unknown_app")


def _load_module(name: str, path: pathlib.Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module {name} from {_scrub_user_path(path)}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"disallowed JSON constant: {token}")


def _strict_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _raw_cli_path(raw: str) -> pathlib.Path:
    if not raw or not raw.strip() or "\x00" in raw or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise argparse.ArgumentTypeError("empty, whitespace-only, or control-character path refused")
    return pathlib.Path(raw)


def _check_not_system_path(path: pathlib.Path, label: str) -> None:
    raw = str(path)
    if not raw or not raw.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ValueError(f"{label}: refusing empty, whitespace-only, or control-character path")
    if ".." in path.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"{label}: refusing parent traversal in {_scrub_user_path(path)}")
    for candidate in (str(path), re.sub(r"/+", "/", raw), os.path.abspath(str(path)), str(path.resolve(strict=False))):
        for prefix in FORBIDDEN_SYSTEM_PREFIXES:
            if candidate == prefix or candidate.startswith(prefix + "/"):
                raise ValueError(f"{label}: refusing system path {_scrub_user_path(path)}")
    cur = pathlib.Path(os.path.abspath(str(path)))
    for anc in cur.parents:
        if anc == pathlib.Path(anc.anchor):
            break
        try:
            st = os.lstat(str(anc))
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"{label}: refusing non-directory ancestor {_scrub_user_path(anc)}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"{label}: refusing symlinked ancestor {_scrub_user_path(anc)}")
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"{label}: refusing non-directory ancestor {_scrub_user_path(anc)}")
    try:
        t_st = os.lstat(str(path))
    except FileNotFoundError:
        t_st = None
    except NotADirectoryError as exc:
        raise ValueError(f"{label}: refusing non-directory ancestor in {_scrub_user_path(path)}") from exc
    if t_st is not None:
        if stat.S_ISLNK(t_st.st_mode):
            raise ValueError(f"{label}: refusing symlink {_scrub_user_path(path)}")
        if stat.S_ISFIFO(t_st.st_mode) or stat.S_ISSOCK(t_st.st_mode) or stat.S_ISBLK(t_st.st_mode) or stat.S_ISCHR(t_st.st_mode):
            raise ValueError(f"{label}: refusing special file {_scrub_user_path(path)}")


def _check_safe_report_file(path: pathlib.Path) -> None:
    _check_not_system_path(path, "report")
    st = os.lstat(str(path))
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"report: refusing symlink {path.name}")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"report: refusing non-regular file {path.name}")
    if (st.st_mode & 0o444) == 0:
        raise ValueError(f"report: refusing unreadable file (mode 0000) {path.name}")
    if st.st_size > MAX_REPORT_BYTES:
        raise ValueError(f"report: file {path.name} exceeds {MAX_REPORT_BYTES} bytes ({st.st_size})")
    # Verify O_NOFOLLOW open succeeds and bounded read stays <= MAX_REPORT_BYTES
    fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0))
    try:
        raw = os.read(fd, MAX_REPORT_BYTES + 1)
    finally:
        os.close(fd)
    if len(raw) > MAX_REPORT_BYTES:
        raise ValueError(f"report: file {path.name} exceeds {MAX_REPORT_BYTES} bytes")


def _load_compat_center_index(cc_path: pathlib.Path) -> dict[str, dict[str, Any]]:
    _check_not_system_path(cc_path, "compat_center")
    st = os.lstat(str(cc_path))
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ValueError(f"compat_center: refusing unsafe path {_scrub_user_path(cc_path)}")
    if (st.st_mode & 0o444) == 0:
        raise ValueError(f"compat_center: refusing unreadable path (mode 0000) {_scrub_user_path(cc_path)}")
    fd = os.open(str(cc_path), os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0))
    try:
        raw = os.read(fd, 4 * 1024 * 1024)
    finally:
        os.close(fd)
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=_strict_json_pairs, parse_constant=_reject_json_constant)
    if not isinstance(data, dict):
        raise ValueError("compat_center.json: root must be a JSON object")
    apps = data.get("apps", [])
    if not isinstance(apps, list) or not all(isinstance(a, dict) for a in apps):
        raise ValueError("compat_center.json missing apps list")
    return {a["id"]: a for a in apps if isinstance(a, dict) and isinstance(a.get("id"), str)}


def _collect_input_files(inputs: Sequence[pathlib.Path]) -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    for p in inputs:
        _check_not_system_path(p, "input")
        st = os.lstat(str(p))
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"input: refusing symlink {p.name}")
        if stat.S_ISDIR(st.st_mode):
            with os.scandir(p) as it:
                entries = sorted(
                    (pathlib.Path(e.path) for e in it if e.name.endswith(".json")),
                    key=lambda x: x.name,
                )
            files.extend(entries)
        elif stat.S_ISREG(st.st_mode):
            files.append(p)
        else:
            raise ValueError(f"input: refusing non-regular path {p.name}")
    return files


def classify_report(report: dict[str, Any], cc_index: dict[str, dict[str, Any]]) -> str:
    """Classify one verified report against compat_center.json."""
    app_id = str(report.get("app_id", ""))
    observed = str(report.get("observed_status", "")).lower()
    entry = cc_index.get(app_id)
    if entry is None:
        return "unknown_app"
    corpus_status = str(entry.get("status", "")).lower()
    if corpus_status == "works":
        return "confirmed_works" if observed == "works" else "new_regression"
    return "known_unstable"


def triage_feedback(
    inputs: Sequence[pathlib.Path],
    *,
    compat_center_path: pathlib.Path = DEFAULT_COMPAT_CENTER,
    compat_report_path: pathlib.Path = DEFAULT_COMPAT_REPORT,
    deduplicate: bool = False,
) -> dict[str, Any]:
    """Ingest, verify fail-closed, and classify wcos-compat-report-v1 files."""
    files = _collect_input_files(inputs)
    cc_index = _load_compat_center_index(compat_center_path)
    cr = _load_module("compat_report", compat_report_path)

    counts = {b: 0 for b in BUCKETS}
    buckets: dict[str, list[dict[str, Any]]] = {b: [] for b in BUCKETS}
    seen_fingerprints: set[str] = set()
    duplicates_skipped = 0

    for fpath in files:
        _check_safe_report_file(fpath)
        report, verrs = cr.load_and_verify_report_file(fpath)
        if verrs or report is None:
            raise ValueError(f"report {fpath.name} failed verification: {'; '.join(verrs) or 'invalid'}")
        if deduplicate:
            fp = hashlib.sha256(
                json.dumps(report, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
            ).hexdigest()
            if fp in seen_fingerprints:
                duplicates_skipped += 1
                continue
            seen_fingerprints.add(fp)
        bucket = classify_report(report, cc_index)
        counts[bucket] += 1
        app_id = str(report.get("app_id", ""))
        corpus_entry = cc_index.get(app_id)
        item: dict[str, Any] = {
            "app_id": app_id,
            "app_version": str(report.get("app_version", "unknown")),
            "corpus_status": str(corpus_entry.get("status")) if corpus_entry else "unknown",
            "observed_status": str(report.get("observed_status", "")),
            "gpu_tier": str(report.get("gpu_tier", "")),
            "wcos_version": str(report.get("wcos_version", "")),
            "wine_version": str(report.get("wine_version", "")),
            "comment": str(report.get("comment", "")),
        }
        buckets[bucket].append(item)

    for b in BUCKETS:
        buckets[b].sort(key=lambda r: (r["app_id"], r["observed_status"], r["app_version"], r["comment"]))

    result: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "ok": True,
        "total_reports": sum(counts.values()),
        "counts": counts,
        "buckets": buckets,
    }
    if deduplicate:
        result["duplicates_skipped"] = duplicates_skipped
    return result


def render_triage_markdown(summary: dict[str, Any]) -> str:
    """Render a deterministic, clean-room Markdown triage summary (zero PII/paths)."""
    counts = summary["counts"]
    lines: list[str] = [
        "# WCOS Compatibility Feedback Triage Summary",
        "",
        f"- **Total verified reports:** {summary['total_reports']}",
        f"- **New regressions (`Works` -> `unstable`/`broken`):** {counts['new_regression']}",
        f"- **Confirmed works:** {counts['confirmed_works']}",
        f"- **Known unstable:** {counts['known_unstable']}",
        f"- **Unknown apps:** {counts['unknown_app']}",
        "",
    ]

    sections = (
        ("new_regression", "New Regressions (Action Needed)"),
        ("known_unstable", "Known Unstable Reports"),
        ("unknown_app", "Unknown Apps (Not in Corpus)"),
        ("confirmed_works", "Confirmed Works"),
    )
    for key, heading in sections:
        items = summary["buckets"][key]
        lines.append(f"## {heading} ({len(items)})")
        lines.append("")
        if not items:
            lines.append("- None.")
            lines.append("")
            continue
        lines.append("| App ID | Version | Corpus | Observed | GPU Tier | Note |")
        lines.append("|---|---|---|---|---|---|")
        for r in items:
            note = r["comment"].replace("|", "/").replace("\n", " ").strip()
            lines.append(
                f"| `{r['app_id']}` | {r['app_version']} | {r['corpus_status']} | "
                f"{r['observed_status']} | {r['gpu_tier']} | {note} |"
            )
        lines.append("")
    return "\n".join(lines)


def _atomic_write_text(dest: pathlib.Path, content: str, mode: int = 0o600) -> None:
    _check_not_system_path(dest, "output")
    try:
        st_dst = os.lstat(str(dest))
        if stat.S_ISLNK(st_dst.st_mode):
            raise ValueError(f"output: refusing symlink {_scrub_user_path(dest)}")
        if not stat.S_ISREG(st_dst.st_mode):
            raise ValueError(f"output: refusing non-regular target {_scrub_user_path(dest)}")
    except FileNotFoundError:
        pass
    existing_anc = None
    for cand in (dest.parent, *dest.parent.parents):
        if cand.exists():
            existing_anc = cand
            break
    if existing_anc is not None:
        try:
            sv = os.statvfs(str(existing_anc))
        except OSError:
            sv = None
        if sv is not None and isinstance(sv.f_flag, int) and (sv.f_flag & getattr(os, "ST_RDONLY", 1)):
            raise PermissionError(errno.EROFS, "output directory is read-only", _scrub_user_path(existing_anc))
        st_anc = os.lstat(str(existing_anc))
        if stat.S_ISLNK(st_anc.st_mode):
            raise ValueError(f"refusing symlinked parent directory: {_scrub_user_path(existing_anc)}")
        if (st_anc.st_mode & 0o222) == 0 or not os.access(str(existing_anc), os.W_OK | os.X_OK):
            raise PermissionError(errno.EACCES, "output directory is not writable", _scrub_user_path(existing_anc))
    dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    payload = content.encode("utf-8")
    tmp = dest.parent / f".{dest.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0), mode)
    try:
        try:
            os.fchmod(fd, mode)
        except OSError as exc:
            if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EINVAL, getattr(errno, "ENOSYS", errno.EOPNOTSUPP)):
                raise
        view = memoryview(payload)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write while writing feedback triage output")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(str(tmp), str(dest))
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(str(tmp))
        except OSError:
            pass
        raise


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Aggregate and triage verified wcos-compat-report-v1 feedback files.")
    ap.add_argument("inputs", nargs="+", type=_raw_cli_path, help="Report JSON file(s) or directory")
    ap.add_argument("--compat-center", type=_raw_cli_path, default=DEFAULT_COMPAT_CENTER)
    ap.add_argument("--json", action="store_true", help="Print triage JSON to stdout")
    ap.add_argument("--markdown", action="store_true", help="Print triage Markdown to stdout")
    ap.add_argument("--out-json", type=_raw_cli_path, default=None, help="Write deterministic triage JSON (0600)")
    ap.add_argument("--out-md", type=_raw_cli_path, default=None, help="Write deterministic triage Markdown (0600)")
    ap.add_argument("--dedupe", action="store_true", help="Deduplicate identical canonical reports before bucketing")
    args = ap.parse_args(argv)

    try:
        summary = triage_feedback(args.inputs, compat_center_path=args.compat_center, deduplicate=args.dedupe)
        md_text = render_triage_markdown(summary)
        json_text = json.dumps(summary, indent=2, sort_keys=True, allow_nan=False) + "\n"
        if args.out_json is not None:
            _atomic_write_text(args.out_json, json_text, mode=0o600)
        if args.out_md is not None:
            _atomic_write_text(args.out_md, md_text, mode=0o600)
    except (OSError, ValueError) as exc:
        print(f"feedback-triage: error: {_scrub_user_path(exc)}", file=sys.stderr)
        return 2

    if args.json:
        print(json_text, end="")
    elif args.markdown:
        print(md_text, end="")
    else:
        c = summary["counts"]
        print(
            f"FEEDBACK-TRIAGE: OK (total={summary['total_reports']}, "
            f"confirmed_works={c['confirmed_works']}, known_unstable={c['known_unstable']}, "
            f"new_regression={c['new_regression']}, unknown_app={c['unknown_app']})"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
