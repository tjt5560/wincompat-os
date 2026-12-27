#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""App Compatibility Center list generator (skeleton, Phase 2; docs/roadmap/PHASES.md).

Builds one row per corpus app and bundle (compat/apps/corpus.toml) with its latest guest status, taken from the
newest local smoke run that executed boot.qemu.wine-7zip (testing/results/*/summary.json and the
entry's log). Per app: pass if every mapped CHECK passed, fail if any failed, skip if any skipped and
none failed, not-run if none of its checks appear, no-check if no check is mapped (testing/appdb/
checks.toml, or a corpus `checks` field). Output is Markdown (default) or JSON.

Launcher path: a separate column "Launcher path" shows the result of the app launched through
wcos-run and the scan hook (boot.qemu.launch-scan.*). It is read only from the corpus fields
launch_scan_status, launch_scan_image_sha256, launch_scan_log, launch_scan_first_launch_s and
launch_scan_record (compat/apps), never from the plain-Wine CHECK lines, so the two results are
never merged. launch_scan_log may be a file or a directory (evidence folder). An app without
launch_scan_status shows "not run", never pass. An unrecognised launch_scan_status shows "unknown".
The corpus records the result, so the column does not depend on git-ignored local runs.

Launcher path (KVM): a further separate column from the corpus launch_scan_kvm_status,
launch_scan_kvm_log, launch_scan_kvm_first_launch_s and launch_scan_kvm_record fields, in the
same format, kept apart from the TCG "Launcher path" column. No KVM data shows "not run".
Path guard: a log or record value that looks like a Windows or drive path (^[A-Za-z]:\\, or
contains a backslash) is printed as "(path withheld)" and reported on stderr, never printed.

  python3 testing/appdb/gen_list.py [--run RUN_ID] [--json] [--out FILE] [--check FILE]

--check FILE regenerates from the run named in FILE's header and exits 1 if FILE differs (stale).
Not yet in suite.toml: results are git-ignored, so a committed list needs a pinned source first.
"""
import argparse, json, os, pathlib, re, secrets, stat, sys, tomllib

MAX_TOML_BYTES = 4 * 1024 * 1024
MAX_JSON_BYTES = 4 * 1024 * 1024
MAX_LOG_BYTES = 32 * 1024 * 1024
MAX_CHECK_BYTES = 4 * 1024 * 1024
_FORBIDDEN_SYS_PREFIXES = ("/dev", "/proc", "/sys")

_PII_PATH_RE = re.compile(
    r"""(?:[/\\]root(?:[/\\][^/\\\s'"\):]+)?(?![A-Za-z0-9_-])|[/\\](?:home|Users|run[/\\]media|media|mnt)[/\\][^/\\\s'"\):]+|[A-Za-z]:[/\\]+Users[/\\]+[^/\\\s'"\):]+)""",
    re.IGNORECASE,
)


def _safe_fchmod(fd: int, mode: int) -> None:
    try:
        os.fchmod(fd, mode)
    except (PermissionError, OSError):
        pass


def _scrub_pii(text: str) -> str:
    s = str(text)
    if "%" not in s and "&" not in s:
        return _PII_PATH_RE.sub("/<user-dir>", s)
    chars = list(s)
    starts = list(range(len(s)))
    ends = [i + 1 for i in range(len(s))]
    for _ in range(4):
        dec: list[str] = []
        nstarts: list[int] = []
        nends: list[int] = []
        i = 0
        n = len(chars)
        changed = False
        while i < n:
            if chars[i] == "%":
                if i + 5 < n and chars[i + 1] in ("u", "U"):
                    h4 = "".join(chars[i + 2 : i + 6])
                    if all(c in "0123456789abcdefABCDEF" for c in h4):
                        val = int(h4, 16)
                        if 0x20 <= val <= 0x7E:
                            dec.append(chr(val))
                            nstarts.append(starts[i])
                            nends.append(ends[i + 5])
                            i += 6
                            changed = True
                            continue
                if i + 2 < n:
                    h = chars[i + 1] + chars[i + 2]
                    if h[0] in "0123456789abcdefABCDEF" and h[1] in "0123456789abcdefABCDEF":
                        val = int(h, 16)
                        if 0x20 <= val <= 0x7E:
                            dec.append(chr(val))
                            nstarts.append(starts[i])
                            nends.append(ends[i + 2])
                            i += 3
                            changed = True
                            continue
            elif chars[i] == "&":
                semi = -1
                limit = min(n, i + 10)
                for j in range(i + 1, limit):
                    if chars[j] == ";":
                        semi = j
                        break
                    if chars[j] in ("&", " ", "\t", "\n", "\r"):
                        break
                if semi > i + 1:
                    ent = "".join(chars[i + 1 : semi])
                    ent_l = ent.lower()
                    rep = ""
                    if ent_l == "bsol":
                        rep = "\\"
                    elif ent_l == "sol":
                        rep = "/"
                    elif ent_l.startswith("#x") and len(ent_l) > 2 and all(c in "0123456789abcdef" for c in ent_l[2:]):
                        val = int(ent_l[2:], 16)
                        if 0x20 <= val <= 0x7E:
                            rep = chr(val)
                    elif ent_l.startswith("#") and len(ent_l) > 1 and ent_l[1:].isdigit():
                        val = int(ent_l[1:], 10)
                        if 0x20 <= val <= 0x7E:
                            rep = chr(val)
                    if rep:
                        dec.append(rep)
                        nstarts.append(starts[i])
                        nends.append(ends[semi])
                        i = semi + 1
                        changed = True
                        continue
            dec.append(chars[i])
            nstarts.append(starts[i])
            nends.append(ends[i])
            i += 1
        chars, starts, ends = dec, nstarts, nends
        if not changed:
            break
    decoded = "".join(chars)
    out: list[str] = []
    last = 0
    for m in _PII_PATH_RE.finditer(decoded):
        if m.start() == m.end():
            continue
        os_ = starts[m.start()]
        oe = ends[m.end() - 1]
        out.append(s[last:os_])
        out.append("/<user-dir>")
        last = oe
    out.append(s[last:])
    return "".join(out)


def _is_forbidden_sys_path(raw: str) -> bool:
    collapsed = "/" + raw.lstrip("/") if raw.startswith("/") else raw
    norm = os.path.normpath(collapsed)
    return any(norm == p or norm.startswith(p + "/") for p in _FORBIDDEN_SYS_PREFIXES)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _assert_safe_raw_path(raw: str, label: str = "path") -> pathlib.Path:
    if not isinstance(raw, str) or not raw or not raw.strip() or "\x00" in raw or _has_control_chars(raw):
        raise ValueError(f"{label}: empty, whitespace-only, NUL, or control-character path")
    return _assert_safe_path(pathlib.Path(raw), label=label)


def _assert_safe_path(path: pathlib.Path, label: str = "path") -> pathlib.Path:
    raw = os.fspath(path)
    if not isinstance(raw, str) or not raw or not raw.strip() or "\x00" in raw or _has_control_chars(raw):
        raise ValueError(f"{label}: empty, whitespace-only, NUL, or control-character path")
    if ".." in path.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"{label}: refusing parent traversal in {_scrub_pii(str(path))}")
    if _is_forbidden_sys_path(raw):
        raise ValueError(f"{label}: refusing system path {path}")
    cur = path if path.is_absolute() else (pathlib.Path.cwd() / path)
    for anc in cur.parents:
        try:
            ast = os.lstat(anc)
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"{label}: non-directory ancestor in {_scrub_pii(str(anc))}") from exc
        if stat.S_ISLNK(ast.st_mode) or not stat.S_ISDIR(ast.st_mode):
            raise ValueError(f"{label}: refusing non-directory or symlinked ancestor {_scrub_pii(str(anc))}")
    try:
        st = os.lstat(cur)
    except FileNotFoundError:
        st = None
    except NotADirectoryError as exc:
        raise ValueError(f"{label}: non-directory ancestor in {_scrub_pii(str(cur))}") from exc
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"{label}: refusing symlink {cur}")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise ValueError(f"{label}: refusing special file {cur}")
    resolved = os.path.realpath(str(cur))
    if _is_forbidden_sys_path(resolved):
        raise ValueError(f"{label}: refusing resolved system path {resolved}")
    return path


def _strict_json_loads(raw: str):
    def _no_dups(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    def _no_nonfinite(tok: str):
        raise ValueError(f"non-finite JSON constant: {tok!r}")

    return json.loads(raw, object_pairs_hook=_no_dups, parse_constant=_no_nonfinite)


def _read_regular_text(path: pathlib.Path, max_bytes: int, *, errors: str = "strict", label: str = "path") -> str:
    _assert_safe_path(path, label=label)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label}: refusing non-regular file {_scrub_pii(str(path))}")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise PermissionError(f"{label}: file has no read permission bits ({_scrub_pii(str(path))})")
        if st.st_size > max_bytes:
            raise ValueError(f"{label}: {path} exceeds {max_bytes} bytes")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"{label}: {path} exceeds {max_bytes} bytes")
            chunks.append(chunk)
    finally:
        os.close(fd)
    return b"".join(chunks).decode("utf-8", errors=errors)


def _assert_writable_dir(path: pathlib.Path, label: str = "directory") -> pathlib.Path:
    p = _assert_safe_path(path, label=label)
    target = p
    while not os.path.lexists(target) and target != target.parent:
        target = target.parent
    try:
        st = os.lstat(target)
    except OSError as exc:
        raise ValueError(f"{label}: inaccessible directory ({_scrub_pii(str(target))})") from exc
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"{label}: not a directory ({_scrub_pii(str(target))})")
    if (stat.S_IMODE(st.st_mode) & 0o222) == 0 or not os.access(target, os.W_OK):
        raise PermissionError(f"{label}: read-only directory ({_scrub_pii(str(target))})")
    try:
        vfs = os.statvfs(target)
    except OSError:
        vfs = None
    flag = getattr(vfs, "f_flag", None)
    if isinstance(flag, int) and hasattr(os, "ST_RDONLY") and (flag & os.ST_RDONLY):
        raise PermissionError(f"{label}: read-only filesystem ({_scrub_pii(str(target))})")
    return p


def _write_text_atomic(path: pathlib.Path, text: str, mode: int = 0o644) -> None:
    _assert_safe_path(path, label="--out")
    if os.path.lexists(path):
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"--out: refusing non-regular target {path}")
    parent = path.parent
    _assert_writable_dir(parent, label="--out parent")
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp_name = str(parent / f".appdb-{os.getpid()}-{secrets.token_hex(8)}.tmp")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(tmp_name, flags, 0o600)
    try:
        try:
            _safe_fchmod(fd, mode)
        except OSError:
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise

ROOT = pathlib.Path(__file__).resolve().parents[2]
ENTRY = "boot.qemu.wine-7zip"
CHECK_RE = re.compile(r"^WCOS-WINE: CHECK (\S+) (PASS|FAIL|SKIP)\b", re.M)
RUN_HDR = re.compile(r"^Source run: `([^`]+)`", re.M)


def latest_run(results, run_id=None):
    """(run_dir, summary) of run_id, or the newest run whose summary has ENTRY with a log."""
    _assert_safe_path(results, label="--results-dir")
    if run_id is not None:
        if not run_id or "/" in run_id or "\\" in run_id or ".." in run_id or "\x00" in run_id or _has_control_chars(run_id):
            raise ValueError(f"--run: unsafe run id {run_id!r}")
        dirs = [results / run_id]
    else:
        dirs = sorted((p for p in results.iterdir() if not p.is_symlink() and p.is_dir()), reverse=True)
    for d in dirs:
        if d.is_symlink() or not d.is_dir():
            continue
        try:
            s = _strict_json_loads(_read_regular_text(d / "summary.json", MAX_JSON_BYTES, label="summary.json"))
        except (OSError, ValueError):
            continue
        if not isinstance(s, dict):
            continue
        log_path = d / f"{ENTRY}.log"
        results_list = s.get("results", [])
        if isinstance(results_list, list) and any(isinstance(r, dict) and r.get("name") == ENTRY for r in results_list) and not log_path.is_symlink() and log_path.is_file():
            return d, s
    return None, None


def parse_checks(log_text):
    out = {}
    for name, st in CHECK_RE.findall(log_text.replace("\r", "")):
        out[name] = "FAIL" if out.get(name) == "FAIL" else st  # a repeated check that failed once stays failed
    return out


def app_status(checks, seen):
    if not checks:
        return "no-check"
    sts = [seen[c] for c in checks if c in seen]
    if not sts:
        return "not-run"
    if "FAIL" in sts:
        return "fail"
    if "SKIP" in sts or len(sts) < len(checks):
        return "skip" if "SKIP" in sts else "partial"
    return "pass"


LS_KEYS = ("launch_scan_status", "launch_scan_image_sha256", "launch_scan_log",
           "launch_scan_first_launch_s", "launch_scan_record")
LS_KVM_KEYS = ("launch_scan_kvm_status", "launch_scan_kvm_log",
               "launch_scan_kvm_first_launch_s", "launch_scan_kvm_record")
DRIVE_RE = re.compile(r"^[A-Za-z]:\\")
WITHHELD = "(path withheld)"


def unsafe_path(value):
    """True if a corpus path looks like a Windows or drive path, or contains a backslash."""
    s = str(value)
    return bool(DRIVE_RE.match(s)) or "\\" in s


def launch_scan(app, root=ROOT, prefix="launch_scan_"):
    """Launcher-path result from the corpus <prefix>* fields, or None if the app has none.

    prefix "launch_scan_" is the TCG result; "launch_scan_kvm_" is the KVM result.
    """
    keys = LS_KVM_KEYS if prefix == "launch_scan_kvm_" else LS_KEYS
    if not any(k in app for k in keys):
        return None
    raw = str(app.get(prefix + "status", "")).strip()
    low = raw.lower()
    if low.startswith("passes-in-guest"):
        status = "pass"
    elif low.startswith("fails-in-guest"):
        status = "fail"
    elif low.startswith("skip"):
        status = "skip"
    elif not raw or low.startswith("not run") or low.startswith("not-run") or low.startswith("not tested"):
        status = "not run"
    else:
        status = "unknown"

    def path_info(value):
        if not value:
            return None
        if unsafe_path(value):
            return {"path": WITHHELD, "kind": "withheld"}
        rel = str(value).split(" (")[0].strip()  # corpus notes after the path, e.g. "(git-ignored ...)"
        if unsafe_path(rel):
            return {"path": WITHHELD, "kind": "withheld"}
        q = root / rel
        kind = "dir" if q.is_dir() else "file" if q.is_file() else "missing"
        return {"path": rel, "kind": kind}

    return {"status": status, "raw": raw or None,
            "image_sha256": app.get(prefix + "image_sha256"),
            "first_launch_s": app.get(prefix + "first_launch_s"),
            "log": path_info(app.get(prefix + "log")),
            "record": path_info(app.get(prefix + "record"))}


def launch_scan_cell(ls):
    if ls is None or ls["status"] == "not run":
        return "not run"
    parts = [ls["status"]]
    if ls["status"] == "unknown" and ls["raw"]:
        parts[0] = "unknown (" + ls["raw"].replace("|", "/") + ")"
    if ls["image_sha256"]:
        parts.append("image " + str(ls["image_sha256"])[:8])
    if ls["first_launch_s"] is not None:
        parts.append("first launch %s s" % ls["first_launch_s"])
    for key, label in (("log", "log"), ("record", "record")):
        info = ls[key]
        if info:
            note = "" if info["kind"] != "missing" else " (not on this box)"
            parts.append("%s `%s`%s%s" % (label, info["path"], "/" if info["kind"] == "dir" and not info["path"].endswith("/") else "", note))
    return "; ".join(parts)


def build(corpus, mapping, run_dir, summary):
    if not isinstance(corpus, dict):
        raise ValueError("--corpus: expected TOML table")
    if not isinstance(mapping, dict):
        raise ValueError("--map: expected [map] table")
    if not isinstance(summary, dict):
        raise ValueError("summary.json: expected JSON object")
    apps_list = corpus.get("app", [])
    bundles_list = corpus.get("bundle", [])
    if not isinstance(apps_list, list) or not isinstance(bundles_list, list):
        raise ValueError("--corpus: app and bundle entries must be arrays of tables")
    seen = parse_checks(_read_regular_text(run_dir / f"{ENTRY}.log", MAX_LOG_BYTES, errors="replace", label="run log")) if run_dir else {}
    rows = []
    for app in apps_list + bundles_list:  # Windows apps; [[tool]]/[[helper]] are not
        if not isinstance(app, dict) or not isinstance(app.get("id"), str) or not app["id"].strip():
            raise ValueError("--corpus: each app/bundle entry must be a table with a non-empty string id")
        raw_checks = app.get("checks")
        if raw_checks is not None and not isinstance(raw_checks, list):
            raise ValueError(f"--corpus: checks for {app['id']!r} must be a list")
        mapped_checks = mapping.get(app["id"], [])
        if not isinstance(mapped_checks, list):
            raise ValueError(f"--map: checks for {app['id']!r} must be a list")
        checks = raw_checks or mapped_checks
        rows.append({"id": app["id"], "name": app.get("name", ""), "arch": app.get("arch", ""),
                     "kind": app.get("kind", ""), "status": app_status(checks, seen),
                     "checks": {c: seen.get(c, "not-run") for c in checks},
                     "launch_scan": launch_scan(app),
                     "launch_scan_kvm": launch_scan(app, prefix="launch_scan_kvm_")})
    src = None
    if run_dir:
        artifacts = summary.get("build_artifacts")
        rootfs = artifacts.get("rootfs") if isinstance(artifacts, dict) else None
        rootfs_sha = rootfs.get("sha256") if isinstance(rootfs, dict) else None
        src = {"run": run_dir.name, "git": summary.get("git_full") or summary.get("git"),
               "rootfs_sha256": rootfs_sha}
    return {"source": src, "apps": rows}


def to_markdown(doc):
    s = doc["source"]
    lines = ["# App Compatibility Center (generated by testing/appdb/gen_list.py; do not edit)", ""]
    lines.append(f"Source run: `{s['run']}`, git `{s['git']}`, rootfs sha256 `{s['rootfs_sha256']}`" if s
                 else "Source run: `none` (no local run of boot.qemu.wine-7zip found)")
    lines += ["", "Status and Checks are the plain-Wine result. Launcher path is the separate launch-scan result "
              "(corpus launch_scan_* fields); not run means no launcher-path result is recorded. "
              "Launcher path (KVM) is the same launch-scan result under KVM (corpus launch_scan_kvm_* fields).",
              "", "| App | Arch | Kind | Status | Checks | Launcher path | Launcher path (KVM) |",
              "|---|---|---|---|---|---|---|"]
    for r in doc["apps"]:
        ch = ", ".join(f"{c} {v}" for c, v in r["checks"].items()) or "none mapped"
        lines.append(f"| {r['id']} | {r['arch']} | {r['kind']} | {r['status']} | {ch} | {launch_scan_cell(r['launch_scan'])} | "
                f"{launch_scan_cell(r['launch_scan_kvm'])} |")
    return "\n".join(lines) + "\n"


def main(argv=None):
    os.umask(0o077)
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--corpus", default=str(ROOT / "compat/apps/corpus.toml"))
    ap.add_argument("--map", default=str(ROOT / "testing/appdb/checks.toml"))
    ap.add_argument("--results-dir", default=str(ROOT / "testing/results"))
    ap.add_argument("--run")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--out")
    ap.add_argument("--check")
    a = ap.parse_args(argv)
    try:
        corpus_path = _assert_safe_raw_path(a.corpus, label="--corpus")
        map_path = _assert_safe_raw_path(a.map, label="--map")
        corpus = tomllib.loads(_read_regular_text(corpus_path, MAX_TOML_BYTES, label="--corpus"))
        mapping = tomllib.loads(_read_regular_text(map_path, MAX_TOML_BYTES, label="--map")).get("map", {})
        run = a.run
        if run is not None and (not run or not run.strip() or _has_control_chars(run)):
            raise ValueError(f"--run: unsafe run id {run!r}")
        check_text = None
        if a.check is not None:
            check_path = _assert_safe_raw_path(a.check, label="--check")
            check_text = _read_regular_text(check_path, MAX_CHECK_BYTES, label="--check")
            m = RUN_HDR.search(check_text)
            run = m.group(1) if m and m.group(1) != "none" else None
        results = _assert_safe_raw_path(a.results_dir, label="--results-dir")
        if os.path.lexists(results) and not results.is_dir():
            raise ValueError(f"--results-dir: not a directory ({_scrub_pii(str(results))})")
        run_dir, summary = latest_run(results, run) if results.is_dir() else (None, None)
        if run and not run_dir:
            print(f"appdb: run {_scrub_pii(run)} not found or has no {ENTRY} log", file=sys.stderr)
            return 2
        doc = build(corpus, mapping, run_dir, summary or {})
        text = json.dumps(doc, indent=2, allow_nan=False) + "\n" if a.json else to_markdown(doc)
        if a.check:
            stale = check_text != text
            print(f"appdb: {_scrub_pii(a.check)} is {'STALE' if stale else 'up to date'}")
            return 1 if stale else 0
        if a.out is not None:
            _write_text_atomic(_assert_safe_raw_path(a.out, label="--out"), text)
        else:
            sys.stdout.write(text)
    except (OSError, ValueError, tomllib.TOMLDecodeError) as e:
        print(f"appdb: ERROR {_scrub_pii(str(e))}", file=sys.stderr)
        return 2
    c, lc, kc = {}, {}, {}
    for r in doc["apps"]:
        c[r["status"]] = c.get(r["status"], 0) + 1
        s = r["launch_scan"]["status"] if r["launch_scan"] else "not run"
        lc[s] = lc.get(s, 0) + 1
        k = r["launch_scan_kvm"]["status"] if r["launch_scan_kvm"] else "not run"
        kc[k] = kc.get(k, 0) + 1
        for col, res in (("Launcher path", r["launch_scan"]), ("Launcher path (KVM)", r["launch_scan_kvm"])):
            for key in ("log", "record"):
                if res and res[key] and res[key]["kind"] == "withheld":
                    print(f"appdb: warning: {r['id']}: {col} {key} looks like a Windows or drive path; "
                          f"printed as {WITHHELD}", file=sys.stderr)
    print("appdb: " + ", ".join(f"{v} {k}" for k, v in sorted(c.items())), file=sys.stderr)
    print("appdb launcher path: " + ", ".join(f"{v} {k}" for k, v in sorted(lc.items())), file=sys.stderr)
    print("appdb launcher path (KVM): " + ", ".join(f"{v} {k}" for k, v in sorted(kc.items())), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
