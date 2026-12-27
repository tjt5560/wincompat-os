#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""App Compatibility Center skeleton (Phase 2 exit 4; docs/roadmap/PHASES.md).

Reads compat/apps/corpus.toml (the tracked record of each app's last verified guest result) and
writes docs/compat/COMPATIBILITY_STATUS.md: one row per [[app]] and [[bundle]] with the
user-facing status tier from docs/compat/COMPATIBILITY_CENTER.md section 2 (Works, Works with
issues, Unstable, Not working, Not tested yet), the latest verified guest check summary and the
evidence record.

It also writes compat/apps/compat_center.json, the same labels for the desktop's Start search and
Compatibility Center (fields: docs/compat/COMPATIBILITY_CENTER.md section 7.2). --write and --check cover both.

The output depends only on corpus.toml, so it is the same on every machine (no git-ignored run
logs). testing/appdb/gen_list.py is Testing's separate list built from local smoke runs.

  python3 compat/apps/gen_compat_center.py --write   # regenerate docs/compat/COMPATIBILITY_STATUS.md
  python3 compat/apps/gen_compat_center.py --check   # exit 1 if the committed file is stale
  python3 compat/apps/gen_compat_center.py           # print the generated list

Status mapping (honest: an app is only "Works" if its recorded status says it passed in the guest):
  passes-in-guest...        -> Works
  passes-with-issues...     -> Works with issues
  unstable...               -> Unstable
  fails-in-guest...         -> Not working
  not-run, skip, no-check   -> Not tested yet
  anything else             -> Not tested yet (unrecognised status), shown with the raw status
"""
import argparse, errno, difflib, importlib.util, json, os, pathlib, re, secrets, stat, sys, tempfile, tomllib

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

def _scrub_user_path(text: object) -> str:
    return _scrub_user_path_raw(_scrub_pct_tokens(str(text), _scrub_user_path_raw))

ROOT = pathlib.Path(__file__).resolve().parents[2]
CORPUS = ROOT / "compat/apps/corpus.toml"
OUT = ROOT / "docs/compat/COMPATIBILITY_STATUS.md"
DATA = ROOT / "compat/apps/compat_center.json"

TIERS = [  # (key, label) in display order
    ("works", "Works"),
    ("works_with_issues", "Works with issues"),
    ("unstable", "Unstable"),
    ("not_working", "Not working"),
    ("unknown", "Not tested yet"),
]
LABEL = dict(TIERS)


def tier_for(status):
    """(tier key, note) for a corpus status string. Never returns 'works' without a pass."""
    s = str(status or "").strip()
    low = s.lower()
    if low.startswith("passes-in-guest"):
        return "works", ""
    if low.startswith(("passes-with-issues", "works-with-issues", "works_with_issues")):
        return "works_with_issues", ""
    if low.startswith("unstable"):
        return "unstable", ""
    if low.startswith("fails-in-guest"):
        return "not_working", ""
    if low in ("", "not-run", "not run", "not tested", "not tested yet") or low.startswith(("skip", "no-check")):
        return "unknown", ""
    return "unknown", "unrecognised status"


def check_summary(entry, tier):
    """The recorded guest result, trimmed to the summary and the checks that passed."""
    s = str(entry.get("status", "")).strip()
    if tier == "unknown" and not s.lower().startswith(("skip", "no-check")) and tier_for(s)[1] == "":
        return "no guest run recorded"
    # "passes-in-guest (2026-12-15 08:11 ..., summary 24 passed 0 failed: a, b PASS)" -> keep the detail
    m = re.match(r"^[^(]*\((.*)\)\s*$", s)
    text = m.group(1) if m else s
    rootfs = entry.get("guest_rootfs_sha256")
    if rootfs and tier != "unknown":
        text += f"; rootfs {str(rootfs)[:8]}"
    return text


def cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ").strip()


def record_link(entry, out_path):
    rec = entry.get("guest_record")
    if not rec:
        return "none recorded"
    rec = str(rec).split(" (")[0].strip()
    if "\\" in rec or re.match(r"^[A-Za-z]:", rec) or rec.startswith("/"):
        return "(path withheld)"
    try:
        rel = os.path.relpath(ROOT / rec, ROOT / "docs/compat").replace(os.sep, "/")
    except ValueError:
        rel = rec
    missing = "" if (ROOT / rec).is_file() else " (missing)"
    return f"[{rec}]({rel}){missing}"


def rows(corpus):
    out = []
    for section in ("app", "bundle"):
        for e in corpus.get(section, []):
            tier, note = tier_for(e.get("status"))
            out.append({
                "section": section, "id": e["id"], "name": e.get("name", ""),
                "version": e.get("version", ""), "arch": e.get("arch", ""), "kind": e.get("kind", ""),
                "tier": tier, "note": note, "summary": check_summary(e, tier), "entry": e,
            })
    return out


def coverage(rs, arch, kind):
    hits = [r for r in rs if r["arch"] == arch and r["kind"] == kind]
    if not hits:
        return "no corpus entry"
    return "; ".join(f"`{r['id']}` {LABEL[r['tier']]}" for r in hits)


def image_result(run, app_id):
    """How many of an image's corpus runs the app passed. An app the run doesn't list was not run."""
    n = run.get("passed", {}).get(app_id)
    return "not run" if n is None else f"{n} of {run['runs']} passed"


def generate(corpus, out_path=OUT):
    rs = rows(corpus)
    runs = corpus.get("image_run", [])
    counts = {k: 0 for k, _ in TIERS}
    for r in rs:
        counts[r["tier"]] += 1
    n_app = sum(r["section"] == "app" for r in rs)
    n_bundle = sum(r["section"] == "bundle" for r in rs)
    lines = [
        "# WCOS App Compatibility Status",
        "<!-- SPDX-License-Identifier: MPL-2.0 -->",
        "",
        "<!-- Generated by compat/apps/gen_compat_center.py from compat/apps/corpus.toml. Do not edit by hand;",
        "     run: python3 compat/apps/gen_compat_center.py --write -->",
        "",
        "Generated by `compat/apps/gen_compat_center.py` from `compat/apps/corpus.toml`. Status tiers are the",
        "user-facing labels from [COMPATIBILITY_CENTER.md](COMPATIBILITY_CENTER.md) section 2. An app is only",
        "labelled **Works** when its recorded corpus status says it passed in the QEMU guest.",
        "",
        "## Summary",
        "",
        f"- Entries: {len(rs)} ({n_app} `[[app]]`, {n_bundle} `[[bundle]]`)",
    ]
    for k, label in TIERS:
        lines.append(f"- {label}: {counts[k]}")
    lines += [
        f"- 32-bit GUI coverage: {coverage(rs, 'x86', 'gui')}",
        f"- 32-bit console coverage: {coverage(rs, 'x86', 'console')}",
        "- The \"Latest verified guest check\" column can cite an older run on an older test disk (named by its rootfs hash).",
        "  Runs of the whole corpus on a system image have their own columns, described under \"Image runs\".",
        "",
        "## Apps",
        "",
        "| App ID | Name | Version | Arch | Kind | Status | " + "".join(f"{cell(x['label'])}, `{x['image_sha256'][:8]}` | " for x in runs)
        + "Latest verified guest check | Evidence |",
        "|---|---|---|---|---|---|---|---|" + "---|" * len(runs),
    ]
    for r in rs:
        label = LABEL[r["tier"]] + (f" ({r['note']})" if r["note"] else "")
        lines.append("| " + " | ".join([
            f"`{cell(r['id'])}`", cell(r["name"]), cell(r["version"]), cell(r["arch"]), cell(r["kind"]),
            label, *(image_result(x, r["id"]) for x in runs), cell(r["summary"]), record_link(r["entry"], out_path)]) + " |")
    if runs:
        lines += ["", "## Image runs", ""]
        for x in runs:
            lines.append(f"- **{cell(x['label'])}, {x['date']}:** {x['runs']} runs of the whole corpus on `{cell(x['image'])}` "
                         f"`{x['image_sha256'][:8]}`, commit `{x['commit']}`. "
                         f"{cell(x.get('note', ''))} Record: {record_link({'guest_record': x['record']}, out_path)}")
    issues = [r for r in rs if r["entry"].get("open_issue")]
    if issues:
        lines += ["", "## Open issues", ""]
        for r in issues:
            e = {"guest_record": r["entry"].get("open_issue_record")}
            lines.append(f"- `{r['id']}`: {cell(r['entry']['open_issue'])} Record: {record_link(e, out_path)}")
    gt = _load_gpu_tiers()
    lines += [
        "",
        "## GPU tiers (DXVK vs WineD3D)",
        "",
        "Aligned with `kernel/systemd-image/wcos-hwcheck.py` tiers; see "
        "[GPU_TIER_COMPATIBILITY.md](GPU_TIER_COMPATIBILITY.md).",
        "",
        "| Tier | Default D3D backend | Vulkan / DXVK | Fallback note |",
        "|---|---|---|---|",
    ]
    for t in gt.gpu_tiers_catalog():
        lines.append(
            f"| **{cell(t['tier'])}** | `{cell(t['d3d_backend'])}` | "
            f"{'Yes' if t['vulkan_dxvk'] else 'No'} | {cell(t['fallback_note'])} |"
        )
    return "\n".join(lines) + "\n"


def alternative(corpus, r, by_id):
    """The one app to suggest instead. Raises ValueError unless our own runs back it up."""
    alt = r["entry"].get("alternative")
    if not alt:
        return None
    a = by_id.get(alt["app"])
    if r["tier"] in ("works", "unknown"):
        raise ValueError(f"{r['id']}: has an alternative, but its status is {LABEL[r['tier']]}")
    if not a or a["tier"] != "works":
        raise ValueError(f"{r['id']}: the alternative {alt['app']} isn't a corpus app that Works")
    runs = corpus.get("image_run", [])
    if not runs or any(x["passed"].get(a["id"]) != x["runs"] for x in runs):
        raise ValueError(f"{r['id']}: the alternative {alt['app']} didn't pass every recorded image run")
    return {"id": a["id"], "name": a["entry"].get("display_name") or a["name"], "reason": alt["reason"]}


def _load_sibling_module(filename, mod_name):
    mod_path = pathlib.Path(__file__).resolve().parent / filename
    spec = importlib.util.spec_from_file_location(mod_name, mod_path)
    if not spec or not spec.loader:
        raise RuntimeError(f"cannot load {mod_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_desktop_metadata():
    return _load_sibling_module("desktop_metadata.py", "wcos_desktop_metadata_gen")


def _load_gpu_tiers():
    return _load_sibling_module("gpu_tiers.py", "wcos_gpu_tiers_gen")


def desktop_data(corpus):
    """compat_center.json: what the desktop shows for each app. No paths, logs or machine names."""
    dm = _load_desktop_metadata()
    gt = _load_gpu_tiers()
    rs = rows(corpus)
    by_id, apps = {r["id"]: r for r in rs}, []
    for r in rs:
        e, v = r["entry"], r["version"]
        if r["tier"] not in ("works", "unknown") and not e.get("status_summary"):
            raise ValueError(f"{r['id']}: is {LABEL[r['tier']]}, so it needs a status_summary for users")
        default = {"works": f"Version {v} passed our automatic checks.", "unknown": "WCOS hasn't tested this app yet."}
        exe_name = pathlib.PurePosixPath(e.get("exe") or e.get("file", "")).name
        item = {
            "id": r["id"], "name": e.get("display_name") or r["name"], "version": v, "arch": r["arch"], "kind": r["kind"],
            "exe": exe_name,
            "sha256": e.get("exe_sha256") or e.get("member_sha256") or e.get("sha256", ""),
            "status": r["tier"], "label": LABEL[r["tier"]],
            "summary": e.get("status_summary") or default[r["tier"]],
            "alternative": alternative(corpus, r, by_id),
        }
        gpu_meta = gt.gpu_metadata_for_app(e)
        if exe_name:
            merged = {**item, **gpu_meta}
            hints = dm.window_hints_for_app(merged)
            mime_types = list(dm.mime_types_for_app(merged))
            wm_class = hints["startup_wm_class"]
            if not wm_class or any(ord(c) < 0x20 or ord(c) == 0x7F for c in wm_class):
                raise ValueError(f"{r['id']}: invalid startup_wm_class")
            for mt in mime_types:
                if not dm.MIME_TOKEN_RE.fullmatch(mt):
                    raise ValueError(f"{r['id']}: invalid MIME type {mt!r}")
            if r["kind"] != "gui" and mime_types:
                raise ValueError(f"{r['id']}: non-GUI app cannot declare MIME types")
            item["startup_wm_class"] = wm_class
            item["mime_types"] = mime_types
            item["terminal"] = (r["kind"] == "console")
            item["wayland_ready"] = (r["kind"] == "gui" and r["tier"] == "works")
            merged.update({
                "startup_wm_class": wm_class,
                "mime_types": mime_types,
                "terminal": item["terminal"],
                "wayland_ready": item["wayland_ready"],
            })
            rendered = dm.render_desktop_entry(merged, f"/opt/wcos/app/{exe_name}")
            problems = dm.validate_desktop_entry(rendered, {merged["id"]: merged})
            if problems:
                raise ValueError(f"{r['id']}: invalid desktop metadata: {'; '.join(problems)}")
        else:
            item["startup_wm_class"] = ""
            item["mime_types"] = []
            item["terminal"] = (r["kind"] == "console")
            item["wayland_ready"] = False
        item.update(gpu_meta)
        apps.append(item)
    apps.sort(key=lambda a: (a["name"].casefold(), a["id"]))
    payload = {
        "format": 1,
        "source": "compat/apps/corpus.toml",
        "gpu_tiers": gt.gpu_tiers_catalog(),
        "apps": apps,
    }
    return json.dumps(payload, indent=1, ensure_ascii=False, allow_nan=False) + "\n"


_FORBIDDEN_SYS_PREFIXES = ("/dev", "/proc", "/sys")
_MAX_IO_BYTES = 4 * 1024 * 1024


def _raw_cli_path(raw: str) -> str:
    if not raw or not raw.strip() or "\x00" in raw or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise argparse.ArgumentTypeError("empty, whitespace-only, or control-character path refused")
    return raw


def _assert_safe_fs_path(path: pathlib.Path, label: str) -> pathlib.Path:
    raw = str(path)
    if not raw or not raw.strip() or "\x00" in raw or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ValueError(f"{label}: refusing empty, whitespace-only, or control-character path")
    if ".." in path.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"{label}: refusing parent traversal in {_scrub_user_path(path)}")
    for cand in (str(path), re.sub(r"/+", "/", raw), os.path.abspath(str(path)), str(path.resolve(strict=False))):
        for pref in _FORBIDDEN_SYS_PREFIXES:
            if cand == pref or cand.startswith(pref + "/"):
                raise ValueError(f"{label}: refusing system path {_scrub_user_path(path)}")
    cur = pathlib.Path(os.path.abspath(str(path)))
    for anc in cur.parents:
        if anc == pathlib.Path(anc.anchor):
            break
        try:
            ast_st = os.lstat(str(anc))
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"{label}: refusing non-directory ancestor {anc}") from exc
        if stat.S_ISLNK(ast_st.st_mode):
            raise ValueError(f"{label}: refusing symlinked ancestor {anc}")
        if not stat.S_ISDIR(ast_st.st_mode):
            raise ValueError(f"{label}: refusing non-directory ancestor {anc}")
    try:
        t_st = os.lstat(str(path))
    except FileNotFoundError:
        t_st = None
    except NotADirectoryError as exc:
        raise ValueError(f"{label}: refusing non-directory ancestor in {path}") from exc
    if t_st is not None:
        if stat.S_ISLNK(t_st.st_mode):
            raise ValueError(f"{label}: refusing symlink {path}")
        if stat.S_ISFIFO(t_st.st_mode) or stat.S_ISSOCK(t_st.st_mode) or stat.S_ISBLK(t_st.st_mode) or stat.S_ISCHR(t_st.st_mode):
            raise ValueError(f"{label}: refusing special file {path}")
    return path


def _read_safe_text(path: pathlib.Path, label: str, max_bytes: int = _MAX_IO_BYTES) -> str:
    _assert_safe_fs_path(path, label)
    fd = os.open(
        str(path),
        os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0),
    )
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label}: refusing non-regular file {path}")
        if (st.st_mode & 0o444) == 0:
            raise ValueError(f"{label}: refusing unreadable file (mode 0000) {_scrub_user_path(path)}")
        if st.st_size > max_bytes:
            raise ValueError(f"{label}: exceeds {max_bytes} byte limit")
        raw = os.read(fd, max_bytes + 1)
    finally:
        os.close(fd)
    if len(raw) > max_bytes:
        raise ValueError(f"{label}: exceeds {max_bytes} byte limit")
    return raw.decode("utf-8")


def _atomic_write_text(path: pathlib.Path, text: str, mode: int = 0o644) -> None:
    _assert_safe_fs_path(path, "output")
    try:
        st_dst = os.lstat(str(path))
        if not stat.S_ISREG(st_dst.st_mode):
            raise ValueError(f"output: refusing non-regular target {path}")
    except FileNotFoundError:
        pass
    existing_anc = None
    for cand in (path.parent, *path.parent.parents):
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
        st_par = os.lstat(str(existing_anc))
        if stat.S_ISLNK(st_par.st_mode):
            raise ValueError(f"refusing symlinked parent directory: {_scrub_user_path(existing_anc)}")
        if (st_par.st_mode & 0o222) == 0 or not os.access(str(existing_anc), os.W_OK | os.X_OK):
            raise PermissionError(errno.EACCES, "output directory is not writable", _scrub_user_path(existing_anc))
    if not path.parent.exists():
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    payload = text.encode("utf-8")
    tmp_name = str(path.parent / f".{path.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}")
    fd = os.open(
        tmp_name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0),
        mode,
    )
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
                raise OSError("short write while writing compat center output")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, str(path))
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def stale(path, text):
    """True if the file differs from what corpus.toml gives, after saying how."""
    try:
        have = _read_safe_text(pathlib.Path(path), "check-target")
    except FileNotFoundError:
        print(f"compat-center: STALE: {_scrub_user_path(path)} does not exist; run gen_compat_center.py --write", file=sys.stderr)
        return True
    if have == text:
        print(f"compat-center: {path} is up to date")
        return False
    sys.stdout.writelines(difflib.unified_diff(have.splitlines(True), text.splitlines(True),
                                               fromfile=f"{path} (committed)", tofile="generated from corpus.toml"))
    print(f"compat-center: STALE: {path} differs from corpus.toml (see diff above); "
          "run python3 compat/apps/gen_compat_center.py --write", file=sys.stderr)
    return True


def main(argv=None):
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Generate the App Compatibility Center files from corpus.toml")
    ap.add_argument("--corpus", type=_raw_cli_path, default=str(CORPUS))
    ap.add_argument("--out", type=_raw_cli_path, help="status page to write or check, instead of both committed files")
    ap.add_argument("--data", type=_raw_cli_path, help="desktop data file to write or check, instead of both committed files")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--write", action="store_true", help="write the generated files")
    g.add_argument("--check", action="store_true", help="exit 1 if a file differs from what would be generated")
    a = ap.parse_args(argv)
    try:
        corpus = tomllib.loads(_read_safe_text(pathlib.Path(a.corpus), "corpus.toml"))
    except (OSError, ValueError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        print(f"compat-center: ERROR: invalid corpus: {_scrub_user_path(exc)}", file=sys.stderr)
        return 2
    both = not (a.out or a.data)
    files = []
    try:
        if both or a.out:
            out = pathlib.Path(a.out or OUT)
            files.append((out, generate(corpus, out)))
        if both or a.data:
            files.append((pathlib.Path(a.data or DATA), desktop_data(corpus)))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"compat-center: ERROR: invalid corpus structure: {_scrub_user_path(exc)}", file=sys.stderr)
        return 2
    if a.check:
        try:
            return 1 if any([stale(p, text) for p, text in files]) else 0
        except (OSError, ValueError) as exc:
            print(f"compat-center: ERROR: {_scrub_user_path(exc)}", file=sys.stderr)
            return 2
    for p, text in files:
        if a.write:
            try:
                _atomic_write_text(p, text, mode=0o644)
            except (OSError, ValueError) as exc:
                print(f"compat-center: ERROR: {_scrub_user_path(exc)}", file=sys.stderr)
                return 2
            print(f"compat-center: wrote {p}")
        elif p != DATA:
            sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
