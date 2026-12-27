#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Phase 3 exit 3: switching between the three themes works without a restart, checked by comparing screenshots.

    python3 testing/smoke/shell_themes.py [--bin PATH]
    python3 testing/smoke/shell_themes.py --verdict-only DIR

The real shell runs in a labwc session without a screen, with Start and one window open. The theme is changed three times
by replacing the settings file: Aurora, Glass Silk, Dusk Ridges, Aurora again. Then a new session is started in each of
the other two themes. It passes only if
  - the taskbar and Start both look different in each theme;
  - going back to Aurora looks as it did at first;
  - a theme switched to while running looks the same as one the shell was started in, so nothing keeps the old look;
  - the shell was started once per session and drew its taskbar once, so it never restarted.
A person must still look at the pictures: this can't tell whether a theme looks right.

From the shell it needs `theme = aurora|glass-silk|dusk-ridges` in shell.conf, applied when the file is replaced, and
the line WCOS-SHELL-THEME <name> each time a theme has been drawn, also at startup.
Exit 0 pass, 1 fail, 77 a tool, the shell or its themes are missing, which is never a pass.
"""
import argparse
import itertools
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import desktop_screenshot as shot  # noqa: E402
import shell_session as session  # noqa: E402

THEMES = ("aurora", "glass-silk", "dusk-ridges")
LIVE = (*THEMES, "aurora-again")
FRESH = tuple(f"fresh-{t}" for t in THEMES[1:])
PARTS = ("taskbar", "start")
VISIBLE = 12        # a pixel counts as different when its red, green and blue differ by more than this in total
DIFFERENT = 0.25    # share of a part that must look different between two themes
SAME = 0.995        # share that must match when it should look the same (the text cursor blinks)
MAX_JSON_BYTES = 4 * 1024 * 1024
MAX_BIN_BYTES = 128 * 1024 * 1024



_PII_PATH_RE = re.compile(
    r"""(?:[/\\]root(?:[/\\][^/\\\s'"\):]+)?(?![A-Za-z0-9_-])|[/\\](?:home|Users|run[/\\]media|media|mnt)[/\\][^/\\\s'"\):]+|[A-Za-z]:[/\\]+Users[/\\]+[^/\\\s'"\):]+)""",
    re.IGNORECASE,
)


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


def _safe_chmod(path: pathlib.Path, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _assert_safe_path(path, label: str = "path") -> pathlib.Path:
    raw = os.fspath(path) if not isinstance(path, str) else path
    if not isinstance(raw, str) or not raw or not raw.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ValueError(f"{label}: empty, whitespace-only, or control-character path refused")
    p_obj = shot._assert_safe_path(raw, label=label)
    cur = p_obj if p_obj.is_absolute() else (pathlib.Path.cwd() / p_obj)
    for anc in cur.parents:
        try:
            ast = os.lstat(anc)
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"{label}: non-directory ancestor refused ({_scrub_pii(str(anc))})") from exc
        if stat.S_ISLNK(ast.st_mode) or not stat.S_ISDIR(ast.st_mode):
            raise ValueError(f"{label}: non-directory or symlinked ancestor refused ({_scrub_pii(str(anc))})")
    try:
        st = os.lstat(cur)
    except FileNotFoundError:
        st = None
    except NotADirectoryError as exc:
        raise ValueError(f"{label}: non-directory ancestor refused ({_scrub_pii(str(cur))})") from exc
    if st is not None and (stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode)):
        raise ValueError(f"{label}: special file refused ({_scrub_pii(repr(raw))})")
    return p_obj


def _assert_writable_dir(path, label: str = "directory") -> pathlib.Path:
    p = _assert_safe_path(path, label=label)
    target = p if p.is_absolute() else (pathlib.Path.cwd() / p)
    while not target.exists() and target != target.parent:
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
    if vfs is not None and hasattr(os, "ST_RDONLY"):
        fl = getattr(vfs, "f_flag", None)
        if isinstance(fl, int) and (fl & os.ST_RDONLY):
            raise PermissionError(f"{label}: read-only filesystem ({_scrub_pii(str(target))})")
    return p


def _read_regular_bytes_strict(path, max_bytes: int, label: str = "file") -> bytes | None:
    p_obj = _assert_safe_path(path, label=label)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    try:
        fd = os.open(str(p_obj), flags)
    except FileNotFoundError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label}: non-regular file refused ({_scrub_pii(str(p_obj))})")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise PermissionError(f"{label}: file has no read permission bits ({_scrub_pii(str(p_obj))})")
        if st.st_size > max_bytes:
            raise ValueError(f"{label}: exceeds {max_bytes} byte limit ({_scrub_pii(str(p_obj))})")
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"{label}: exceeds {max_bytes} byte limit ({_scrub_pii(str(p_obj))})")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _strict_json_loads(raw: str, label: str = "facts.json"):
    def _no_dups(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"{label}: duplicate JSON key {k!r}")
            out[k] = v
        return out

    def _no_nonfinite(tok):
        raise ValueError(f"{label}: non-finite JSON constant {tok!r}")

    return json.loads(raw, object_pairs_hook=_no_dups, parse_constant=_no_nonfinite)


def _write_json_atomic_0600(path, payload: dict, label: str = "facts.json") -> None:
    data = (json.dumps(payload, indent=1, allow_nan=False) + "\n").encode("utf-8")
    shot._write_bytes_atomic_0600(path, data, label=label)


def differing(a, b, rect):
    """Share of the pixels in rect that visibly differ between two (w, h, rgb) pictures."""
    (w, h, p), (w2, h2, q) = a, b
    x, y, rw, rh = rect
    if (w, h) != (w2, h2):
        raise ValueError(f"pictures of different sizes: {w}x{h} and {w2}x{h2}")
    if rw < 1 or rh < 1 or x + rw > w or y + rh > h:
        raise ValueError(f"{rect} isn't on the {w}x{h} screen")
    count = 0
    for row in range(y, y + rh):
        one, two = (d[(row * w + x) * 3:(row * w + x + rw) * 3] for d in (p, q))
        if one != two:
            diff = [abs(i - j) for i, j in zip(one, two)]
            count += sum(r + g + b > VISIBLE for r, g, b in zip(diff[::3], diff[1::3], diff[2::3]))
    return count / (rw * rh)


def judge(facts, pictures):
    """facts: what run() recorded. pictures: {name: PPM bytes}. Returns a list of problems."""
    problems = list(facts.get("problems", ["the run left no record"]))
    for name, s in facts.get("sessions", {}).items():
        for what, n in s["counts"].items():
            if n != 1:
                problems.append(f"{name}: {what} {n} times, expected once, so the shell restarted")
    lacking = [n for n in (*LIVE, *FRESH) if n not in pictures]
    if lacking:
        return problems + [f"no picture of {', '.join(lacking)}"]
    try:
        pics = {n: shot.read_ppm(p) for n, p in pictures.items()}
        rects = {n: facts["sessions"]["live" if n in LIVE else n]["rects"] for n in (*LIVE, *FRESH)}
        for part in PARTS:
            for a, b in itertools.combinations(THEMES, 2):
                d = differing(pics[a], pics[b], rects[a][part])
                if d < DIFFERENT:
                    problems.append(f"{part}: only {d:.1%} looks different between {a} and {b}")
            for a, b, why in (("aurora", "aurora-again", "after switching back"),
                              *((t, f"fresh-{t}", "when the shell starts in that theme") for t in THEMES[1:])):
                if rects[a][part] != rects[b][part]:
                    problems.append(f"{part}: {a} is at {rects[a][part]} but at {rects[b][part]} {why}")
                    continue
                d = differing(pics[a], pics[b], rects[a][part])
                if d > 1 - SAME:
                    problems.append(f"{part}: {d:.1%} of {a} looks different {why}")
    except (ValueError, KeyError) as e:
        problems.append(f"the pictures can't be judged: {e!r}")
    return problems


def shown(theme):
    return rf"^WCOS-SHELL-THEME {theme}\s*$"


def run(binary, out):
    facts = {"problems": [], "sessions": {}}

    def one(name, first, then):
        with session.Session(binary, out, name, f"theme = {first}\n", {"WCOS_SHELL_TIME": "12:34"}) as desk:
            bar = desk.ready()
            desk.wait(shown(first))
            desk.open_window("Theme check")
            time.sleep(1.5)
            rects = {"taskbar": bar, "start": desk.open_start()}
            seen = {first: 1}
            for picture, theme in then:
                if picture != then[0][0]:
                    desk.configure(f"theme = {theme}\n")
                    seen[theme] = seen.get(theme, 0) + 1
                    desk.wait(shown(theme), seen[theme], limit=10)
                shot._write_bytes_atomic_0600(out / f"{picture}.ppm", desk.still_picture(), label=f"{picture}.ppm")
            facts["sessions"][name] = {"rects": rects, "counts": {
                "the shell was started": len(desk.lines(session.STARTED)),
                "the taskbar said it was ready": len(desk.lines(session.READY)),
                "Start said it was open": len(desk.lines(session.START_OPEN))}}
            if desk.labwc.poll() is not None:
                facts["problems"].append(f"{name}: the session ended early")
    try:
        one("live", THEMES[0], tuple(zip(LIVE, (*THEMES, THEMES[0]))))
        for theme in THEMES[1:]:
            one(f"fresh-{theme}", theme, ((f"fresh-{theme}", theme),))
    except (OSError, StopIteration, subprocess.SubprocessError) as e:
        facts["problems"].append(str(e) or repr(e))
    _write_json_atomic_0600(out / "facts.json", facts, label="facts.json")


def verdict(out):
    out = _assert_safe_path(out, label="verdict dir")
    if not out.is_dir():
        raise ValueError(f"verdict dir: not a directory ({_scrub_pii(str(out))})")
    vst = os.lstat(out)
    if (stat.S_IMODE(vst.st_mode) & 0o555) == 0 or not os.access(out, os.R_OK | os.X_OK):
        raise PermissionError(f"verdict dir: unreadable directory ({_scrub_pii(str(out))})")
    facts_bytes = _read_regular_bytes_strict(out / "facts.json", MAX_JSON_BYTES, label="facts.json")
    if facts_bytes is not None:
        facts = _strict_json_loads(facts_bytes.decode("utf-8"), label="facts.json")
        if not isinstance(facts, dict):
            raise ValueError("facts.json: expected a JSON object")
    else:
        facts = {}
    pics = {}
    for p in sorted(out.glob("*.ppm")):
        raw = shot._read_regular_bytes(p, shot.MAX_PPM_BYTES, label=p.name)
        if raw is not None:
            pics[p.stem] = raw
    problems = judge(facts, pics)
    for p in problems:
        print(f"  problem: {p}")
    print(f"SHELL-THEMES: {'FAIL' if problems else 'PASS'}")
    return 1 if problems else 0


def main(argv=None):
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Phase 3 exit 3: theme switching without a restart.")
    ap.add_argument("--bin", type=str, default=os.environ.get("WCOS_SHELL_BIN", str(session.BINARY)))
    ap.add_argument("--out", type=str)
    ap.add_argument("--verdict-only", type=str, metavar="DIR")
    args = ap.parse_args(argv)
    try:
        if args.verdict_only is not None:
            return verdict(args.verdict_only)
        bin_path = _assert_safe_path(args.bin, label="bin")
        out = (
            _assert_safe_path(args.out, label="out")
            if args.out is not None
            else session.ROOT / "testing/results/shell-themes" / f"{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}"
        )
        if bin_path.exists() and not bin_path.is_file():
            raise ValueError(f"bin: not a regular file ({_scrub_pii(str(bin_path))})")
        lacks = session.missing("grim") + ([] if os.access(bin_path, os.X_OK) else [f"a built shell at {_scrub_pii(str(bin_path))}"])
        if not lacks:
            raw_bin = shot._read_regular_bytes(bin_path, MAX_BIN_BYTES, label="bin")
            if raw_bin is None or b"WCOS-SHELL-THEME" not in raw_bin:
                lacks = ["theme switching in this shell"]
        if lacks:
            print(f"SKIP: missing {', '.join(lacks)}, so Phase 3 exit 3 is not shown")
            return 77
        _assert_writable_dir(out, label="out")
        out.mkdir(parents=True, exist_ok=True, mode=0o700)
        run(bin_path.resolve(), out)
        for ppm in out.glob("*.ppm"):
            raw_ppm = shot._read_regular_bytes(ppm, shot.MAX_PPM_BYTES, label=ppm.name)
            if raw_ppm is not None:
                shot._write_bytes_atomic_0600(
                    ppm.with_suffix(".png"), shot.png(*shot.read_ppm(raw_ppm)), label=ppm.with_suffix(".png").name
                )
        print(f"  pictures for a person to check: {os.path.relpath(out, session.ROOT)}")
        return verdict(out)
    except (ValueError, OSError) as exc:
        print(f"shell_themes: {_scrub_pii(str(exc))}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
