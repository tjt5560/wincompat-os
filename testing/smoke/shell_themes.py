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
    out = shot._assert_safe_path(out, label="verdict dir")
    if not out.is_dir():
        raise ValueError(f"verdict dir: not a directory ({out})")
    facts_bytes = shot._read_regular_bytes(out / "facts.json", MAX_JSON_BYTES, label="facts.json")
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
    ap = argparse.ArgumentParser(description="Phase 3 exit 3: theme switching without a restart.")
    ap.add_argument("--bin", type=pathlib.Path, default=pathlib.Path(os.environ.get("WCOS_SHELL_BIN", session.BINARY)))
    ap.add_argument("--out", type=pathlib.Path)
    ap.add_argument("--verdict-only", type=pathlib.Path, metavar="DIR")
    args = ap.parse_args(argv)
    try:
        if args.verdict_only is not None:
            return verdict(args.verdict_only)
        bin_path = shot._assert_safe_path(args.bin, label="bin")
        out = (
            shot._assert_safe_path(args.out, label="out")
            if args.out is not None
            else session.ROOT / "testing/results/shell-themes" / f"{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}"
        )
        lacks = session.missing("grim") + ([] if os.access(bin_path, os.X_OK) else [f"a built shell at {bin_path}"])
        if not lacks:
            raw_bin = shot._read_regular_bytes(bin_path, MAX_BIN_BYTES, label="bin")
            if raw_bin is None or b"WCOS-SHELL-THEME" not in raw_bin:
                lacks = ["theme switching in this shell"]
        if lacks:
            print(f"SKIP: missing {', '.join(lacks)}, so Phase 3 exit 3 is not shown")
            return 77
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
    except ValueError as exc:
        print(f"shell_themes: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
