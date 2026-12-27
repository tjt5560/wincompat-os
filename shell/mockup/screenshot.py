#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Render the WCOS shell mockup to PNG with Playwright (headless Chromium) and run the
shell behaviour tests (one or more cases per personalisation toggle).
Serves the folder over a throwaway localhost HTTP server (the box's Chrome does
not execute scripts for file:// pages). Fails on any JavaScript error, any non-local
network request, or any failed case, so it doubles as a smoke test.

Every case runs in a fresh browser context so saved settings never leak between cases.

Screenshots: each run writes its 6 PNGs to testing/results/shell-mockup/<run-id>/ (git-ignored),
or to --out DIR. Each PNG is compared pixel by pixel with the committed baseline in
shell/mockup/baseline/. A pixel counts as changed when any RGB channel differs by more than
PIXEL_THRESHOLD; an image fails when more than MAX_CHANGED_FRACTION of its pixels changed or
the size differs. Failures print one line per image, and a diff PNG (baseline faded, changed
pixels in red) is written next to the run's screenshots. When the mockup changes on purpose,
rerun with --update-baselines to replace the baselines with this run's screenshots.

Exit codes: 0 = pass, 1 = failure, 77 = SKIP (Playwright, a browser, Pillow, or a font the
baselines were made with is missing)."""
import argparse, errno, re, datetime, functools, http.server, io, json, os, pathlib, random, secrets, shutil, stat, sys, threading

SKIP_EXIT = 77
HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
BASELINE_DIR = HERE / "baseline"
PIXEL_THRESHOLD = 8            # per-channel difference ignored as rendering noise (0-255)
MAX_CHANGED_FRACTION = 0.001   # up to 0.1% of pixels may change before an image fails
READY_TIMEOUT_MS = 15000
MAX_PATH_BYTES = 4096
MAX_PNG_BYTES = 32 * 1024 * 1024
_VIRTUAL_FS_PREFIXES = ("/dev", "/proc", "/sys")


_USER_PATH_RE = re.compile(r"(?:[A-Za-z]:\\Users\\[^\\\s'\":,)]+|[/\\]root(?:[/\\][^\s'\":,;)\]]*|(?![A-Za-z0-9_-]))|[/\\](?:home|Users|run[/\\]media|media|mnt)[/\\][^/\\\s'\":,)]+)", re.IGNORECASE)


def _scrub_pii(text: str) -> str:
    raw = str(text)
    if "%" not in raw and "&" not in raw:
        return _USER_PATH_RE.sub("<user-path>", raw)
    cur = raw
    orig_starts = list(range(len(raw) + 1))
    for _ in range(4):
        if "%" not in cur and "&" not in cur:
            break
        decoded_chars = []
        step_starts = []
        changed = False
        i = 0
        n = len(cur)
        while i < n:
            if cur[i] == "%" and i + 5 < n:
                u6 = cur[i : i + 6].lower()
                if u6 == "%u005c":
                    decoded_chars.append("\\")
                    step_starts.append(i)
                    i += 6
                    changed = True
                    continue
                if u6 == "%u002f":
                    decoded_chars.append("/")
                    step_starts.append(i)
                    i += 6
                    changed = True
                    continue
            if cur[i] == "&":
                e5 = cur[i : i + 5].lower()
                if e5 == "&#92;":
                    decoded_chars.append("\\")
                    step_starts.append(i)
                    i += 5
                    changed = True
                    continue
                if e5 in ("&#47;", "&sol;"):
                    decoded_chars.append("/")
                    step_starts.append(i)
                    i += 5
                    changed = True
                    continue
                e6 = cur[i : i + 6].lower()
                if e6 in ("&#x5c;", "&bsol;"):
                    decoded_chars.append("\\")
                    step_starts.append(i)
                    i += 6
                    changed = True
                    continue
                if e6 == "&#x2f;":
                    decoded_chars.append("/")
                    step_starts.append(i)
                    i += 6
                    changed = True
                    continue
            if i + 2 < n and cur[i] == "%":
                hex_pair = cur[i + 1 : i + 3]
                if all(ch in "0123456789abcdefABCDEF" for ch in hex_pair):
                    byte_val = int(hex_pair, 16)
                    if 0x20 <= byte_val < 0x7F:
                        decoded_chars.append(chr(byte_val))
                        step_starts.append(i)
                        i += 3
                        changed = True
                        continue
            decoded_chars.append(cur[i])
            step_starts.append(i)
            i += 1
        if not changed:
            break
        step_starts.append(n)
        cur = "".join(decoded_chars)
        orig_starts = [orig_starts[idx] for idx in step_starts]
    matches = list(_USER_PATH_RE.finditer(cur))
    if not matches:
        return raw
    out = []
    cursor = 0
    for m in matches:
        o_start = orig_starts[m.start()]
        o_end = orig_starts[m.end()]
        if o_start < cursor:
            continue
        out.append(raw[cursor:o_start])
        out.append("<user-path>")
        cursor = o_end
    out.append(raw[cursor:])
    return "".join(out)


def _assert_writable_dir(path: pathlib.Path, label: str) -> None:
    cur = os.path.abspath(str(path))
    while not os.path.exists(cur):
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    try:
        st = os.lstat(cur)
    except OSError as exc:
        raise PermissionError(f"{label} is not accessible") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"{label} ancestor is not a regular directory")
    if (st.st_mode & 0o222) == 0:
        raise PermissionError(f"{label} is read-only")
    try:
        vfs = os.statvfs(cur)
        if vfs.f_flag & getattr(os, "ST_RDONLY", 1):
            raise PermissionError(f"{label} is on a read-only filesystem")
    except OSError:
        pass
    if os.geteuid() != 0 and not os.access(cur, os.W_OK | os.X_OK):
        raise PermissionError(f"{label} is not writable")



def _best_effort_fchmod(fd: int, mode: int) -> None:
    try:
        os.fchmod(fd, mode)
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOSYS, errno.EINVAL):
            raise


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _is_virtual_fs_path(path: str) -> bool:
    norm = os.path.normpath(path)
    return any(norm == pfx or norm.startswith(pfx + "/") for pfx in _VIRTUAL_FS_PREFIXES)


def _has_symlink_component(path: str) -> bool:
    norm = os.path.normpath(path)
    if norm in ("", "."):
        return False
    cur = "/" if norm.startswith("/") else ""
    parts = [seg for seg in norm.split("/") if seg]
    for idx, part in enumerate(parts):
        cur = os.path.join(cur, part) if cur else part
        try:
            st = os.lstat(cur)
        except NotADirectoryError:
            return True
        except OSError:
            return False
        if stat.S_ISLNK(st.st_mode):
            return True
        if idx < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
            return True
    return False


def _validate_safe_path(raw: str, label: str, *, expect_dir: bool) -> pathlib.Path:
    if not isinstance(raw, str) or not raw or not raw.strip():
        raise ValueError(f"{label} must not be empty")
    if len(raw.encode("utf-8", errors="surrogateescape")) > MAX_PATH_BYTES:
        raise ValueError(f"{label} exceeds {MAX_PATH_BYTES} bytes")
    if _has_control_chars(raw):
        raise ValueError(f"{label} contains forbidden control characters")
    if ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"{label} must not contain '..' traversal")
    if _is_virtual_fs_path(raw):
        raise ValueError(f"{label} must not target /dev, /proc, or /sys")
    if _has_symlink_component(raw):
        raise ValueError(f"{label} must not be or traverse a symlink")
    p_obj = pathlib.Path(raw)
    try:
        st = os.lstat(p_obj)
    except FileNotFoundError:
        st = None
    except NotADirectoryError as exc:
        raise ValueError(f"{label} traverses a non-directory path") from exc
    if st is not None:
        if expect_dir and not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"{label} exists and is not a directory")
        if not expect_dir and not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label} exists and is not a regular file")
    return p_obj


def _read_regular_bytes(path: pathlib.Path, max_bytes: int = MAX_PNG_BYTES) -> bytes:
    safe_path = _validate_safe_path(str(path), "image path", expect_dir=False)
    flags = os.O_RDONLY
    for attr in ("O_NOFOLLOW", "O_NONBLOCK", "O_CLOEXEC", "O_NOCTTY"):
        flags |= getattr(os, attr, 0)
    fd = os.open(safe_path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"not a regular file: {_scrub_pii(safe_path)}")
        if (st.st_mode & 0o444) == 0:
            raise PermissionError("image file has no read permission bits")
        if st.st_size > max_bytes:
            raise ValueError(f"file exceeds {max_bytes} bytes: {_scrub_pii(safe_path)}")
        chunks = []
        total = 0
        with os.fdopen(fd, "rb", closefd=False) as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(f"file exceeds {max_bytes} bytes: {_scrub_pii(safe_path)}")
                chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _write_bytes_atomic(dst: pathlib.Path, data: bytes) -> None:
    safe_dst = _validate_safe_path(str(dst), "output file", expect_dir=False)
    parent = safe_dst.parent
    _validate_safe_path(str(parent), "output parent directory", expect_dir=True)
    _assert_writable_dir(parent, "output parent directory")
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = parent / f".{safe_dst.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    for attr in ("O_NOFOLLOW", "O_CLOEXEC", "O_NOCTTY"):
        flags |= getattr(os, attr, 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write")
            written += n
        _best_effort_fchmod(fd, 0o600)
        os.fsync(fd)
    except Exception:
        os.close(fd)
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    os.close(fd)
    os.replace(tmp, safe_dst)


def skip(reason):
    print(f"SKIP: shell mockup render: {reason}")
    sys.exit(SKIP_EXIT)

os.umask(0o077)
ap = argparse.ArgumentParser(description="Render and test the WCOS shell mockup, comparing screenshots with baselines.")
ap.add_argument("--out", type=str, help="directory for this run's screenshots (default: testing/results/shell-mockup/<run-id>/)")
ap.add_argument("--update-baselines", action="store_true", help="replace shell/mockup/baseline/*.png with this run's screenshots")
args = ap.parse_args()
validated_out = None
if args.out is not None:
    try:
        validated_out = _validate_safe_path(args.out, "--out", expect_dir=True)
        _assert_writable_dir(validated_out, "--out")
    except (ValueError, PermissionError, OSError) as exc:
        print(f"error: {_scrub_pii(exc)}", file=sys.stderr)
        sys.exit(2)

try:
    from playwright.sync_api import sync_playwright, Error as PlaywrightError
except ImportError:
    skip("Playwright for Python is not installed")
try:
    from PIL import Image, ImageChops
except ImportError:
    skip("Pillow (PIL) is not installed, needed for the baseline comparison")

import fonts  # shell/mockup/fonts.py
font_problem = fonts.problem()
if font_problem:  # before anything renders: a setup gap must not look like a layout bug
    skip(font_problem)

def find_browser(p):
    """Return the browser executable to launch, or None when no browser is available."""
    for name in ("google-chrome", "chromium", "chromium-browser"):
        exe = shutil.which(name)
        if exe:
            return exe
    bundled = p.chromium.executable_path
    return bundled if bundled and os.path.exists(bundled) else None

run_id = datetime.datetime.now().strftime("%Y%m%d-%H%M%S") + f"-{os.getpid()}"
OUT = (validated_out if validated_out is not None else ROOT / "testing" / "results" / "shell-mockup" / run_id).resolve()

T = "time=2026-12-14T20:30:00"
SHOTS = {  # screenshot name -> query string
    "screenshot-start-open.png": f"?start=open&{T}",
    "screenshot-desktop.png": f"?{T}",
    "screenshot-taskbar-top.png": f"?taskbar=top&start=open&{T}",
    "screenshot-taskbar-left-never-combine.png": f"?taskbar=left&combine=never&{T}",
    "screenshot-start-no-recommended.png": f"?start=open&recommended=off&{T}",
    "screenshot-settings.png": f"?settings=open&{T}",
}
VW, VH = 1366, 768

class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a): pass

srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(HERE)))
threading.Thread(target=srv.serve_forever, daemon=True).start()
base = f"http://127.0.0.1:{srv.server_address[1]}/index.html"
errors, problems, results = [], [], []
external = []

def box(page, sel):
    b = page.locator(sel).bounding_box()
    assert b, f"{sel} has no box"
    return b

def overlaps(a, b):
    return a["x"] < b["x"] + b["width"] - 0.5 and b["x"] < a["x"] + a["width"] - 0.5 and \
           a["y"] < b["y"] + b["height"] - 0.5 and b["y"] < a["y"] + a["height"] - 0.5

CASES = []
def case(fn):
    CASES.append(fn); return fn

@case
def default_state(page, go):
    """Defaults: bottom taskbar, combined buttons, Recommended present, no web provider."""
    go("")
    assert page.locator("#filerows tr").count() == 6
    assert page.locator("#pinned .pin").count() == 12
    assert page.evaluate("document.documentElement.dataset.taskbar") == "bottom"
    assert page.evaluate("document.documentElement.dataset.combine") == "always"
    assert not page.locator("#startmenu").is_visible() and not page.locator("#settings").is_visible()

def taskbar_case(edge):
    def run(page, go):
        go(f"?taskbar={edge}&start=open&{T}")
        tb, desk, st = box(page, "#taskbar"), box(page, "#desktop"), box(page, "#startmenu")
        assert page.evaluate("document.documentElement.dataset.taskbar") == edge
        if edge == "bottom": assert abs(tb["y"] + tb["height"] - VH) < 1 and tb["width"] == VW
        if edge == "top": assert tb["y"] == 0 and tb["width"] == VW
        if edge == "left": assert tb["x"] == 0 and tb["height"] == VH
        if edge == "right": assert abs(tb["x"] + tb["width"] - VW) < 1 and tb["height"] == VH
        assert not overlaps(tb, desk), f"taskbar overlaps desktop: {tb} {desk}"
        assert not overlaps(tb, st), f"Start overlaps taskbar: {tb} {st}"
        assert st["x"] >= 0 and st["y"] >= 0 and st["x"] + st["width"] <= VW and st["y"] + st["height"] <= VH, f"Start outside screen: {st}"
        parts = [("#startbtn", page.locator("#startbtn")), (".tb-search", page.locator(".tb-search")), ("#clock", page.locator("#clock"))]
        parts += [(".tb-app", page.locator(".tb-app").nth(i)) for i in range(page.locator(".tb-app").count())]
        for sel, loc in parts:  # everything reachable inside the bar
            b = loc.bounding_box()
            assert b["x"] >= tb["x"] - 1 and b["y"] >= tb["y"] - 1 and b["x"] + b["width"] <= tb["x"] + tb["width"] + 1 \
                and b["y"] + b["height"] <= tb["y"] + tb["height"] + 1, f"{sel} {b} outside taskbar {tb}"
    run.__name__ = f"taskbar_position_{edge}"
    return run
for _e in ("bottom", "top", "left", "right"):
    case(taskbar_case(_e))

@case
def taskbar_position_via_settings_persists(page, go):
    """Choosing an edge in Settings applies immediately and survives a reload."""
    go(f"?settings=open&{T}")
    page.check('input[name="taskbar"][value="right"]')
    assert page.evaluate("document.documentElement.dataset.taskbar") == "right"
    go(f"?{T}")  # fresh load, no override: persisted value must win
    assert page.evaluate("document.documentElement.dataset.taskbar") == "right"

@case
def settings_reset_restores_defaults(page, go):
    go(f"?settings=open&{T}")
    page.check('input[name="taskbar"][value="top"]'); page.check('input[name="combine"][value="never"]')
    page.uncheck("#opt-recommended"); page.select_option("#opt-search", "ddg")
    page.click("#opt-reset")
    s = page.evaluate("settings")
    assert s == {"taskbar": "bottom", "combine": "always", "recommended": True, "search": "none"}, s

@case
def recommended_removable(page, go):
    """Recommended is removed from the DOM (not merely empty/hidden) and the menu shrinks."""
    go(f"?start=open&{T}")
    assert page.locator("#recommended").count() == 1 and page.locator("#recommended li").count() == 3
    h_on = box(page, "#startmenu")["height"]
    go(f"?start=open&recommended=off&{T}")
    assert page.locator("#recommended").count() == 0, "Recommended section still in the DOM"
    assert "Recommended" not in page.inner_text("#startmenu")
    h_off = box(page, "#startmenu")["height"]
    assert h_off < h_on - 80, f"Start did not shrink: {h_on} -> {h_off}"
    assert page.locator("#pinned .pin").count() == 12  # pinned grid unaffected

@case
def recommended_toggle_via_settings_persists(page, go):
    go(f"?settings=open&{T}")
    page.uncheck("#opt-recommended")
    go(f"?start=open&{T}")
    assert page.locator("#recommended").count() == 0
    go(f"?settings=open&{T}")
    page.check("#opt-recommended")
    go(f"?start=open&{T}")
    assert page.locator("#recommended").count() == 1

@case
def never_combine_labels(page, go):
    """Never-combine: one button per window with a visible label; combined: one per app + count badge."""
    go(f"?{T}")
    assert page.locator(".tb-app").count() == 4
    assert page.locator(".tb-badge").count() == 2  # Files and Browser have 2 windows each
    assert page.locator(".tb-label").count() == 0
    go(f"?combine=never&{T}")
    assert page.locator(".tb-app").count() == 6
    assert page.locator(".tb-badge").count() == 0
    labels = [t.strip() for t in page.locator(".tb-label").all_inner_texts()]
    assert len(labels) == 6 and all(labels), labels
    assert len(set(labels)) == 6, f"labels must tell windows apart: {labels}"
    for i in range(6):
        assert page.locator(".tb-label").nth(i).is_visible()
    tb = box(page, "#taskbar")
    for i in range(6):  # all buttons fit inside the bar
        b = page.locator(".tb-app").nth(i).bounding_box()
        assert b["x"] + b["width"] <= tb["x"] + tb["width"] + 1, f"button {i} overflows: {b}"

@case
def never_combine_vertical(page, go):
    go(f"?taskbar=left&combine=never&{T}")
    tb = box(page, "#taskbar")
    assert tb["width"] > 150, "vertical never-combine bar must be wide enough for labels"
    for i in range(6):
        b = page.locator(".tb-app").nth(i).bounding_box()
        assert b["x"] >= tb["x"] and b["x"] + b["width"] <= tb["x"] + tb["width"] + 1 and b["y"] + b["height"] <= VH, b

@case
def never_combine_via_settings_persists(page, go):
    go(f"?settings=open&{T}")
    page.check('input[name="combine"][value="never"]')
    assert page.locator(".tb-app").count() == 6
    go(f"?{T}")
    assert page.locator(".tb-app").count() == 6

@case
def search_provider_is_user_choice(page, go):
    """Local search first; no web row until the user picks a provider; any listed provider works."""
    go(f"?start=open&{T}")
    assert page.evaluate("settings.search") == "none"
    page.fill("#start-search", "hello")
    assert page.locator(".res-local").count() >= 1 and page.locator(".res-web").count() == 0
    assert not page.locator("#start-home").is_visible()
    opts = page.locator("#opt-search option").all_inner_texts()
    assert opts[0].startswith("None") and len(opts) >= 6, opts
    go(f"?settings=open&{T}")
    page.select_option("#opt-search", "ddg")
    go(f"?start=open&{T}")  # persisted
    page.fill("#start-search", "hello")
    assert page.locator(".res-local").count() >= 1 and page.locator(".res-web").count() == 1
    assert "DuckDuckGo" in page.inner_text(".res-web") and "q=hello" in page.get_attribute(".res-web a", "href")
    go(f"?settings=open&{T}")
    page.select_option("#opt-search", "none")
    go(f"?start=open&{T}")
    page.fill("#start-search", "hello")
    assert page.locator(".res-web").count() == 0

@case
def search_no_match_has_no_filler(page, go):
    go(f"?start=open&{T}")
    page.fill("#start-search", "zzzz-no-such-thing")
    assert page.locator(".res-local").count() == 0 and page.locator(".res-none").count() == 1

@case
def settings_in_one_place(page, go):
    """Every option is reachable from one Settings window opened from the taskbar."""
    go(f"?{T}")
    assert not page.locator("#settings").is_visible()
    page.click('.tb-app[data-app="Settings"]')
    assert page.locator("#settings").is_visible()
    for sel in ('input[name="taskbar"]', 'input[name="combine"]', "#opt-recommended", "#opt-search"):
        assert page.locator(sel).count() >= 1 and page.locator(sel).first.is_visible(), sel

@case
def no_ads_or_suggestion_surfaces(page, go):
    go(f"?start=open&{T}")
    assert page.locator(".ad,.ads,.promo,.sponsored,[data-ad],[data-sponsored]").count() == 0
    text = (page.inner_text("body") + page.inner_text("#startmenu")).lower()
    for word in ("sponsored", "promoted", "suggested app", "try it now", "get started with", "upgrade"):
        assert word not in text, word

@case
def corrupt_settings_fall_back_to_defaults(page, go):
    """Fuzz-style: 600 seeded random/garbled settings payloads never throw and always sanitise."""
    go(f"?{T}")
    rng = random.Random(1214)
    seeds = ['{"taskbar":"top","combine":"never","recommended":false,"search":"ddg"}', "{}", "null", "[]", "123", '"x"']
    payloads = []
    for _ in range(600):
        s = list(rng.choice(seeds))
        for _ in range(rng.randint(0, 6)):
            op = rng.choice("fid")
            i = rng.randrange(len(s) + 1)
            if op == "f" and s: s[min(i, len(s) - 1)] = chr(rng.randrange(1, 255))
            elif op == "i": s.insert(i, rng.choice('{}[]",:0tfn\\ x'))
            elif op == "d" and s: del s[min(i, len(s) - 1)]
        payloads.append("".join(s))
    payloads += ['{"taskbar":"__proto__"}', '{"__proto__":{"taskbar":"top"}}', '{"taskbar":["top"]}', '{"recommended":"false"}']
    bad = page.evaluate("""(ps) => { const out = [];
        for (const p of ps) { try { const s = sanitizeSettings(p);
          const ok = ['bottom','top','left','right'].includes(s.taskbar) && ['always','never'].includes(s.combine) &&
                     typeof s.recommended === 'boolean' && (s.search === 'none' || providers.some(x => x[0] === s.search));
          if (!ok) out.push(p); } catch (e) { out.push('THROW ' + p); } }
        return out; }""", payloads)
    assert not bad, bad[:3]
    # and a corrupt stored file must not break boot
    page.evaluate("localStorage.setItem('wcos.shell.settings.v1', '{{{not json')")
    go(f"?{T}")
    assert page.evaluate("settings.taskbar") == "bottom" and page.locator("#pinned .pin").count() == 12

@case
def no_external_network_requests(page, go):
    go(f"?start=open&{T}")
    page.fill("#start-search", "hello")
    page.locator("#results .res-local, #results .res-none, #results .res-web").first.wait_for(
        state="attached", timeout=READY_TIMEOUT_MS)
    settle(page)  # let any request the search might start be issued before checking
    assert not external, external  # telemetry/ads would show up here

# Readiness: the page is ready once it has loaded, fonts are loaded, the mockup script has built
# the Explorer rows, pinned grid and taskbar, the clock shows a time, and the requested panels
# have the expected visibility. Then two animation frames pass so layout and paint are done.
READY_JS = """(want) => document.readyState === 'complete' && document.fonts.status === 'loaded'
    && document.querySelectorAll('#filerows tr').length === 6
    && document.querySelectorAll('#pinned .pin').length === 12
    && document.querySelectorAll('#taskbar .tb-app').length > 0
    && (document.querySelector('#clock') || {}).textContent.trim().length > 0
    && (!want.start || !document.querySelector('#startmenu').hidden)
    && (!want.settings || !document.querySelector('#settings').hidden)"""
SETTLE_JS = """() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(() => done(true))))"""

def settle(page):
    page.evaluate(SETTLE_JS)

pw = sync_playwright().start()
exe = find_browser(pw)
if not exe:
    pw.stop(); skip("no Chromium/Chrome browser found (system browser or Playwright's own)")
try:
    b = pw.chromium.launch(args=["--no-sandbox"], executable_path=exe)
except PlaywrightError as e:
    pw.stop()
    msg = str(e)
    if "Executable doesn't exist" in msg or "Failed to launch" in msg and "No such file" in msg:
        skip(f"browser {exe} could not be launched: {msg.splitlines()[0]}")
    raise

_assert_writable_dir(OUT, '--out')
OUT.mkdir(parents=True, exist_ok=True, mode=0o700)  # only once a browser is actually available


def fresh():
    ctx = b.new_context(viewport={"width": VW, "height": VH})
    page = ctx.new_page()
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: m.type == "error" and errors.append(m.text))
    page.on("request", lambda r: not r.url.startswith(("http://127.0.0.1", "data:")) and external.append(r.url))
    def go(q):
        page.goto(base + q, wait_until="load", timeout=READY_TIMEOUT_MS)
        want = {"start": "start=open" in q, "settings": "settings=open" in q}
        page.wait_for_function(READY_JS, arg=want, timeout=READY_TIMEOUT_MS)
        settle(page)
    return ctx, page, go

for name, q in SHOTS.items():  # screenshots + render sanity, default storage each time
    ctx, page, go = fresh()
    go(q)
    rows = page.locator("#filerows tr").count(); pins = page.locator("#pinned .pin").count()
    start_open = page.locator("#startmenu").is_visible()
    if rows != 6 or pins != 12 or start_open != ("start=open" in q):
        problems.append(f"{name}: rows={rows} pins={pins} start_open={start_open}")
    page.screenshot(path=str(OUT / name))
    print(f"{name}: file rows={rows} pinned={pins} start_open={start_open}")
    ctx.close()

for fn in CASES:
    ctx, page, go = fresh()
    try:
        fn(page, go); results.append((fn.__name__, True, ""))
    except Exception as e:  # noqa: BLE001 - report every failing case
        results.append((fn.__name__, False, f"{type(e).__name__}: {str(e)[:300]}"))
    ctx.close()
b.close()
pw.stop()
srv.shutdown()

# ---- baseline comparison ---------------------------------------------------------------
def compare(name):
    """Return (ok, message). Writes a diff image when the screenshot differs from its baseline."""
    shot, base_png = OUT / name, BASELINE_DIR / name
    if not shot.exists():
        return False, f"{name}: screenshot was not written to {shot}"
    if args.update_baselines and (problems or errors):
        return False, f"{name}: baseline NOT updated because this run had render problems or JavaScript errors"
    if args.update_baselines:
        _assert_writable_dir(BASELINE_DIR, 'baseline directory')
        BASELINE_DIR.mkdir(exist_ok=True, mode=0o700)
        _write_bytes_atomic(base_png, _read_regular_bytes(shot))
        return True, f"{name}: baseline updated from {shot}"
    if not base_png.exists():
        return False, f"{name}: no baseline at {base_png} (run with --update-baselines to create it)"
    with Image.open(io.BytesIO(_read_regular_bytes(shot))) as a, Image.open(io.BytesIO(_read_regular_bytes(base_png))) as bimg:
        new, old = a.convert("RGB"), bimg.convert("RGB")
    if new.size != old.size:
        return False, f"{name}: size {new.size[0]}x{new.size[1]} differs from baseline {old.size[0]}x{old.size[1]}"
    diff = ImageChops.difference(new, old)
    r_, g_, b_ = diff.split()
    worst = ImageChops.lighter(ImageChops.lighter(r_, g_), b_)
    mask = worst.point(lambda v: 255 if v > PIXEL_THRESHOLD else 0)
    changed = mask.histogram()[255]
    total = new.size[0] * new.size[1]
    frac = changed / total
    if frac > MAX_CHANGED_FRACTION:
        bbox = mask.getbbox()
        faded = Image.blend(old, Image.new("RGB", old.size, "white"), 0.7)
        faded.paste((255, 0, 0), mask=mask)
        diff_path = OUT / (name[:-4] + ".diff.png")
        buf = io.BytesIO()
        faded.save(buf, format="PNG")
        _write_bytes_atomic(diff_path, buf.getvalue())
        return False, (f"{name}: DIFFERS from baseline: {changed} of {total} pixels changed "
                       f"({frac:.3%} > {MAX_CHANGED_FRACTION:.3%}), max channel delta {worst.getextrema()[1]}, "
                       f"changed area {bbox}; diff image {_scrub_pii(diff_path)}")
    return True, f"{name}: matches baseline ({changed} of {total} pixels changed, {frac:.3%})"

comparisons = [compare(name) for name in SHOTS]
for ok, msg in comparisons:
    print(("  ok   " if ok else "  FAIL ") + msg)
base_failed = sum(1 for ok, _ in comparisons if not ok)
verb = "updated" if args.update_baselines else "matched"
print(f"screenshot baselines: {len(comparisons) - base_failed} {verb}, {base_failed} differ  (run output: {_scrub_pii(OUT)})")

for n, ok, msg in results:
    print(("  ok   " if ok else "  FAIL ") + n + (f"  {msg}" if msg else ""))
passed = sum(1 for _, ok, _ in results if ok); failed = len(results) - passed
print(f"shell mockup tests: {passed} passed, {failed} failed")
if errors or problems or failed or external or base_failed:
    diffs = [msg for ok, msg in comparisons if not ok]
    print("FAILED:", *(_scrub_pii(x) for x in (*errors, *problems, *diffs, *external)), sep="\n  "); sys.exit(1)
print("mockup render OK")
