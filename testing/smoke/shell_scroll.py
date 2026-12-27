#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Phase 3 exit 4: Start's app list scrolls at or near 60 fps, with the frame times recorded.

    python3 testing/smoke/shell_scroll.py [--bin PATH] [--seconds 12]      without a screen: a trial of the measurement
    python3 testing/smoke/shell_scroll.py --real-display [--bin PATH]      on this machine's own screen, from a text
                                                                           console with no other desktop running
    python3 testing/smoke/shell_scroll.py --verdict-only DIR

The frame times are the display server's own: for every frame GTK asks labwc when it reached the screen
(wp_presentation), and libwayland's log (WAYLAND_DEBUG) shows the answers. The shell needs no timing code. A virtual
touchpad scrolls the list in strokes and lets it coast in between, up and down, so it never stops at an end.

Only a real screen can prove 60 fps. A run counts only if the screen's hardware timed every frame, the graphics driver
belongs to real hardware and the machine isn't virtual. Any other run prints its numbers and exits 77, never a pass.
results.json records the machine, driver, screen mode and every frame time.

Exit 0 pass on a real screen, 1 fail (also when nothing scrolled), 77 not proof, or something is missing.
"""
import argparse
import json
import os
import pathlib
import platform
import re
import socket
import stat
import statistics
import struct
import subprocess
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import desktop_screenshot as shot  # noqa: E402
import shell_session as session  # noqa: E402
import shell_themes as themes  # noqa: E402

START = "wcos-start"        # the name Start gives its layer surface
APPS = 200
MIN_FPS = 57                # "at or near 60"
MAX_P95 = 20.0              # ms, the limit the toolkit comparison used for full marks (shell/spike/RUBRIC.md, C5)
MAX_GAP = 100.0             # ms: one stop this long is visible, whatever the average says
MOVED = 0.02                # share of Start that must look different after a stroke
HARDWARE = 0x2 | 0x4        # wp_presentation_feedback: hw_clock and hw_completion
NOT_REAL = {"virtio_gpu", "virtio-pci", "vkms", "vgem", "bochs", "bochs-drm", "qxl", "cirrus", "vmwgfx", "vboxvideo",
            "hyperv_drm", "simpledrm", "simple-framebuffer", "ofdrm", "efidrm", "vesadrm", "udl", "gud", "evdi"}

ID = r"[#@](\d+)"
EVENT = re.compile(
    rf"get_layer_surface\(new id \w+{ID}, wl_surface{ID}, [^\"]*\"(?P<name>[^\"]*)\""
    rf"|wp_presentation{ID}\.feedback\(wl_surface{ID}, new id wp_presentation_feedback{ID}\)"
    rf"|wp_presentation_feedback{ID}\.presented\((\d+), (\d+), (\d+), (\d+), \d+, \d+, (\d+)\)"
    rf"|wp_presentation_feedback{ID}\.(?P<gone>discarded)\("
    rf"|wl_surface{ID}\.(?P<dead>destroy)\("
    r"|wp_presentation[#@]\d+\.clock_id\((?P<clock>\d+)\)")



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


def frames(log, name=START):
    """Returns ([(time in ns, refresh in ns, flags)], [frames that never reached the screen], clock id)."""
    surfaces, waiting, shown, dropped, clock = set(), {}, [], 0, None
    for m in EVENT.finditer(log):
        if m["name"] is not None:
            (surfaces.add if m["name"] == name else surfaces.discard)(m[2])
        elif m[6]:
            waiting[m[6]] = m[5] in surfaces        # numbers are reused, so the newest request decides
        elif m[7]:
            if waiting.pop(m[7], False):
                shown.append((((int(m[8]) << 32) + int(m[9])) * 10**9 + int(m[10]), int(m[11]), int(m[12])))
        elif m["gone"]:
            dropped += waiting.pop(m[13], False)
        elif m["dead"]:
            surfaces.discard(m[15])
        elif m["clock"]:
            clock = int(m["clock"])
    return shown, dropped, clock


def measure(times, begin, end):
    """Numbers for the frames between begin and end (ns). The gaps before the first and after the last frame count too, so
    a list that stops moving early can't look smooth."""
    inside = [t for t in times if begin <= t <= end]
    if len(inside) < 3:
        return {"frames": len(inside), "fps": 0.0}
    gaps = sorted((b - a) / 1e6 for a, b in zip(inside, inside[1:]))
    return {"frames": len(inside), "fps": round(len(inside) / ((end - begin) / 1e9), 1),
            "median_ms": round(statistics.median(gaps), 2), "p95_ms": round(gaps[int(len(gaps) * 0.95)], 2),
            "over_33ms": sum(g > 33.3 for g in gaps),
            "longest_ms": round(max(gaps[-1], (inside[0] - begin) / 1e6, (end - inside[-1]) / 1e6), 2)}


def why_not_real(facts):
    """Reasons why this run can't prove 60 fps on a real screen."""
    reasons = []
    if not facts["real_display"]:
        reasons.append("it ran without a screen")
    if facts["virtual"]:
        reasons.append(f"the machine is virtual ({facts['virtual']})")
    drivers = {s["driver"] for s in facts["screens"]}
    if not drivers:
        reasons.append("no connected screen was found")
    if drivers & NOT_REAL or "" in drivers:
        reasons.append(f"the graphics driver isn't for real hardware ({', '.join(sorted(drivers)) or 'unknown'})")
    if not facts["flags"] or any(f & HARDWARE != HARDWARE for f in facts["flags"]):
        reasons.append("the frame times didn't come from the screen's hardware")
    return reasons


def judge(facts, why=why_not_real):
    """Returns (problems, reasons it isn't proof). Slow frames are a problem only where the numbers count."""
    problems = list(facts.get("problems", ["the run left no record"]))
    if "numbers" not in facts:
        return problems or ["nothing was measured"], []
    n = facts["numbers"]
    if facts["moved"] < MOVED:
        problems.append(f"the list didn't scroll: {facts['moved']:.1%} of Start changed")
    if n["frames"] < 3:
        problems.append(f"only {n['frames']} frames of Start were shown while scrolling")
    if facts["clock"] != time.CLOCK_MONOTONIC:
        problems.append(f"the frame times use clock {facts['clock']}, so they can't be matched to the scrolling")
    reasons = why(facts)
    if problems or reasons:
        return problems, reasons
    for bad, text in ((n["fps"] < MIN_FPS, f"{n['fps']} frames a second, at least {MIN_FPS} needed"),
                      (n["p95_ms"] > MAX_P95, f"1 in 20 frames took {n['p95_ms']} ms or more, the limit is {MAX_P95}"),
                      (n["longest_ms"] > MAX_GAP, f"the list stood still for {n['longest_ms']} ms")):
        if bad:
            problems.append(text)
    return problems, []


class Touchpad:
    """A virtual pointer in the session (zwlr_virtual_pointer_v1), spoken directly so no extra package is needed."""

    def __init__(self, path):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(10)
        self.sock.connect(str(path))
        self.send(1, 1, 2)                      # wl_display.get_registry -> 2
        self.send(1, 0, 3)                      # wl_display.sync -> 3
        found, data = None, b""
        while found is None or found == b"":
            data += self.receive()
            while len(data) >= 8:
                obj, word = struct.unpack_from("=II", data)
                size = word >> 16
                if len(data) < size:
                    break
                body, data = data[8:size], data[size:]
                if (obj, word & 0xFFFF) == (2, 0):
                    number, length = struct.unpack_from("=II", body)
                    if body[8:8 + length - 1] == b"zwlr_virtual_pointer_manager_v1":
                        found = number
                elif obj == 3 and found is None:
                    raise OSError("the display server has no virtual pointer")
        name = b"zwlr_virtual_pointer_manager_v1\0"
        self.send(2, 0, found, len(name), name + b"\0" * (-len(name) % 4), 1, 4)     # wl_registry.bind -> 4
        self.send(4, 0, 0, 5)                   # create_virtual_pointer(no seat) -> 5

    def receive(self):
        data = self.sock.recv(65536)
        if not data:
            raise OSError("the display server closed the connection")
        return data

    def send(self, obj, code, *args):
        body = b"".join(a if isinstance(a, bytes) else struct.pack("=I", a & 0xFFFFFFFF) for a in args)
        self.sock.sendall(struct.pack("=II", obj, (len(body) + 8) << 16 | code) + body)

    @staticmethod
    def now():
        return time.monotonic_ns() // 10**6

    def move(self, x, y, w, h):
        self.send(5, 1, self.now(), x, y, w, h)
        self.send(5, 4)

    def stroke(self, down, seconds=0.4, step=10):
        """Two fingers moving for a while, then lifted, which lets the list coast."""
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            self.send(5, 5, 1)                  # axis_source: finger
            self.send(5, 3, self.now(), 0, int((step if down else -step) * 256))
            self.send(5, 4)
            time.sleep(0.008)
        self.send(5, 5, 1)
        self.send(5, 6, self.now(), 0)          # axis_stop
        self.send(5, 4)

    def close(self):
        self.sock.close()


def machine(real_display, sys_drm=pathlib.Path("/sys/class/drm")):
    """What the numbers were measured on. Goes only into the git-ignored results."""
    screens = []
    for status in sorted(sys_drm.glob("card*-*/status")) if real_display else []:
        if status.read_text().strip() == "connected":
            driver = status.parent.resolve().parent / "device/driver"
            if not driver.exists():
                driver = sys_drm / status.parent.name.split("-")[0] / "device/driver"
            modes = (status.parent / "modes").read_text().split() if (status.parent / "modes").is_file() else []
            screens.append({"output": status.parent.name, "driver": driver.resolve().name if driver.exists() else "",
                            "mode": modes[0] if modes else ""})
    cpu = pathlib.Path("/proc/cpuinfo").read_text()
    try:
        virtual = subprocess.run(["systemd-detect-virt", "--vm"], capture_output=True, text=True).stdout.strip()
    except OSError:
        virtual = "unknown"
    if virtual in ("none", "") and re.search(r"^flags.*\bhypervisor\b", cpu, re.M):
        virtual = "hypervisor"
    model = re.search(r"^model name\s*: (.*)", cpu, re.M)
    return {"real_display": real_display, "virtual": "" if virtual == "none" else virtual, "screens": screens,
            "cpu": model[1] if model else "", "kernel": platform.release()}


def add_apps(folder):
    folder.mkdir(parents=True)
    for i in range(APPS):
        (folder / f"wcos-scroll-{i:03}.desktop").write_text(
            f"[Desktop Entry]\nType=Application\nName=Scroll test {i:03}\nExec=/bin/true\n")


def scroll_for(pad, seconds):
    """Scroll for that long. Returns when it began and ended (ns)."""
    begin, i = time.monotonic_ns(), 0
    while time.monotonic_ns() - begin < seconds * 10**9:
        pad.stroke(i % 6 < 3)                   # three strokes down, three up
        time.sleep(0.4)
        i += 1
    end = time.monotonic_ns()
    time.sleep(0.5)
    return begin, end


def summary(log, begin, end):
    """The frame times and what they come to. log: the shell's Wayland log."""
    shown, dropped, clock = frames(log)
    begin += 10**8      # 100 ms for the first stroke to show. The last coast is cut off before it could end.
    return {"clock": clock, "not_shown": dropped, "flags": sorted({f for _, _, f in shown}),
            "refresh_ns": sorted({r for _, r, _ in shown}), "numbers": measure([t for t, _, _ in shown], begin, end),
            "window_ns": [begin, end], "frame_times_ns": [t for t, _, _ in shown]}


def run(binary, out, seconds, real_display):
    facts = {"problems": [], **machine(real_display)}
    try:
        desk = session.Session(binary, out, env={"WAYLAND_DEBUG": "client", "WCOS_SHELL_TIME": "12:34"},
                               display={"WLR_BACKENDS": "drm,libinput"} if real_display else None)
        add_apps(desk.data / "applications")
        with desk:
            desk.ready()
            x, y, w, h = rect = desk.open_start()
            before = desk.still_picture(limit=2)
            size = shot.read_ppm(before)[:2]
            pad = Touchpad(desk.tmp / desk.env["WAYLAND_DISPLAY"])
            pad.move(x + w // 2, y + h * 2 // 3, *size)
            time.sleep(0.5)
            pad.stroke(True)
            time.sleep(1.5)
            facts["moved"] = themes.differing(shot.read_ppm(before), shot.read_ppm(desk.picture()), rect)
            time.sleep(0.5)
            begin, end = scroll_for(pad, seconds)
            pad.close()
            if len(desk.lines(session.STARTED)) != 1:
                facts["problems"].append("the shell restarted during the run")
        err_bytes = shot._read_regular_bytes(desk.err, shot.MAX_LOG_BYTES, label=desk.err.name)
        err_text = err_bytes.decode("utf-8", errors="replace") if err_bytes is not None else ""
        facts.update(summary(err_text, begin, end))
    except (OSError, StopIteration, ValueError, subprocess.SubprocessError) as e:
        facts["problems"].append(str(e) or repr(e))
    themes._write_json_atomic_0600(out / "results.json", facts, label="results.json")


def verdict(out):
    out = _assert_safe_path(out, label="verdict dir")
    if not out.is_dir():
        raise ValueError(f"verdict dir: not a directory ({_scrub_pii(str(out))})")
    vst = os.lstat(out)
    if (stat.S_IMODE(vst.st_mode) & 0o555) == 0 or not os.access(out, os.R_OK | os.X_OK):
        raise PermissionError(f"verdict dir: unreadable directory ({_scrub_pii(str(out))})")
    res_bytes = _read_regular_bytes_strict(out / "results.json", themes.MAX_JSON_BYTES, label="results.json")
    if res_bytes is not None:
        facts = themes._strict_json_loads(res_bytes.decode("utf-8"), label="results.json")
        if not isinstance(facts, dict):
            raise ValueError("results.json: expected a JSON object")
    else:
        facts = {}
    problems, reasons = judge(facts)
    if "numbers" in facts:
        print("  measured: " + ", ".join(f"{k} {v}" for k, v in facts["numbers"].items()))
    for p in problems:
        print(f"  problem: {p}")
    if problems:
        print("SHELL-SCROLL: FAIL")
        return 1
    if reasons:
        print(f"SKIP: these numbers can't prove 60 fps: {'; '.join(reasons)}")
        return 77
    print("SHELL-SCROLL: PASS")
    return 0


def main(argv=None):
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Phase 3 exit 4: frame times while Start's app list scrolls.")
    ap.add_argument("--bin", type=str, default=os.environ.get("WCOS_SHELL_BIN", str(session.BINARY)))
    ap.add_argument("--real-display", action="store_true")
    ap.add_argument("--seconds", type=int, default=12)
    ap.add_argument("--out", type=str)
    ap.add_argument("--verdict-only", type=str, metavar="DIR")
    args = ap.parse_args(argv)
    try:
        if args.seconds < 1 or args.seconds > 3600:
            raise ValueError("--seconds must be between 1 and 3600")
        if args.verdict_only is not None:
            return verdict(args.verdict_only)
        bin_path = _assert_safe_path(args.bin, label="bin")
        out = (
            _assert_safe_path(args.out, label="out")
            if args.out is not None
            else session.ROOT / "testing/results/shell-scroll" / f"{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}"
        )
        if bin_path.exists() and not bin_path.is_file():
            raise ValueError(f"bin: not a regular file ({_scrub_pii(str(bin_path))})")
        lacks = session.missing("grim") + ([] if os.access(bin_path, os.X_OK) else [f"a built shell at {_scrub_pii(str(bin_path))}"])
        if lacks:
            print(f"SKIP: missing {', '.join(lacks)}, so Phase 3 exit 4 is not shown")
            return 77
        _assert_writable_dir(out, label="out")
        out.mkdir(parents=True, exist_ok=True, mode=0o700)
        run(bin_path.resolve(), out, args.seconds, args.real_display)
        print(f"  results: {os.path.relpath(out, session.ROOT)}")
        return verdict(out)
    except (ValueError, OSError) as exc:
        print(f"shell_scroll: {_scrub_pii(str(exc))}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
