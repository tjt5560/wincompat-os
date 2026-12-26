#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Phase 3 exit 2: Notepad++ opens, is moved, minimised and closed from the taskbar in the desktop image.

    QEMU_ACCEL=kvm python3 testing/smoke/desktop_window.py --image IMAGE
    python3 testing/smoke/desktop_window.py --verdict-only DIR

It has not been run on an image yet. This side works a real keyboard and mouse from outside the guest. It opens Start with
the Windows key, types "notepad" and presses Enter; nothing inside the guest starts Notepad++. Compat's steps prove that it
uses the restricted Wayland socket. Then each step with the mouse is judged by the picture:
drag the title bar, click the taskbar button (minimise), click it again (restore), right-click it and choose Close.
Compat's last step checks inside the guest that no Notepad++ process or window is left.

The window and its taskbar button are found by comparing pictures, so nothing here depends on their layout. The one
thing it needs from the shell is where Close is, in screen pixels, once that menu has been drawn:
    WCOS-SHELL-CLOSE-ITEM X Y W H
It needs the real taskbar: the four-colour placeholder has no window buttons. Exit 0 pass, 1 fail, 77 no image.
"""
import argparse
import os
import stat
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(HERE), str(ROOT / "compat/apps/desktop")]
import desktop_screenshot as shot  # noqa: E402
import npp_desktop_test as npp  # noqa: E402

CLOSE_ITEM = re.compile(r"WCOS-SHELL-CLOSE-ITEM (\d+) (\d+) (\d+) (\d+)\s*$", re.M)
START_OPEN = re.compile(r"WCOS-SHELL-START-OPEN( \d+){4}\s*$", re.M)
GUEST_CHECKS = ("files", "clean-start", "window", "text", "account", "environment", "wayland", "no-x11", "compositor", "after-move",
                "close")
STEPS = ("desktop", "open", "moved", "minimised", "restored", "menu", "closed")
MIN_WINDOW = 0.05       # share of the screen
NEARLY_NONE = 0.005     # share of the screen that may still differ once the window is out of sight
SAME = 0.9              # share of the window's pixels that must match after a move (the caret blinks)
SLACK = 3               # pixels
MIN_MOVE = 20
ENTRY = "usr/local/share/applications/wcos-test-notepadpp.desktop"     # the test brings the app, so also its Start entry
GAP = 16                # changes in the taskbar closer together than this belong to one button


class Picture:
    def __init__(self, data):
        self.w, self.h, self.rgb = shot.read_ppm(data)

    def row(self, y, x0, x1):
        line = self.rgb[(y * self.w + x0) * 3:(y * self.w + x1) * 3]
        return list(zip(line[::3], line[1::3], line[2::3]))


def inside(x, y, rect):
    return rect[0] <= x < rect[0] + rect[2] and rect[1] <= y < rect[1] + rect[3]


def changes(a, b, bar):
    """Changed pixels per column and per row outside the taskbar, and the changed positions along the taskbar."""
    if (a.w, a.h) != (b.w, b.h):
        raise ValueError(f"the screen size changed from {a.w}x{a.h} to {b.w}x{b.h}")
    cols, rows, along = [0] * a.w, [0] * a.h, set()
    for y in range(a.h):
        start = y * a.w * 3
        if a.rgb[start:start + a.w * 3] == b.rgb[start:start + a.w * 3]:
            continue
        for x, (p, q) in enumerate(zip(a.row(y, 0, a.w), b.row(y, 0, a.w))):
            if p != q:
                if inside(x, y, bar):
                    along.add(x if bar[2] >= bar[3] else y)
                else:
                    cols[x] += 1
                    rows[y] += 1
    return cols, rows, along


def box(cols, rows):
    """The rectangle around the changes, ignoring specks."""
    xs, ys = ([i for i, n in enumerate(v) if n >= 4] for v in (cols, rows))
    return (xs[0], ys[0], xs[-1] - xs[0] + 1, ys[-1] - ys[0] + 1) if xs and ys else None


def button(along, bar):
    """The longest changed stretch of the taskbar, as a rectangle. The clock can change too, but it is shorter."""
    runs = []
    for p in sorted(along):
        if runs and p - runs[-1][1] <= GAP:
            runs[-1][1] = p
        else:
            runs.append([p, p])
    if not runs:
        return None
    a, b = max(runs, key=lambda r: r[1] - r[0])
    return (a, bar[1], b - a + 1, bar[3]) if bar[2] >= bar[3] else (bar[0], a, bar[2], b - a + 1)


def middle(rect):
    return rect[0] + rect[2] // 2, rect[1] + rect[3] // 2


def close_to(a, b):
    return all(abs(p - q) <= SLACK for p, q in zip(a, b))


def move_for(window, bar, w, h):
    """How far to drag: towards the side with more room, staying on screen and off the taskbar."""
    x0, y0, x1, y1 = 0, 0, w, h
    if bar[2] >= bar[3]:
        y0, y1 = (bar[3], h) if bar[1] == 0 else (0, bar[1])
    else:
        x0, x1 = (bar[2], w) if bar[0] == 0 else (0, bar[0])

    def best(before, after):
        return min(after, 120) if after >= before else -min(before, 120)
    x, y, ww, wh = window
    return best(x - x0, x1 - x - ww), best(y - y0, y1 - y - wh)


def same_content(a, at_a, b, at_b):
    """Share of the window's pixels that are the same at both places."""
    w, h = min(at_a[2], at_b[2]), min(at_a[3], at_b[3])
    same = 0
    for y in range(h):
        same += sum(p == q for p, q in zip(a.row(at_a[1] + y, at_a[0], at_a[0] + w),
                                           b.row(at_b[1] + y, at_b[0], at_b[0] + w)))
    return same / (w * h)


def find_window(desktop, opened, bar):
    """Returns (window, taskbar button, problems)."""
    cols, rows, along = changes(desktop, opened, bar)
    win, btn = box(cols, rows), button(along, bar)
    problems = []
    if not win or win[2] * win[3] < MIN_WINDOW * desktop.w * desktop.h:
        problems.append(f"open: no window appeared on the screen: {win}")
    elif len({p for y in range(win[1], win[1] + win[3]) for p in opened.row(y, win[0], win[0] + win[2])}) < 16:
        problems.append("open: the window is nearly blank")
    long_side = max(btn[2:] if btn and bar[2] >= bar[3] else btn[3:] if btn else (0,))
    if long_side < 24:
        problems.append(f"open: the taskbar didn't get a button for the window: {btn}")
    return win, btn, problems


def out_of_sight(desktop, now, bar, step):
    left = sum(changes(desktop, now, bar)[1]) / (desktop.w * desktop.h)
    return [] if left <= NEARLY_NONE else [f"{step}: {left:.1%} of the screen besides the taskbar isn't the desktop"]


def button_change(desktop, now, bar, btn):
    """Share of the button's area that differs from the empty taskbar."""
    x, y, w, h = btn
    return 1 - same_content(desktop, btn, now, btn) if w and h else 0


def judge_step(step, pics, bar):
    """Problems with one picture, given the ones before it."""
    desktop = pics["desktop"]
    win, btn, problems = find_window(desktop, pics["open"], bar)
    if step == "open" or problems:
        return problems
    now = pics[step]
    dx, dy = move_for(win, bar, desktop.w, desktop.h)
    target = (win[0] + dx, win[1] + dy, win[2], win[3])
    if step in ("moved", "restored"):
        if max(abs(dx), abs(dy)) < MIN_MOVE:
            return [f"{step}: the window {win} leaves no room to move it"]
        at = box(*changes(desktop, now, bar)[:2])
        if not at or not close_to(at, target):
            return [f"{step}: the window is at {at}, expected {target}"]
        same = same_content(pics["open"], win, now, at)
        return [] if same >= SAME else [f"{step}: only {same:.0%} of the window looks as it did"]
    if step == "minimised":
        problems = out_of_sight(desktop, now, bar, step)
        if button_change(desktop, now, bar, btn) < 0.05:
            problems.append("minimised: the taskbar button is gone too, so the window wasn't minimised")
        return problems
    if step == "closed":
        problems = out_of_sight(desktop, now, bar, step)
        if button_change(desktop, now, bar, btn) > 0.05:
            problems.append("closed: the taskbar still shows the window's button")
        return problems
    return []


def judge(log, data):
    """data: {step: PPM bytes}. Returns a list of problems."""
    bar = shot.rects(log).get("taskbar")
    if not bar:
        return ["the taskbar never reported that it had been drawn"]
    problems, pics = [], {}
    for step in STEPS:
        if step not in data:
            return problems + [f"{step}: no picture, so this step and the ones after it weren't shown"]
        try:
            pics[step] = Picture(data[step])
            problems += judge_step(step, pics, bar) if step != "desktop" else []
        except ValueError as e:
            problems.append(f"{step}: {e}")
        if problems:
            return problems         # later steps start from this one, so they would only repeat it
    if not CLOSE_ITEM.search(log.replace("\r", "")):
        problems.append("closed: the taskbar menu never said where Close is")
    if not START_OPEN.search(log.replace("\r", "")):
        problems.append("open: Start never opened, so Notepad++ wasn't opened from it")
    return problems


def judge_guest(log):
    log, seen, problems = log.replace("\r", ""), {}, []
    for name, result, detail in npp.CHECK.findall(log):
        seen.setdefault(name, []).append((result, detail))
    for name in GUEST_CHECKS:
        got = seen.pop(name, [])
        if len(got) != 1:
            problems.append(f"guest check {name}: {'did not run' if not got else 'ran more than once'}")
        elif got[0][0] != "PASS":
            problems.append(f"guest check {name}: {got[0][1]}")
    problems += [f"unknown guest check: {name}" for name in seen]
    if not re.search(r"WCOS-SYSTEMD-OK\s*$", log, re.M) or "WCOS-SYSTEMD-FAIL" in log:
        problems.append("the image's own self-test didn't pass")
    return problems


class Mouse:
    """The guest's absolute pointer (virtio-tablet), moved from outside the guest."""

    def __init__(self, qmp, w, h, pause=0.3):
        self.qmp, self.w, self.h, self.pause = qmp, w, h, pause

    def events(self, *events):
        self.qmp("input-send-event", events=list(events))
        time.sleep(self.pause)

    def to(self, x, y):
        self.events(*({"type": "abs", "data": {"axis": axis, "value": round(v * 0x7FFF / (size - 1))}}
                      for axis, v, size in (("x", x, self.w), ("y", y, self.h))))

    def press(self, down, which="left"):
        self.events({"type": "btn", "data": {"button": which, "down": down}})

    def click(self, x, y, which="left"):
        self.to(x, y)
        self.press(True, which)
        self.press(False, which)

    def drag(self, x, y, dx, dy, steps=8):
        self.to(x, y)
        self.press(True)
        for i in range(1, steps + 1):
            self.to(x + dx * i // steps, y + dy * i // steps)
        self.press(False)

    def park(self, bar):
        """Always the same corner, away from the taskbar, so the pointer never hides or lights up what is judged."""
        self.to(self.w - 1 if bar[0] == 0 else 0, 0 if bar[1] or bar[2] < bar[3] else self.h - 1)


def open_from_start(qmp, serial, proc, out, end, pause):
    """Windows key, type the name, Enter, as a person would. The picture shows what Start offered."""
    def key(name):
        qmp("send-key", keys=[{"type": "qcode", "data": name}])
        time.sleep(pause)
    key("meta_l")
    if not shot.wait_until(START_OPEN.search, serial, proc, min(end(), time.monotonic() + 120)):
        return False
    for k in "notepad":
        key(k)
    time.sleep(pause * 10)
    qmp("screendump", filename=str(out / "start.ppm"))
    key("ret")
    return True


def work_window(qmp, serial, proc, out, tell, end, pause=0.3):
    """Every step with the mouse. Stops at the first one that doesn't show on the screen; judge() says which."""
    if not shot.wait_for("taskbar", serial, proc, end()):
        return
    bar, pics = shot.rects(serial.read_text(errors="replace"))["taskbar"], {}

    def take(step, tries=20):
        def good(data):
            try:
                pics[step] = Picture(data)
                return step in ("desktop", "menu") or not judge_step(step, pics, bar)
            except ValueError:
                return False
        return shot.shoot(qmp, out / f"{step}.ppm", good, tries=tries, pause=pause * 3)

    shot.shoot(qmp, out / "desktop.ppm", lambda p: shot.drawn(p, bar), pause=pause * 3)
    size = Picture((out / "desktop.ppm").read_bytes())
    mouse = Mouse(qmp, size.w, size.h, pause)
    mouse.park(bar)
    take("desktop")
    if not tell("begin") or not shot.wait_until(lambda log: "NPP-GUEST: waiting for opened" in log, serial, proc, end()):
        return
    if not open_from_start(qmp, serial, proc, out, end, pause) or not tell("opened"):
        return
    if not shot.wait_until(lambda log: "NPP-GUEST: waiting for moved" in log, serial, proc, end()):
        return
    if not take("open"):
        return
    win, btn, _ = find_window(pics["desktop"], pics["open"], bar)
    dx, dy = move_for(win, bar, size.w, size.h)
    mouse.drag(win[0] + win[2] // 2, win[1] + 12, dx, dy)       # 12 pixels down is in the title bar
    mouse.park(bar)
    if not take("moved"):
        return
    for step in ("minimised", "restored"):
        mouse.click(*middle(btn))
        mouse.park(bar)
        if not take(step):
            return
    if not tell("moved"):
        return
    if not shot.wait_until(lambda log: "NPP-GUEST: waiting for closed" in log, serial, proc, end()):
        return
    mouse.click(*middle(btn), "right")
    if not shot.wait_until(CLOSE_ITEM.search, serial, proc, min(end(), time.monotonic() + 60)):
        return
    take("menu")
    item = CLOSE_ITEM.findall(serial.read_text(errors="replace").replace("\r", ""))[-1]
    mouse.click(*middle([int(v) for v in item]))
    mouse.park(bar)
    if take("closed"):
        tell("closed")


def payload(root):
    npp.payload(root)
    (root / "etc/systemd/system/wcos-npp-check.service").unlink()       # Compat's own test closes the window itself
    for src, dst, mode in (("guest_window.py", "usr/local/sbin/wcos-window-check", 0o755),
                           ("wcos-window-check.service", "etc/systemd/system/wcos-window-check.service", 0o644)):
        shutil.copyfile(HERE / "desktop" / src, root / dst)
        _safe_chmod(root / dst, mode)
    entry = root / ENTRY
    entry.parent.mkdir(parents=True)
    # In an Exec line a backslash is escaped twice: once for the file format, once inside the quotes.
    text = "Z:" + str(npp.guest.HERE / "npp-hello.txt").replace("/", "\\" * 4)
    entry.write_text("[Desktop Entry]\nType=Application\nName=Notepad++\n"
                     f'Exec=/usr/bin/wcos-run {npp.guest.EXE} -multiInst -nosession "{text}"\n'
                     f"X-WCOS-App={npp.NPP_ID}\n")
    _safe_chmod(entry, 0o644)


def boot(image, out, limit):
    serial = out / "serial.log"
    with tempfile.TemporaryDirectory(prefix="wcos-win-") as tmp, open(out / "qemu.out", "w") as err:
        tmp = pathlib.Path(tmp)
        payload(tmp / "payload")
        extra = "-vga none -device virtio-gpu-pci -device virtio-keyboard-pci -device virtio-tablet-pci " \
                f"-qmp unix:{tmp}/qmp,server=on,wait=off -serial unix:{tmp}/go,server=on,wait=off"
        env = dict(os.environ, QEMU_LOG=str(serial), QEMU_TIMEOUT=str(8 * limit),
                   WCOS_EXTRA_UNITS=str(tmp / "payload"),
                   QEMU_EXTRA=f"{os.environ.get('QEMU_EXTRA', '')} {extra}".strip())
        proc = subprocess.Popen([str(shot.UEFI), str(image)], env=env, stdout=err, stderr=subprocess.STDOUT)
        port = qmp = None

        def end():
            return time.monotonic() + limit
        try:
            port = shot.connect(tmp / "go", proc)
            qmp = shot.Qmp(tmp / "qmp")
            work_window(qmp, serial, proc, out, lambda word: npp.tell(port, word, serial, proc, end()), end)
            if "NPP-GUEST: got closed" in serial.read_text(errors="replace"):
                proc.wait(limit)        # the self-test turns the guest off
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
            print(f"  problem: {e}")
        finally:
            if proc.poll() is None:
                try:
                    qmp("quit")
                except (OSError, RuntimeError, ValueError, TypeError):
                    proc.terminate()
            for s in (qmp, port):
                if s:
                    s.close()
            try:
                proc.wait(30)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def verdict(out):
    out = shot._assert_safe_path(out, label="verdict dir")
    if not out.is_dir():
        raise ValueError(f"verdict dir: not a directory ({_scrub_pii(str(out))})")
    vst = os.lstat(out)
    if (stat.S_IMODE(vst.st_mode) & 0o555) == 0 or not os.access(out, os.R_OK | os.X_OK):
        raise PermissionError(f"verdict dir: unreadable directory ({_scrub_pii(str(out))})")
    log_bytes = shot._read_regular_bytes(out / "serial.log", shot.MAX_LOG_BYTES, label="serial.log")
    log = log_bytes.decode("utf-8", errors="replace") if log_bytes is not None else ""
    data = {}
    for s in STEPS:
        raw = shot._read_regular_bytes(out / f"{s}.ppm", shot.MAX_PPM_BYTES, label=f"{s}.ppm")
        if raw is not None:
            data[s] = raw
    problems = judge(log, data) + judge_guest(log)
    for p in problems:
        print(f"  problem: {p}")
    print(f"DESKTOP-WINDOW: {'FAIL' if problems else 'PASS'}")
    return 1 if problems else 0



def _scrub_pii(text: str) -> str:
    return shot._scrub_pii(text)


def _assert_writable_dir(path, label: str = "directory") -> pathlib.Path:
    return shot._assert_writable_dir(path, label=label)


def _safe_chmod(path: pathlib.Path, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _assert_safe_cli_path(raw: str, label: str) -> pathlib.Path:
    if not isinstance(raw, str) or not raw or not raw.strip() or "\x00" in raw or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ValueError(f"{label}: empty, whitespace-only, NUL, or control-character path refused")
    p = shot._assert_safe_path(raw, label=label)
    cur = p if p.is_absolute() else (pathlib.Path.cwd() / p)
    for anc in cur.parents:
        try:
            ast = os.lstat(anc)
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"{label}: non-directory ancestor refused ({_scrub_pii(str(anc))})") from exc
        if stat.S_ISLNK(ast.st_mode) or not stat.S_ISDIR(ast.st_mode):
            raise ValueError(f"{label}: symlink or non-directory ancestor refused ({_scrub_pii(str(anc))})")
    try:
        st = os.lstat(cur)
    except FileNotFoundError:
        st = None
    except NotADirectoryError as exc:
        raise ValueError(f"{label}: non-directory ancestor refused ({_scrub_pii(str(cur))})") from exc
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"{label}: symlink refused ({_scrub_pii(str(cur))})")
        if (
            stat.S_ISFIFO(st.st_mode)
            or stat.S_ISSOCK(st.st_mode)
            or stat.S_ISBLK(st.st_mode)
            or stat.S_ISCHR(st.st_mode)
        ):
            raise ValueError(f"{label}: special file refused ({_scrub_pii(str(cur))})")
    return p


def main(argv=None):
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Notepad++ moved, minimised and closed on the desktop (Phase 3 exit 2).")
    ap.add_argument("--image", type=str, default=os.environ.get("WCOS_DESKTOP_IMAGE"))
    ap.add_argument("--timeout", type=int, default=900, help="seconds allowed for each stage (default 900)")
    ap.add_argument("--verdict-only", type=str, default=None, metavar="DIR")
    args = ap.parse_args(argv)
    try:
        if args.timeout < 1 or args.timeout > shot.MAX_TIMEOUT_SEC:
            raise ValueError(f"--timeout must be between 1 and {shot.MAX_TIMEOUT_SEC}")
        if args.verdict_only is not None:
            vdir = _assert_safe_cli_path(args.verdict_only, label="verdict-only")
            return verdict(vdir)
        if args.image is None:
            print("SKIP: no image with a desktop session was given, so Phase 3 exit 2 is not shown")
            return 77
        img = _assert_safe_cli_path(args.image, label="image")
        if img.exists() and not img.is_file():
            raise ValueError(f"image: not a regular file ({_scrub_pii(str(img))})")
        missing = [_scrub_pii(str(p)) for p in (img, npp.APPDIR / "notepad++.exe", npp.WINTEXT) if not p.is_file()]
        if missing or not shutil.which("qemu-system-x86_64"):
            print(f"  problem: missing {', '.join(missing) or 'qemu-system-x86_64'}\nDESKTOP-WINDOW: FAIL")
            return 1
        out = ROOT / "testing/results/desktop-window" / f"{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}"
        _assert_writable_dir(out, label="results directory")
        out.mkdir(parents=True, mode=0o700)
        boot(img.resolve(), out, args.timeout)
        for ppm in out.glob("*.ppm"):
            try:
                raw_ppm = shot._read_regular_bytes(ppm, shot.MAX_PPM_BYTES, label=ppm.name)
                if raw_ppm is not None:
                    shot._write_bytes_atomic_0600(
                        ppm.with_suffix(".png"), shot.png(*shot.read_ppm(raw_ppm)), label=ppm.with_suffix(".png").name
                    )
            except ValueError:
                pass                        # the verdict reports it
        print(f"DESKTOP-WINDOW: pictures and logs in {out.relative_to(ROOT)}")
        return verdict(out)
    except (ValueError, OSError) as exc:
        print(f"desktop_window: {_scrub_pii(str(exc))}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
