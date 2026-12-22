#!/usr/bin/env python3
"""DRAFT screenshot test for Phase 3 exit 1: the session boots in QEMU with virtio-gpu to a desktop that shows the
taskbar and Start menu.

No image has a desktop session yet, so nothing has passed this test. What it needs from the session, on the serial
console, with positions in screen pixels:
    WCOS-SHELL-READY X Y W H        once the taskbar has been drawn
    WCOS-SHELL-START-OPEN X Y W H   once the Start menu has been drawn, after the Windows key is pressed
The test doesn't trust those lines alone. It takes both pictures from outside the guest and checks the pixels.

    QEMU_ACCEL=kvm python3 testing/smoke/desktop_screenshot.py --image IMAGE
    python3 testing/smoke/desktop_screenshot.py --verdict-only DIR
"""
import argparse
import json
import os
import pathlib
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import zlib

ROOT = pathlib.Path(__file__).resolve().parents[2]
UEFI = ROOT / "kernel/systemd-image/run-uefi-qemu.sh"
NAMES = {"READY": "taskbar", "START-OPEN": "start-open"}
LINE = re.compile(r"WCOS-SHELL-(READY|START-OPEN) (\d+) (\d+) (\d+) (\d+)\s*$", re.M)
MIN_COLOURS = 8     # a flat or two-colour strip isn't a taskbar with a Start button, icons and a clock
START_CHANGED = 0.5   # share of the Start menu's area that must differ from the desktop picture
OUTSIDE_CHANGED = 0.05  # share of everything else that may differ (clock, highlighted Start button)


def read_ppm(data):
    """Returns (width, height, rgb bytes) for the binary PPM that QEMU's screendump writes."""
    m = re.match(rb"P6\s+(?:#.*\n)?(\d+)\s+(\d+)\s+255\s", data)
    if not m:
        raise ValueError("not a binary PPM picture")
    w, h = int(m[1]), int(m[2])
    rgb = data[m.end():]
    if len(rgb) != w * h * 3:
        raise ValueError(f"picture is cut short: {len(rgb)} bytes for {w}x{h}")
    return w, h, rgb


def png(w, h, rgb):
    def chunk(kind, body):
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))
    rows = b"".join(b"\0" + rgb[y * w * 3:(y + 1) * w * 3] for y in range(h))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))


def rects(log):
    """The first reported position of each part."""
    found = {}
    for m in LINE.finditer(log.replace("\r", "")):
        found.setdefault(NAMES[m[1]], tuple(int(v) for v in m.groups()[1:]))
    return found


def judge(log, desktop, start):
    """desktop and start are PPM bytes, or None. Returns a list of problems; empty means pass."""
    found = rects(log)
    problems = [f"the session never reported {n}" for n in ("taskbar", "start-open") if n not in found]
    problems += [f"no {n} picture" for n, p in (("desktop", desktop), ("start", start)) if p is None]
    if problems:
        return problems
    try:
        (w, h, a), (w2, h2, b) = read_ppm(desktop), read_ppm(start)
    except ValueError as e:
        return [str(e)]
    if (w, h) != (w2, h2):
        return [f"the screen size changed from {w}x{h} to {w2}x{h2}"]
    for name, (rx, ry, rw, rh) in found.items():
        if not rw or not rh or rx + rw > w or ry + rh > h:
            problems.append(f"{name} is empty or off the {w}x{h} screen: {rx} {ry} {rw} {rh}")
    if problems:
        return problems

    def pixels(rgb, x, y, rw, rh):
        for row in range(y, y + rh):
            line = rgb[(row * w + x) * 3:(row * w + x + rw) * 3]
            yield from zip(line[::3], line[1::3], line[2::3])

    def changed(rect):
        return sum(p != q for p, q in zip(pixels(a, *rect), pixels(b, *rect)))

    tx, ty, tw, th = bar = found["taskbar"]
    full_width = tx == 0 and tw == w and (ty == 0 or ty + th == h)
    full_height = ty == 0 and th == h and (tx == 0 or tx + tw == w)
    if not (full_width or full_height) or tw * th * 4 > w * h:
        problems.append(f"the taskbar isn't a strip along one screen edge: {tx} {ty} {tw} {th} on {w}x{h}")
    for name, rgb in (("desktop", a), ("start", b)):
        n = len(set(pixels(rgb, *bar)))
        if n < MIN_COLOURS:
            problems.append(f"the taskbar area is nearly blank in the {name} picture: {n} colours")
    menu = found["start-open"]
    area, in_menu = menu[2] * menu[3], changed(menu)
    if len(set(pixels(b, *menu))) < MIN_COLOURS:
        problems.append("the Start menu area is nearly blank")
    if in_menu < START_CHANGED * area:
        problems.append(f"only {in_menu / area:.0%} of the Start menu area changed when it opened")
    rest = w * h - area
    if not rest or changed((0, 0, w, h)) - in_menu > OUTSIDE_CHANGED * rest:
        problems.append("too much of the screen outside the Start menu changed when it opened")
    return problems


class Qmp:
    def __init__(self, path):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(30)
        self.sock.connect(str(path))
        self.file = self.sock.makefile("rw")
        self.file.readline()  # greeting
        self("qmp_capabilities")

    def __call__(self, command, **arguments):
        self.file.write(json.dumps({"execute": command, "arguments": arguments}) + "\n")
        self.file.flush()
        for line in self.file:
            reply = json.loads(line)
            if "error" in reply:
                raise RuntimeError(f"{command}: {reply['error']['desc']}")
            if "return" in reply:
                return reply["return"]
        raise RuntimeError(f"{command}: QEMU closed the connection")

    def close(self):
        self.file.close()
        self.sock.close()


def drawn(rgb_ppm, rect):
    """True once the area holds a real picture rather than a blank strip."""
    try:
        w, h, rgb = read_ppm(rgb_ppm)
    except ValueError:
        return False
    x, y, rw, rh = rect
    rows = (rgb[(row * w + x) * 3:(row * w + x + rw) * 3] for row in range(y, min(y + rh, h)))
    return len({p for r in rows for p in zip(r[::3], r[1::3], r[2::3])}) >= MIN_COLOURS


def shoot(qmp, path, ready, tries=10, pause=0.5):
    """Take the picture until ready(picture) is true: a frame can reach the screen just after its line is printed.
    The last picture is kept either way, and judge() decides."""
    for _ in range(tries):
        time.sleep(pause)
        qmp("screendump", filename=str(path))
        if ready(path.read_bytes()):
            return True
    return False


def wait_for(name, serial, proc, deadline):
    while time.monotonic() < deadline:
        if serial.exists() and name in rects(serial.read_text(errors="replace")):
            return True
        if proc.poll() is not None:
            return False
        time.sleep(0.5)
    return False


def boot(image, out, limit):
    """Boot the image, take both pictures into out, then stop the guest."""
    serial = out / "serial.log"
    with tempfile.TemporaryDirectory(prefix="wcos-shot-") as tmp, open(out / "qemu.out", "w") as err:
        sock = pathlib.Path(tmp) / "qmp"  # not in out: a socket path can't be longer than about 100 characters
        extra = f"-vga none -device virtio-gpu-pci -device virtio-keyboard-pci -device virtio-tablet-pci " \
                f"-qmp unix:{sock},server=on,wait=off"
        env = dict(os.environ, QEMU_LOG=str(serial), QEMU_TIMEOUT=str(limit + 60),
                   QEMU_EXTRA=f"{os.environ.get('QEMU_EXTRA', '')} {extra}".strip())
        proc = subprocess.Popen([str(UEFI), str(image)], env=env, stdout=err, stderr=subprocess.STDOUT)
        qmp, deadline = None, time.monotonic() + limit
        try:
            if wait_for("taskbar", serial, proc, deadline):
                qmp = Qmp(sock)
                bar = rects(serial.read_text(errors="replace"))["taskbar"]
                shoot(qmp, out / "desktop.ppm", lambda p: drawn(p, bar))
                qmp("send-key", keys=[{"type": "qcode", "data": "meta_l"}])
                if wait_for("start-open", serial, proc, deadline):
                    log, desktop = serial.read_text(errors="replace"), (out / "desktop.ppm").read_bytes()
                    shoot(qmp, out / "start.ppm", lambda p: not judge(log, desktop, p))
        except (OSError, RuntimeError, ValueError) as e:
            print(f"  problem: {e}")
        finally:
            try:
                (qmp or Qmp(sock))("quit")
            except (OSError, RuntimeError, ValueError):
                proc.terminate()
            if qmp:
                qmp.close()
            try:
                proc.wait(30)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def verdict(out):
    def load(name):
        return (out / name).read_bytes() if (out / name).is_file() else None
    log = (out / "serial.log").read_text(errors="replace") if (out / "serial.log").is_file() else ""
    problems = judge(log, load("desktop.ppm"), load("start.ppm"))
    for p in problems:
        print(f"  problem: {p}")
    print(f"DESKTOP-SCREENSHOT: {'FAIL' if problems else 'PASS'}")
    return 1 if problems else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="Phase 3 exit 1 screenshot test (draft).")
    ap.add_argument("--image", type=pathlib.Path, default=os.environ.get("WCOS_DESKTOP_IMAGE"))
    ap.add_argument("--timeout", type=int, default=600, help="seconds to wait for the desktop (default 600)")
    ap.add_argument("--verdict-only", type=pathlib.Path, metavar="DIR")
    args = ap.parse_args(argv)
    if args.verdict_only:
        return verdict(args.verdict_only)
    if not args.image:
        print("SKIP: no image with a desktop session was given, so Phase 3 exit 1 is not shown")
        return 77
    if not args.image.is_file() or not shutil.which("qemu-system-x86_64"):
        print(f"  problem: {args.image} or qemu-system-x86_64 not found\nDESKTOP-SCREENSHOT: FAIL")
        return 1
    out = ROOT / "testing/results/desktop-screenshot" / f"{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}"
    out.mkdir(parents=True)
    boot(args.image.resolve(), out, args.timeout)
    for ppm in out.glob("*.ppm"):
        try:
            ppm.with_suffix(".png").write_bytes(png(*read_ppm(ppm.read_bytes())))
        except ValueError:
            pass  # judge() reports it
    print(f"DESKTOP-SCREENSHOT: pictures and logs in {out.relative_to(ROOT)}")
    return verdict(out)


if __name__ == "__main__":
    sys.exit(main())
