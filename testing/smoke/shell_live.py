#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Phase 3 exits 3 and 4 on the desktop image: themes switch without a restart, and Start's list scrolls at or near 60 fps.

    python3 testing/smoke/shell_live.py --image IMAGE                  numbers are recorded, but prove nothing about 60 fps
    QEMU_ACCEL=kvm python3 testing/smoke/shell_live.py --image IMAGE --reference       on the 60 fps reference machine
    python3 testing/smoke/shell_live.py --verdict-only DIR

One boot. The pictures are taken from outside the guest and compared as shell_themes.py does, but without an extra window
on the desktop. Scrolling is measured as in shell_scroll.py, with frame times from the display server inside the guest.

The reference is the test PC running this image in a virtual machine with hardware virtualisation (coordinator, Dec 22,
2026). Only --reference gives a verdict on 60 fps. It is refused unless both sides show hardware virtualisation. facts.json
records the display setup and whether the graphics were drawn by hardware or software.
Exit 0 pass, 1 fail, 77 skipped.
"""
import argparse
import json
import os
import pathlib
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import desktop_screenshot as shot  # noqa: E402
import shell_scroll as scroll  # noqa: E402
import shell_themes as themes  # noqa: E402

HERE = pathlib.Path(__file__).resolve().parent
GUEST = HERE / "desktop"
DISPLAY = "-vga none -device virtio-gpu-pci"
STARTED, READY, OPEN = "WCOS-TEST-SHELL-STARTED", r"WCOS-SHELL-READY( \d+){4}", r"WCOS-SHELL-START-OPEN( \d+){4}"
APPS = "usr/local/share/applications"


def payload(root):
    lib = "usr/local/lib/wcos-test"
    files = [(HERE / f, f"{lib}/{f}", 0o644) for f in
             ("shell_scroll.py", "shell_session.py", "shell_themes.py", "desktop_screenshot.py")]
    files += [(GUEST / f, f"{lib}/desktop/{f}", 0o644) for f in ("guest_shell_live.py", "guest_desktop.py")]
    files += [(GUEST / "shell-live-wrapper", "usr/local/libexec/wcos-test/shell", 0o755),
              (GUEST / "wcos-shell-live.service", "etc/systemd/system/wcos-shell-live.service", 0o644),
              (GUEST / "shell-live.conf", "etc/systemd/system/wcos-desktop.service.d/test.conf", 0o644)]
    for src, dst, mode in files:
        (root / dst).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, root / dst)
        (root / dst).chmod(mode)
    scroll.add_apps(root / APPS)


class Guest:
    """The serial log, the control port and the screen of one running guest."""

    def __init__(self, qmp, port, serial, proc, limit):
        self.qmp, self.port, self.serial, self.proc, self.limit, self.start, self._buf = qmp, port, serial, proc, limit, 0, b""

    def text(self):
        return self.serial.read_text(errors="replace").replace("\r", "")

    def new_session(self):
        self.start = len(self.text())

    def lines(self, pattern):
        return [m.group() for m in re.finditer(rf"{pattern}\s*$", self.text()[self.start:], re.M)]

    def wait(self, pattern, count=1, limit=None):
        end = time.monotonic() + (limit or self.limit)
        while time.monotonic() < end and self.proc.poll() is None:
            found = self.lines(pattern)
            if len(found) >= count:
                return found[-1]
            time.sleep(0.25)
        raise TimeoutError(f"never saw {pattern} in the guest's output")

    def rect(self, pattern, count=1):
        return [int(v) for v in self.wait(pattern, count).split()[-4:]]

    def drain(self):
        """Drop any pre-boot UART noise sitting on the second serial port before the guest starts listening."""
        self.port.settimeout(0.0)
        try:
            while self.port.recv(65536):
                pass
        except BlockingIOError:
            pass
        finally:
            self.port.settimeout(self.limit)
        self._buf = b""

    def ask(self, *command, limit=180):
        self.port.settimeout(limit)
        self.port.sendall(json.dumps(command).encode() + b"\n")
        while True:
            while b"\n" not in self._buf:
                more = self.port.recv(65536)
                if not more:
                    raise OSError("the guest closed the control port")
                self._buf += more
            line, _, self._buf = self._buf.partition(b"\n")
            line = line.replace(b"\x00", b"").strip()
            if not line:
                continue
            brace = line.find(b"{")
            if brace < 0:
                continue
            try:
                answer = json.loads(line[brace:])
            except ValueError:
                continue
            if not isinstance(answer, dict) or ("answer" not in answer and "error" not in answer):
                continue
            if "error" in answer:
                raise OSError(f"{command[0]}: {answer['error']}")
            return answer["answer"]

    def open_start(self):
        n = len(self.lines(OPEN))
        self.qmp("send-key", keys=[{"type": "qcode", "data": "meta_l"}])
        return self.rect(OPEN, n + 1)

    def picture(self, path, limit=15):
        """Taken once two in a row are the same, or after `limit` seconds: a blinking text cursor can prevent that."""
        last, end = None, time.monotonic() + limit
        while True:
            time.sleep(0.5)
            self.qmp("screendump", filename=str(path))
            now = path.read_bytes()
            if now == last or time.monotonic() > end:
                return now
            last = now


def drive(guest, out, facts, seconds):
    guest.wait("SHELL-LIVE-GUEST: waiting")
    guest.drain()
    try:
        steps(guest, out, facts, seconds)
    finally:
        guest.port.sendall(b'["done"]\n')       # also after a problem: the self-test waits for this


def steps(guest, out, facts, seconds):

    def one(name, first, then):
        bar = guest.rect(READY)
        guest.wait(f"WCOS-SHELL-THEME {first}")
        rects, seen = {"taskbar": bar, "start": guest.open_start()}, {first: 1}
        for picture, theme in then:
            if picture != then[0][0]:
                guest.ask("theme", theme)
                seen[theme] = seen.get(theme, 0) + 1
                guest.wait(f"WCOS-SHELL-THEME {theme}", seen[theme], limit=60)
            guest.picture(out / f"{picture}.ppm")
        facts["themes"]["sessions"][name] = {"rects": rects, "counts": {
            "the shell was started": len(guest.lines(STARTED)),
            "the taskbar said it was ready": len(guest.lines(READY)),
            "Start said it was open": len(guest.lines(OPEN))}}
        return rects

    try:
        rects = one("live", themes.THEMES[0], tuple(zip(themes.LIVE, (*themes.THEMES, themes.THEMES[0]))))
        for theme in themes.THEMES[1:]:
            guest.new_session()
            guest.ask("restart", theme)
            rects = one(f"fresh-{theme}", theme, ((f"fresh-{theme}", theme),))
    except (OSError, RuntimeError, ValueError) as e:
        facts["themes"]["problems"].append(str(e) or repr(e))
        return
    try:                                        # Start is still open
        x, y, w, h = rects["start"]
        before = guest.picture(out / "scroll-before.ppm")
        guest.ask("stroke", x + w // 2, y + h * 2 // 3, *shot.read_ppm(before)[:2])
        after = guest.picture(out / "scroll-after.ppm")
        moved = themes.differing(shot.read_ppm(before), shot.read_ppm(after), (x, y, w, h))
        facts["scroll"].update(guest.ask("measure", seconds, limit=seconds + 300), moved=moved)
        if len(guest.lines(STARTED)) != 1:
            facts["scroll"]["problems"].append("the shell restarted during the run")
    except (OSError, RuntimeError, ValueError) as e:
        facts["scroll"]["problems"].append(str(e) or repr(e))


def boot(image, out, limit, seconds, reference):
    accel, display = os.environ.get("QEMU_ACCEL", "tcg"), os.environ.get("WCOS_TEST_DISPLAY", DISPLAY)
    version = subprocess.run(["qemu-system-x86_64", "--version"], capture_output=True, text=True).stdout.splitlines()[0]
    facts = {"reference": reference, "accel": accel, "qemu_display": display, "qemu": version,
             "host_kernel": platform.release(), "themes": {"problems": [], "sessions": {}}, "scroll": {"problems": []}}
    serial = out / "serial.log"
    with tempfile.TemporaryDirectory(prefix="wcos-live-") as tmp, open(out / "qemu.out", "w") as err:
        tmp = pathlib.Path(tmp)
        payload(tmp / "payload")
        extra = f"{display} -device virtio-keyboard-pci -device virtio-tablet-pci " \
                f"-qmp unix:{tmp}/qmp,server=on,wait=off -serial unix:{tmp}/port,server=on,wait=off"
        env = dict(os.environ, QEMU_ACCEL=accel, QEMU_LOG=str(serial), QEMU_TIMEOUT=str(4 * limit),
                   WCOS_EXTRA_UNITS=str(tmp / "payload"),
                   QEMU_EXTRA=f"{os.environ.get('QEMU_EXTRA', '')} {extra}".strip())
        proc = subprocess.Popen([str(shot.UEFI), str(image)], env=env, stdout=err, stderr=subprocess.STDOUT)
        qmp = port = None
        try:
            port = shot.connect(tmp / "port", proc)
            qmp = shot.Qmp(tmp / "qmp")
            drive(Guest(qmp, port, serial, proc, limit), out, facts, seconds)
            proc.wait(limit)                    # the image's self-test runs last and turns the guest off
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
            facts["themes"]["problems"].append(str(e) or repr(e))
        finally:
            if proc.poll() is None:
                try:
                    qmp("quit") if qmp else proc.terminate()
                except (OSError, RuntimeError, ValueError):
                    proc.terminate()
            for s in (qmp, port):
                if s:
                    s.close()
            try:
                proc.wait(30)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
    (out / "facts.json").write_text(json.dumps(facts, indent=1))


def not_reference(facts):
    if not facts.get("reference"):
        return ["this isn't the reference machine"]
    reasons = []
    if facts.get("accel") != "kvm" or facts["scroll"].get("virtual") != "kvm":
        reasons.append(f"no hardware virtualisation (QEMU {facts.get('accel')}, guest {facts['scroll'].get('virtual')})")
    if not facts["scroll"].get("screens"):
        reasons.append("the guest has no connected screen")
    return reasons


def graphics(facts):
    """"software" unless both the desktop and the shell are drawn on virtual 3D hardware."""
    r = facts["scroll"].get("renderer", {})
    if "+virgl" in r.get("virtio_gpu", "") and r.get("labwc") != "pixman" and r.get("wcos-shell") != "cairo":
        return "hardware"
    return "software"


def verdict(out):
    facts = json.loads((out / "facts.json").read_text()) if (out / "facts.json").is_file() else {}
    log = (out / "serial.log").read_text(errors="replace").replace("\r", "") if (out / "serial.log").is_file() else ""
    pictures = {p.stem: p.read_bytes() for p in out.glob("*.ppm") if p.stem in (*themes.LIVE, *themes.FRESH)}
    bad = themes.judge(facts.get("themes", {}), pictures)
    if not re.search(r"WCOS-SYSTEMD-OK\s*$", log, re.M) or "WCOS-SYSTEMD-FAIL" in log or "failed-units=[]" not in log:
        bad.append("the image's own self-test didn't pass")
    for p in bad:
        print(f"  problem: {p}")
    print(f"SHELL-LIVE-THEMES: {'FAIL' if bad else 'PASS'}")

    slow, reasons = scroll.judge(facts.get("scroll", {}), lambda _: not_reference(facts))
    if "numbers" in facts.get("scroll", {}):
        print("  measured: " + ", ".join(f"{k} {v}" for k, v in facts["scroll"]["numbers"].items()))
        print(f"  on: QEMU {facts['accel']}, {facts['qemu_display']}, {graphics(facts)} graphics")
    for p in slow:
        print(f"  problem: {p}")
    if reasons and not slow:
        print(f"SHELL-LIVE-SCROLL: RECORDED, not proof of 60 fps: {'; '.join(reasons)}")
    else:
        print(f"SHELL-LIVE-SCROLL: {'FAIL' if slow else 'PASS'}")
    # Asked for a verdict on the reference machine and couldn't give one: that must not look like a pass.
    return 1 if bad or slow or (facts.get("reference") and reasons) else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="Phase 3 exits 3 and 4 on the desktop image.")
    ap.add_argument("--image", type=pathlib.Path, default=os.environ.get("WCOS_DESKTOP_IMAGE"))
    ap.add_argument("--reference", action="store_true", help="this is the 60 fps reference machine; needs QEMU_ACCEL=kvm")
    ap.add_argument("--seconds", type=int, default=12)
    ap.add_argument("--timeout", type=int, default=600)
    ap.add_argument("--verdict-only", type=pathlib.Path, metavar="DIR")
    args = ap.parse_args(argv)
    if args.verdict_only:
        return verdict(args.verdict_only)
    if not args.image:
        print("SKIP: no desktop image was given, so Phase 3 exits 3 and 4 are not shown")
        return 77
    problem = None
    if not args.image.is_file() or not shutil.which("qemu-system-x86_64"):
        problem = f"{args.image} or qemu-system-x86_64 not found"
    elif args.reference and (os.environ.get("QEMU_ACCEL") != "kvm" or not os.access("/dev/kvm", os.R_OK | os.W_OK)):
        problem = "--reference needs QEMU_ACCEL=kvm and /dev/kvm"
    if problem:
        print(f"  problem: {problem}\nSHELL-LIVE: FAIL")
        return 1
    out = shot.ROOT / "testing/results/shell-live" / f"{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}"
    out.mkdir(parents=True)
    boot(args.image.resolve(), out, args.timeout, args.seconds, args.reference)
    for ppm in out.glob("*.ppm"):
        try:
            ppm.with_suffix(".png").write_bytes(shot.png(*shot.read_ppm(ppm.read_bytes())))
        except ValueError:
            pass  # judged below
    print(f"SHELL-LIVE: pictures and logs in {out.relative_to(shot.ROOT)}")
    return verdict(out)


if __name__ == "__main__":
    sys.exit(main())
