#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Boot the desktop image and open Notepad++ on it through the restricted Wayland socket (DN-0003).

    QEMU_ACCEL=kvm python3 compat/apps/desktop/npp_desktop_test.py --image IMAGE
    python3 compat/apps/desktop/npp_desktop_test.py --verdict-only DIR

guest_npp.py makes the checks inside the guest. This side adds the pinned Notepad++ on a test disk, takes a picture from
outside the guest before and after the window opens, and fails if the window can't be seen. Not part of smoke: it needs
the desktop image and a QEMU slot. Exit 0 pass, 1 fail, 77 no image given.
"""
import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[3]
HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(ROOT / "testing/smoke")]
import desktop_screenshot as shot  # noqa: E402
import guest_npp as guest  # noqa: E402

NPP_ID = "notepadpp-x64-8.9.9.1"
APPDIR = ROOT / "kernel/boot/work/app-cache/appdirs/notepadpp-x64"
WINTEXT = ROOT / "kernel/boot/work/apps/wcos-wintext.exe"
CHECK = re.compile(r"NPP-GUEST: CHECK (\S+) (PASS|FAIL) - (.*)")
DRAWN = re.compile(r"WCOS-SHELL-(READY \d+ \d+ \d+ \d+|PLACEHOLDER-READY \d+ \d+)\s*$", re.M)
MIN_CHANGED = 0.05      # share of the screen that must change when the window opens
MIN_COLOURS = 16        # in the changed part: a toolbar with icons has far more than a blank window


def judge_pictures(before, after):
    missing = [f"no picture {n} the window opened" for n, p in (("before", before), ("after", after)) if p is None]
    if missing:
        return missing
    try:
        (w, h, a), (w2, h2, b) = shot.read_ppm(before), shot.read_ppm(after)
    except ValueError as e:
        return [str(e)]
    if (w, h) != (w2, h2):
        return [f"the screen size changed from {w}x{h} to {w2}x{h2}"]
    new = [q for p, q in zip(zip(a[::3], a[1::3], a[2::3]), zip(b[::3], b[1::3], b[2::3])) if p != q]
    problems = []
    if len(new) < MIN_CHANGED * w * h:
        problems.append(f"only {len(new) / (w * h):.1%} of the screen changed when the window opened")
    if len(set(new)) < MIN_COLOURS:
        problems.append(f"what appeared on the screen is nearly blank: {len(set(new))} colours")
    return problems


def judge_log(log):
    log, seen, problems = log.replace("\r", ""), {}, []
    for name, result, detail in CHECK.findall(log):
        seen.setdefault(name, []).append((result, detail))
    for name in guest.CHECKS:
        got = seen.pop(name, [])
        if len(got) != 1:
            problems.append(f"{name}: {'did not run' if not got else 'ran more than once'}")
        elif got[0][0] != "PASS":
            problems.append(f"{name}: {got[0][1]}")
    problems += [f"unknown check: {name}" for name in seen]
    if not re.search(r"WCOS-SYSTEMD-OK\s*$", log, re.M) or "WCOS-SYSTEMD-FAIL" in log:
        problems.append("the image's own self-test didn't pass")
    return problems


def verdict(out):
    def load(name):
        return (out / name).read_bytes() if (out / name).is_file() else None
    log = (out / "serial.log").read_text(errors="replace") if (out / "serial.log").is_file() else ""
    problems = judge_log(log) + judge_pictures(load("before.ppm"), load("after.ppm"))
    for p in problems:
        print(f"  problem: {p}")
    print(f"NPP-DESKTOP: {'FAIL' if problems else 'PASS'}")
    return 1 if problems else 0


def payload(root, appdir=APPDIR, wintext=WINTEXT):
    """The test disk. The image itself has no Notepad++."""
    corpus = tomllib.loads((ROOT / "compat/apps/corpus.toml").read_text())
    pin = next(b for b in corpus["bundle"] if b["id"] == NPP_ID)["exe_sha256"]
    app = root / pathlib.Path(guest.EXE).parent.relative_to("/")
    test = root / guest.HERE.relative_to("/")
    test.mkdir(parents=True)
    shutil.copytree(appdir, app)
    shutil.copyfile(wintext, test / wintext.name)
    (test / "npp-hello.txt").write_bytes(guest.TEXT.encode())
    (test / "expected.json").write_text(json.dumps(
        {guest.EXE: pin, guest.WINTEXT: hashlib.sha256(wintext.read_bytes()).hexdigest()}))
    for src, dst in (("guest_npp.py", "usr/local/sbin/wcos-npp"),
                     ("wcos-npp-check.service", "etc/systemd/system/wcos-npp-check.service")):
        (root / dst).parent.mkdir(parents=True)
        shutil.copyfile(HERE / src, root / dst)
    for p in [root, *root.rglob("*")]:
        p.chmod(0o755 if p.is_dir() or p.suffix == ".exe" or p.name == "wcos-npp" else 0o644)


def tell(port, word, serial, proc, deadline):
    """Send the word until the guest says it has it. The guest may not be listening yet."""
    def heard(log):
        if f"NPP-GUEST: got {word}" in log:
            return True
        if f"NPP-GUEST: waiting for {word}" in log:
            port.sendall(word.encode() + b"\n")
        return False
    return shot.wait_until(heard, serial, proc, deadline)


def drive(qmp, port, serial, proc, out, limit):
    def end():
        return time.monotonic() + limit
    if shot.wait_until(DRAWN.search, serial, proc, end()):
        time.sleep(3)
        qmp("screendump", filename=str(out / "before.ppm"))
    if not tell(port, "begin", serial, proc, end()):
        return
    if shot.wait_until(lambda log: "NPP-GUEST: waiting for close" in log, serial, proc, time.monotonic() + 2 * limit):
        before = (out / "before.ppm").read_bytes() if (out / "before.ppm").is_file() else None
        shot.shoot(qmp, out / "after.ppm", lambda p: not judge_pictures(before, p), tries=20, pause=1)
        tell(port, "close", serial, proc, end())
    shot.wait_until(lambda log: re.search(r"WCOS-SYSTEMD-(OK|FAIL)", log), serial, proc, end())


def boot(image, out, limit):
    serial = out / "serial.log"
    with tempfile.TemporaryDirectory(prefix="wcos-npp-") as tmp, open(out / "qemu.out", "w") as err:
        tmp = pathlib.Path(tmp)
        payload(tmp / "payload")
        extra = "-vga none -device virtio-gpu-pci -device virtio-keyboard-pci -device virtio-tablet-pci " \
                f"-qmp unix:{tmp}/qmp,server=on,wait=off -serial unix:{tmp}/go,server=on,wait=off"
        env = dict(os.environ, QEMU_LOG=str(serial), QEMU_TIMEOUT=str(7 * limit),
                   WCOS_EXTRA_UNITS=str(tmp / "payload"),
                   QEMU_EXTRA=f"{os.environ.get('QEMU_EXTRA', '')} {extra}".strip())
        proc = subprocess.Popen([str(shot.UEFI), str(image)], env=env, stdout=err, stderr=subprocess.STDOUT)
        port = qmp = None
        try:
            port = shot.connect(tmp / "go", proc)
            qmp = shot.Qmp(tmp / "qmp")
            drive(qmp, port, serial, proc, out, limit)
            proc.wait(120)                  # the self-test turns the guest off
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


def main(argv=None):
    ap = argparse.ArgumentParser(description="Notepad++ on the desktop image, through the restricted socket.")
    ap.add_argument("--image", type=pathlib.Path, default=os.environ.get("WCOS_DESKTOP_IMAGE"))
    ap.add_argument("--timeout", type=int, default=900, help="seconds allowed for each stage (default 900)")
    ap.add_argument("--verdict-only", type=pathlib.Path, metavar="DIR")
    args = ap.parse_args(argv)
    if args.verdict_only:
        return verdict(args.verdict_only)
    if not args.image:
        print("SKIP: no desktop image was given, so nothing is shown about Notepad++ on the desktop")
        return 77
    need = [args.image, APPDIR / "notepad++.exe", WINTEXT]
    missing = [str(p) for p in need if not p.is_file()]
    if missing or not shutil.which("qemu-system-x86_64"):
        print(f"  problem: missing {', '.join(missing) or 'qemu-system-x86_64'}\nNPP-DESKTOP: FAIL")
        return 1
    out = ROOT / "testing/results/npp-desktop" / f"{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}"
    out.mkdir(parents=True)
    boot(args.image.resolve(), out, args.timeout)
    for ppm in out.glob("*.ppm"):
        try:
            ppm.with_suffix(".png").write_bytes(shot.png(*shot.read_ppm(ppm.read_bytes())))
        except ValueError:
            pass                            # the verdict reports it
    print(f"NPP-DESKTOP: pictures and logs in {out.relative_to(ROOT)}")
    return verdict(out)


if __name__ == "__main__":
    sys.exit(main())
