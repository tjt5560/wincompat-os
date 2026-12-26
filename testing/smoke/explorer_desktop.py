#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Live guest desktop smoke test for Files (wcos-explorer): pinned taskbar button + Win+E.

    python3 testing/smoke/explorer_desktop.py --image IMAGE [--timeout 180]
    python3 testing/smoke/explorer_desktop.py --verdict-only DIR

Works a real keyboard and mouse from outside the guest over QMP:
  1. Boots the desktop image and captures `desktop.ppm` once the taskbar is drawn.
  2. Clicks the pinned `Files` taskbar button -> verifies a non-blank window + taskbar button
     appear (`pinned_open.ppm`), then closes it with Alt+F4 (`pinned_closed.ppm`).
  3. Presses Win+E (`meta_l` + `e`) -> verifies a non-blank window + taskbar button appear
     (`shortcut_open.ppm`), then closes it with Alt+F4 (`shortcut_closed.ppm`).
  4. Shuts down cleanly and checks `WCOS-SYSTEMD-OK` with zero `wcos-explorer` crashes.

Exit 0 pass, 1 fail, 77 no image.
"""
import argparse
import os
import pathlib
import re
import stat
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import desktop_screenshot as shot  # noqa: E402
import desktop_window as dw  # noqa: E402

STEPS = ("desktop", "pinned_open", "pinned_closed", "shortcut_open", "shortcut_closed")
PINNED_FILES_RE = re.compile(r"WCOS-SHELL-PINNED-FILES (\d+) (\d+) (\d+) (\d+)\s*$", re.M)
CRASH_PATTERNS = ("wcos-explorer.*core-dump", "wcos-explorer.*SIGSEGV", "wcos-explorer.*panicked")



_FORBIDDEN_SYS_PREFIXES = ("/dev", "/proc", "/sys")


def _scrub_pii(text: str) -> str:
    return shot._scrub_pii(text)


def _assert_writable_dir(path, label: str = "directory") -> pathlib.Path:
    return shot._assert_writable_dir(path, label=label)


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


def pinned_files_point(desktop, bar, log=""):
    """Locate the click point (x, y) for the pinned Files button on the taskbar.

    Prefers an explicit `WCOS-SHELL-PINNED-FILES X Y W H` log line when emitted by the shell;
    otherwise finds the second bright/text cluster on the left side of the taskbar (right after Start).
    """
    m = PINNED_FILES_RE.findall(log.replace("\r", ""))
    if m:
        rect = [int(v) for v in m[-1]]
        return dw.middle(rect)
    bx, by, bw, bh = bar
    # Background colour is the median/common colour near the middle of the taskbar.
    mid_y = by + bh // 2
    bg = desktop.row(mid_y, bx + bw // 2, bx + bw // 2 + 1)[0]
    # Scan the left third of the taskbar for columns that differ from bg.
    scan_end = bx + min(bw // 3, 360)
    active_cols = []
    for x in range(bx, scan_end):
        diff = sum(
            1 for y in range(by + 4, by + bh - 4)
            if any(abs(a - b) > 12 for a, b in zip(desktop.row(y, x, x + 1)[0], bg))
        )
        if diff >= 3:
            active_cols.append(x)
    # Group active columns into button clusters separated by >= 10 px.
    clusters = []
    for x in active_cols:
        if clusters and x - clusters[-1][1] <= 10:
            clusters[-1][1] = x
        else:
            clusters.append([x, x])
    # Cluster 0 is Start; cluster 1 is pinned Files.
    if len(clusters) >= 2:
        c = clusters[1]
        return (c[0] + c[1]) // 2, mid_y
    # Fallback coordinate matching Aurora 1280x800 taskbar layout (Start ~12..72, Files ~86..126).
    return bx + 106, mid_y


def judge_step(step, pics, bar):
    """Judge one screenshot step against `desktop`."""
    if step == "desktop":
        return []
    if step in ("pinned_open", "shortcut_open"):
        _win, _btn, probs = dw.find_window(pics["desktop"], pics[step], bar)
        return [p.replace("open:", f"{step}:", 1) for p in probs]
    if step in ("pinned_closed", "shortcut_closed"):
        return dw.out_of_sight(pics["desktop"], pics[step], bar, step)
    return [f"unknown step: {step}"]


def judge(log, raw_pics):
    """Judge a completed live Files desktop run. Returns a list of problems."""
    log = log.replace("\r", "")
    problems = []
    rects = shot.rects(log)
    bar = rects.get("taskbar")
    if not bar:
        problems.append("no WCOS-SHELL-READY taskbar rect in serial log")

    pics = {}
    for step in STEPS:
        data = raw_pics.get(step)
        if not data:
            problems.append(f"missing screenshot: {step}.ppm")
            continue
        try:
            pics[step] = dw.Picture(data)
        except ValueError as e:
            problems.append(f"{step}.ppm invalid: {e}")

    if bar and "desktop" in pics:
        for step in STEPS[1:]:
            if step in pics:
                problems.extend(judge_step(step, pics, bar))

    if not re.search(r"WCOS-SYSTEMD-OK\s*$", log, re.M) or "WCOS-SYSTEMD-FAIL" in log:
        problems.append("the image's own self-test did not pass")
    for pat in CRASH_PATTERNS:
        if re.search(pat, log, re.I):
            problems.append(f"wcos-explorer crash marker in serial log ({pat})")
    return problems


def verdict(out):
    out = _assert_safe_path(out, label="verdict dir")
    if not out.is_dir():
        raise ValueError(f"verdict dir: not a directory ({_scrub_pii(str(out))})")
    vst = os.lstat(out)
    if (stat.S_IMODE(vst.st_mode) & 0o555) == 0 or not os.access(out, os.R_OK | os.X_OK):
        raise PermissionError(f"verdict dir: unreadable directory ({_scrub_pii(str(out))})")
    log_bytes = _read_regular_bytes_strict(out / "serial.log", shot.MAX_LOG_BYTES, label="serial.log")
    log = log_bytes.decode("utf-8", errors="replace") if log_bytes is not None else ""
    raw = {}
    for s in STEPS:
        data = _read_regular_bytes_strict(out / f"{s}.ppm", shot.MAX_PPM_BYTES, label=f"{s}.ppm")
        if data is not None:
            raw[s] = data
    problems = judge(log, raw)
    for p in problems:
        print(f"  problem: {p}")
    print(f"EXPLORER-DESKTOP: {'FAIL' if problems else 'PASS'}")
    return 1 if problems else 0


def send_chord(qmp, keys, pause=0.3):
    qmp("send-key", keys=[{"type": "qcode", "data": k} for k in keys])
    time.sleep(pause)


def drive_guest(qmp, serial, proc, out, end, pause=0.3):
    """Click pinned Files -> Alt+F4 -> press Win+E -> Alt+F4, saving screenshots at each step."""
    if not shot.wait_for("taskbar", serial, proc, end()):
        return
    bar = shot.rects(serial.read_text(errors="replace"))["taskbar"]
    pics = {}

    def take(step, tries=20):
        def good(data):
            try:
                pics[step] = dw.Picture(data)
                return step == "desktop" or not judge_step(step, pics, bar)
            except ValueError:
                return False
        return shot.shoot(qmp, out / f"{step}.ppm", good, tries=tries, pause=pause * 3)

    shot.shoot(qmp, out / "desktop.ppm", lambda p: shot.drawn(p, bar), pause=pause * 3)
    size = dw.Picture((out / "desktop.ppm").read_bytes())
    mouse = dw.Mouse(qmp, size.w, size.h, pause)
    mouse.park(bar)
    take("desktop")

    # 1. Click pinned Files taskbar button.
    fx, fy = pinned_files_point(pics["desktop"], bar, serial.read_text(errors="replace"))
    mouse.click(fx, fy)
    mouse.park(bar)
    if take("pinned_open"):
        send_chord(qmp, ("alt", "f4"), pause)
        take("pinned_closed")

    # 2. Launch Files via Win+E.
    send_chord(qmp, ("meta_l", "e"), pause)
    if take("shortcut_open"):
        send_chord(qmp, ("alt", "f4"), pause)
        take("shortcut_closed")


def boot(image, out, limit):
    """Boot the desktop image, run drive_guest, run guest checks, then stop cleanly."""
    serial = out / "serial.log"
    with tempfile.TemporaryDirectory(prefix="wcos-exp-") as tmp, open(out / "qemu.out", "w") as err:
        tmp = pathlib.Path(tmp)
        sock, go = tmp / "qmp", tmp / "go"
        shot.payload(tmp / "payload")
        extra = (
            "-vga none -device virtio-gpu-pci -device virtio-keyboard-pci -device virtio-tablet-pci "
            f"-qmp unix:{sock},server=on,wait=off -serial unix:{go},server=on,wait=off"
        )
        env = dict(
            os.environ,
            QEMU_LOG=str(serial),
            QEMU_TIMEOUT=str(2 * limit + 120),
            WCOS_EXTRA_UNITS=str(tmp / "payload"),
            QEMU_EXTRA=f"{os.environ.get('QEMU_EXTRA', '')} {extra}".strip(),
        )
        proc = subprocess.Popen([str(shot.UEFI), str(image)], env=env, stdout=err, stderr=subprocess.STDOUT)
        qmp = port = None
        start = time.monotonic()
        end = lambda: start + limit
        try:
            port = shot.connect(go, proc)
            qmp = shot.Qmp(sock)
            try:
                drive_guest(qmp, serial, proc, out, end)
            except (OSError, RuntimeError, ValueError) as e:
                print(f"  problem: {e}")
            shot.guest_checks(port, serial, proc, end())
        except (OSError, RuntimeError, ValueError) as e:
            print(f"  problem: {e}")
        finally:
            try:
                proc.wait(60 if qmp and "WCOS-SYSTEMD-" in serial.read_text(errors="replace") else 0)
            except (OSError, subprocess.TimeoutExpired):
                try:
                    qmp("quit") if qmp else proc.terminate()
                except (OSError, RuntimeError, ValueError):
                    proc.terminate()
            for s in (qmp, port):
                if s:
                    try:
                        s.close()
                    except OSError:
                        pass
            try:
                proc.wait(30)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(10)
    for step in STEPS:
        ppm = out / f"{step}.ppm"
        try:
            raw_ppm = shot._read_regular_bytes(ppm, shot.MAX_PPM_BYTES, label=ppm.name)
            if raw_ppm is not None:
                shot._write_bytes_atomic_0600(out / f"{step}.png", shot.png(*shot.read_ppm(raw_ppm)), label=f"{step}.png")
        except ValueError:
            pass


def main(argv=None):
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Live Files (wcos-explorer) guest desktop smoke test.")
    ap.add_argument("--image", type=str, default=os.environ.get("WCOS_DESKTOP_IMAGE"))
    ap.add_argument("--timeout", type=int, default=180)
    ap.add_argument("--verdict-only", type=str, metavar="DIR")
    args = ap.parse_args(argv)
    try:
        if args.timeout < 1 or args.timeout > shot.MAX_TIMEOUT_SEC:
            raise ValueError(f"--timeout must be between 1 and {shot.MAX_TIMEOUT_SEC}")
        if args.verdict_only is not None:
            return verdict(args.verdict_only)
        if args.image is None:
            print("SKIP: no desktop image given (set --image or WCOS_DESKTOP_IMAGE)")
            return 77
        img = _assert_safe_path(args.image, label="image")
        if not img.exists():
            raise ValueError(f"image: file not found ({_scrub_pii(str(img))})")
        ist = os.lstat(img)
        if not stat.S_ISREG(ist.st_mode):
            raise ValueError(f"image: expected a regular file ({_scrub_pii(str(img))})")
        if (stat.S_IMODE(ist.st_mode) & 0o444) == 0:
            raise PermissionError(f"image: file has no read permission bits ({_scrub_pii(str(img))})")
        out = pathlib.Path("testing/results/explorer-desktop") / time.strftime(f"%Y%m%d-%H%M%S-{os.getpid()}")
        _assert_writable_dir(out, label="results directory")
        out.mkdir(parents=True, exist_ok=True, mode=0o700)
        boot(img, out, args.timeout)
        print(f"EXPLORER-DESKTOP: pictures and logs in {out}")
        return verdict(out)
    except (ValueError, OSError) as exc:
        print(f"explorer_desktop: {_scrub_pii(str(exc))}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
