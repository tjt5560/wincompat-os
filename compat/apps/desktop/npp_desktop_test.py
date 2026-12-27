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
import stat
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
_FORBIDDEN_SYS_PREFIXES = ("/dev", "/proc", "/sys")
_MAX_TOML_BYTES = 4 * 1024 * 1024
_MAX_ARTIFACT_BYTES = 32 * 1024 * 1024


def _assert_safe_path(path, label="path"):
    raw = os.fspath(path)
    if not raw or not raw.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ValueError(f"{label}: empty, whitespace-only, or control-character path")
    p = pathlib.Path(raw)
    if ".." in p.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"{label}: refusing parent traversal {_scrub_user_paths(path)}")
    for cand in (raw, re.sub(r"/+", "/", raw), os.path.abspath(raw), str(p.resolve(strict=False))):
        for pref in _FORBIDDEN_SYS_PREFIXES:
            if cand == pref or cand.startswith(pref + "/"):
                raise ValueError(f"{label}: refusing system path {_scrub_user_paths(path)}")
    cur = pathlib.Path(os.path.abspath(raw))
    for anc in cur.parents:
        if anc == pathlib.Path(anc.anchor):
            break
        try:
            anc_st = os.lstat(str(anc))
            if stat.S_ISLNK(anc_st.st_mode):
                raise ValueError(f"{label}: refusing symlinked ancestor {_scrub_user_paths(anc)}")
            if not stat.S_ISDIR(anc_st.st_mode):
                raise ValueError(f"{label}: refusing non-directory ancestor {_scrub_user_paths(anc)}")
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"{label}: refusing non-directory ancestor {_scrub_user_paths(anc)}") from exc
    try:
        st = os.lstat(raw)
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"{label}: refusing symlink {_scrub_user_paths(path)}")
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            raise ValueError(f"{label}: refusing special file {_scrub_user_paths(path)}")
    except FileNotFoundError:
        pass
    except NotADirectoryError as exc:
        raise ValueError(f"{label}: refusing non-directory ancestor {_scrub_user_paths(path)}") from exc
    return p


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

def _scrub_user_paths_raw(text):
    return _USER_PATH_RE.sub("/<user-dir>", str(text))


def _scrub_user_paths(text):
    return _scrub_user_paths_raw(_scrub_pct_tokens(str(text), _scrub_user_paths_raw))

_scrub_user_path = _scrub_user_paths


def _ensure_dir_writable(d, label="output"):
    probe = pathlib.Path(os.path.abspath(str(d)))
    while not os.path.lexists(str(probe)) and probe != probe.parent:
        probe = probe.parent
    try:
        st = os.lstat(str(probe))
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"{label}: parent is not a safe directory")
    fl = None
    try:
        fl = getattr(os.statvfs(str(probe)), "f_flag", None)
    except OSError:
        fl = None
    if isinstance(fl, int) and (fl & getattr(os, "ST_RDONLY", 1)):
        raise PermissionError(f"{label}: read-only filesystem")
    if (st.st_mode & 0o222) == 0 or not os.access(str(probe), os.W_OK | os.X_OK):
        raise PermissionError(f"{label}: read-only directory")


def _best_effort_fchmod(fd, mode):
    try:
        os.fchmod(fd, mode)
    except OSError as exc:
        if exc.errno not in (1, 22, 38, 95):  # EPERM, EINVAL, ENOSYS, EOPNOTSUPP/ENOTSUP (FAT32/exFAT)
            raise


def _safe_chmod(path, mode):
    try:
        os.chmod(path, mode)
    except OSError as exc:
        if exc.errno not in (1, 22, 38, 95):  # EPERM, EINVAL, ENOSYS, EOPNOTSUPP/ENOTSUP (FAT32/exFAT)
            raise


def _read_regular_bytes(path, label, max_bytes=_MAX_ARTIFACT_BYTES):
    p = _assert_safe_path(path, label)
    pre_st = os.lstat(str(p))
    if stat.S_ISLNK(pre_st.st_mode) or not stat.S_ISREG(pre_st.st_mode):
        raise ValueError(f"{label}: refusing non-regular file {_scrub_user_paths(path)}")
    if (pre_st.st_mode & 0o444) == 0:
        raise PermissionError(f"{label}: file is unreadable")
    fd = os.open(str(p), os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | os.O_CLOEXEC | getattr(os, "O_NOCTTY", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label}: refusing non-regular file {_scrub_user_paths(path)}")
        if (st.st_mode & 0o444) == 0:
            raise PermissionError(f"{label}: file is unreadable")
        if st.st_size > max_bytes:
            raise ValueError(f"{label}: exceeds {max_bytes} byte limit")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"{label}: exceeds {max_bytes} byte limit")
            chunks.append(chunk)
    finally:
        os.close(fd)
    return b"".join(chunks)


def _atomic_write_bytes(path, data, mode=0o600):
    p = _assert_safe_path(path, "output")
    if p.exists() and p.is_dir():
        raise ValueError(f"output: path is a directory {_scrub_user_paths(path)}")
    _ensure_dir_writable(p.parent, "output")
    p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    _ensure_dir_writable(p.parent, "output")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{p.name}.", suffix=".tmp", dir=str(p.parent))
    try:
        _best_effort_fchmod(fd, mode)
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, str(p))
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
    out = _assert_safe_path(out, "verdict_dir")
    if not os.path.lexists(str(out)):
        raise ValueError(f"verdict_dir: directory not found {_scrub_user_paths(out)}")
    st_out = os.lstat(str(out))
    if not stat.S_ISDIR(st_out.st_mode):
        raise ValueError(f"verdict_dir: not a directory {_scrub_user_paths(out)}")
    if (st_out.st_mode & 0o444) == 0 or not os.access(str(out), os.R_OK | os.X_OK):
        raise PermissionError(f"verdict_dir: directory is unreadable {_scrub_user_paths(out)}")

    def load(name):
        p = out / name
        if not os.path.lexists(str(p)):
            return None
        return _read_regular_bytes(p, name, max_bytes=_MAX_ARTIFACT_BYTES)

    serial_p = out / "serial.log"
    log = (
        _read_regular_bytes(serial_p, "serial.log", max_bytes=_MAX_ARTIFACT_BYTES).decode("utf-8", errors="replace")
        if os.path.lexists(str(serial_p))
        else ""
    )
    problems = judge_log(log) + judge_pictures(load("before.ppm"), load("after.ppm"))
    for p in problems:
        print(f"  problem: {p}")
    print(f"NPP-DESKTOP: {'FAIL' if problems else 'PASS'}")
    return 1 if problems else 0


def payload(root, appdir=APPDIR, wintext=WINTEXT):
    """The test disk. The image itself has no Notepad++."""
    root = _assert_safe_path(root, "payload_root")
    appdir = _assert_safe_path(appdir, "appdir")
    wintext = _assert_safe_path(wintext, "wintext")
    corpus = tomllib.loads(_read_regular_bytes(ROOT / "compat/apps/corpus.toml", "corpus.toml", max_bytes=_MAX_TOML_BYTES).decode("utf-8"))
    pin = next(b for b in corpus["bundle"] if b["id"] == NPP_ID)["exe_sha256"]
    app = root / pathlib.Path(guest.EXE).parent.relative_to("/")
    test = root / guest.HERE.relative_to("/")
    test.mkdir(parents=True)
    shutil.copytree(appdir, app, symlinks=False)
    wintext_bytes = _read_regular_bytes(wintext, "wintext", max_bytes=_MAX_ARTIFACT_BYTES)
    _atomic_write_bytes(test / wintext.name, wintext_bytes, mode=0o755)
    _atomic_write_bytes(test / "npp-hello.txt", guest.TEXT.encode(), mode=0o644)
    _atomic_write_bytes(
        test / "expected.json",
        json.dumps({guest.EXE: pin, guest.WINTEXT: hashlib.sha256(wintext_bytes).hexdigest()}, allow_nan=False).encode("utf-8"),
        mode=0o644,
    )
    for src, dst in (("guest_npp.py", "usr/local/sbin/wcos-npp"),
                     ("wcos-npp-check.service", "etc/systemd/system/wcos-npp-check.service")):
        (root / dst).parent.mkdir(parents=True)
        shutil.copyfile(HERE / src, root / dst)
    for p in [root, *root.rglob("*")]:
        _safe_chmod(p, 0o755 if p.is_dir() or p.suffix == ".exe" or p.name == "wcos-npp" else 0o644)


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
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Notepad++ on the desktop image, through the restricted socket.")
    ap.add_argument("--image", type=str, default=os.environ.get("WCOS_DESKTOP_IMAGE"))
    ap.add_argument("--timeout", type=int, default=900, help="seconds allowed for each stage (default 900)")
    ap.add_argument("--verdict-only", type=str, default=None, metavar="DIR")
    args = ap.parse_args(argv)
    if args.timeout <= 0 or args.timeout > 86400:
        print("npp_desktop_test: error: --timeout must be in 1..86400", file=sys.stderr)
        return 2
    if args.verdict_only is not None:
        try:
            return verdict(args.verdict_only)
        except (OSError, ValueError) as exc:
            print(f"npp_desktop_test: error: {_scrub_user_paths(exc)}", file=sys.stderr)
            return 2
    if args.image is None:
        print("SKIP: no desktop image was given, so nothing is shown about Notepad++ on the desktop")
        return 77
    try:
        args.image = _assert_safe_path(args.image, "image")
    except (OSError, ValueError) as exc:
        print(f"npp_desktop_test: error: {_scrub_user_paths(exc)}", file=sys.stderr)
        return 2
    need = [args.image, APPDIR / "notepad++.exe", WINTEXT]
    missing = [_scrub_user_paths(p) for p in need if not p.is_file()]
    if missing or not shutil.which("qemu-system-x86_64"):
        print(f"  problem: missing {', '.join(missing) or 'qemu-system-x86_64'}\nNPP-DESKTOP: FAIL")
        return 1
    out = ROOT / "testing/results/npp-desktop" / f"{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}"
    try:
        _ensure_dir_writable(out.parent, "results_dir")
        out.mkdir(mode=0o700, parents=True)
        boot(args.image.resolve(), out, args.timeout)
        for ppm in out.glob("*.ppm"):
            try:
                _atomic_write_bytes(
                    ppm.with_suffix(".png"),
                    shot.png(*shot.read_ppm(_read_regular_bytes(ppm, ppm.name, max_bytes=_MAX_ARTIFACT_BYTES))),
                    mode=0o644,
                )
            except (OSError, ValueError):
                pass                            # the verdict reports it
        print(f"NPP-DESKTOP: pictures and logs in {out.relative_to(ROOT)}")
        return verdict(out)
    except (OSError, ValueError) as exc:
        print(f"npp_desktop_test: error: {_scrub_user_paths(exc)}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
