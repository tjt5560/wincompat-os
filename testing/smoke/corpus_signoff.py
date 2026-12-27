#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""App corpus sign-off: boot the systemd Wine image and run every app in compat/apps/corpus.toml inside it.

  corpus_signoff.py                      boot kernel/systemd-image/work/wcos-systemd-wine.img (needs the QEMU slot)
  corpus_signoff.py --image IMG          boot another image
  corpus_signoff.py --image-sha256 HEX   also fail unless the image has this hash
  corpus_signoff.py --verdict-only LOG   judge an existing serial log, no boot
  corpus_signoff.py --criterion2 DIR DIR DIR   judge 3 or more finished runs from one machine, no boot: did every app in
                                         corpus/criterion2.txt pass in each, in a row, on one image?

PASS needs every app and bundle in the corpus to be present with its pinned hash, every check the corpus names for it
to have run and passed, no failed or skipped check at all, a healthy image boot, and an unchanged image file.
A corpus app that is missing is a FAIL, never a skip. Exit codes: 0 PASS, 1 FAIL, 2 bad usage, 77 SKIP (no image,
QEMU, firmware or test root disk).

The image has no X server or openssl command, so the guest borrows them from kernel/boot/work/rootfs-wine.ext4 (attached read-only).
Environment: QEMU_ACCEL (tcg or kvm), WCOS_CORPUS_IMAGE, WCOS_CORPUS_IMAGE_SHA256, WCOS_CORPUS_TIMEOUT (default 5400 s).
"""
import argparse
import datetime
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
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[2]
HERE = pathlib.Path(__file__).resolve().parent / "corpus"
IMAGE = ROOT / "kernel/systemd-image/work/wcos-systemd-wine.img"
DONOR = ROOT / "kernel/boot/work/rootfs-wine.ext4"
APPS = ROOT / "kernel/boot/work/apps"
APPDIRS = ROOT / "kernel/boot/work/app-cache/appdirs"
UEFI = ROOT / "kernel/systemd-image/run-uefi-qemu.sh"
GUEST_TESTS = ROOT / "kernel/boot/guest/wcos-wine-tests.sh"
CHECK = re.compile(r"WCOS-WINE: CHECK (\S+) (PASS|FAIL|SKIP)\b")
MARKERS = (
    ("the image booted through systemd-boot", r"WCOS-SELFTEST: loader=systemd-boot "),
    ("the boot check passed", r"WCOS-BOOTCHECK: OK"),
    ("the image self-test passed", r"(^|: )WCOS-SYSTEMD-OK$"),
    ("the guest powered off cleanly", r"reboot: Power down"),
    ("the checks ran without root", r"PHASE1-NONROOT: uid [1-9]\d* PASS"),
    ("the image's own 7zr.exe matches the corpus", r"CORPUS-GUEST: 7zr\.exe in the image matches the corpus: yes"),
    ("the Wine checks finished", r"CORPUS-GUEST: DONE rc=0"),
)


MAX_TOML_BYTES = 4 * 1024 * 1024
MAX_JSON_BYTES = 2 * 1024 * 1024
MAX_LOG_BYTES = 32 * 1024 * 1024
MAX_LIST_BYTES = 256 * 1024
_FORBIDDEN_SYS_PREFIXES = ("/dev", "/proc", "/sys")


def _is_forbidden_sys_path(raw: str) -> bool:
    collapsed = "/" + raw.lstrip("/") if raw.startswith("/") else raw
    norm = os.path.normpath(collapsed)
    return any(norm == p or norm.startswith(p + "/") for p in _FORBIDDEN_SYS_PREFIXES)


def _has_control_chars(raw: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw)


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

def _assert_safe_path(path: pathlib.Path | str, label: str = "path") -> pathlib.Path:
    raw = os.fspath(path)
    if not isinstance(raw, str) or not raw or not raw.strip() or "\x00" in raw or _has_control_chars(raw):
        raise ValueError(f"{label}: empty, whitespace-only, NUL, or control-character path")
    path = pathlib.Path(raw)
    if ".." in path.parts or ".." in raw.replace("\\", "/").split("/"):
        raise ValueError(f"{label}: refusing parent traversal in {_scrub_pii(str(path))}")
    abs_norm = os.path.normpath(os.path.abspath(raw))
    if _is_forbidden_sys_path(raw) or _is_forbidden_sys_path(abs_norm):
        raise ValueError(f"{label}: refusing system path {_scrub_pii(str(path))}")
    cur = path if path.is_absolute() else (pathlib.Path.cwd() / path)
    for anc in cur.parents:
        try:
            ast = os.lstat(anc)
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"{label}: refusing non-directory ancestor {_scrub_pii(str(anc))}") from exc
        if stat.S_ISLNK(ast.st_mode) or not stat.S_ISDIR(ast.st_mode):
            raise ValueError(f"{label}: refusing symlink or non-directory ancestor {_scrub_pii(str(anc))}")
    try:
        st = os.lstat(cur)
    except FileNotFoundError:
        st = None
    except NotADirectoryError as exc:
        raise ValueError(f"{label}: refusing non-directory ancestor {_scrub_pii(str(cur))}") from exc
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"{label}: refusing symlink {_scrub_pii(str(cur))}")
        if (
            stat.S_ISFIFO(st.st_mode)
            or stat.S_ISSOCK(st.st_mode)
            or stat.S_ISBLK(st.st_mode)
            or stat.S_ISCHR(st.st_mode)
        ):
            raise ValueError(f"{label}: refusing special file {_scrub_pii(str(cur))}")
    resolved = os.path.realpath(str(cur))
    if _is_forbidden_sys_path(resolved):
        raise ValueError(f"{label}: refusing resolved system path {_scrub_pii(str(resolved))}")
    return path


def _strict_json_loads(raw: str):
    def _no_dups(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    def _no_nonfinite(tok: str):
        raise ValueError(f"non-finite JSON constant: {tok!r}")

    return json.loads(raw, object_pairs_hook=_no_dups, parse_constant=_no_nonfinite)


def _read_regular_text(path: pathlib.Path, max_bytes: int, *, errors: str = "strict", label: str = "path") -> str:
    _assert_safe_path(path, label=label)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label}: refusing non-regular file {_scrub_pii(str(path))}")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise PermissionError(f"{label}: unreadable file {_scrub_pii(str(path))}")
        if st.st_size > max_bytes:
            raise ValueError(f"{label}: {_scrub_pii(str(path))} exceeds {max_bytes} bytes")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"{label}: {_scrub_pii(str(path))} exceeds {max_bytes} bytes")
            chunks.append(chunk)
    finally:
        os.close(fd)
    return b"".join(chunks).decode("utf-8", errors=errors)


def _assert_writable_dir(path: pathlib.Path, label: str = "directory") -> pathlib.Path:
    p = _assert_safe_path(path, label=label)
    cur = p if p.is_absolute() else (pathlib.Path.cwd() / p)
    while not cur.exists() and cur != cur.parent:
        cur = cur.parent
    try:
        st = os.lstat(cur)
    except OSError as exc:
        raise PermissionError(f"{label}: cannot stat {_scrub_pii(str(cur))}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"{label}: not a directory ({_scrub_pii(str(cur))})")
    if (stat.S_IMODE(st.st_mode) & 0o222) == 0:
        raise PermissionError(f"{label}: read-only directory ({_scrub_pii(str(cur))})")
    if hasattr(os, "statvfs"):
        try:
            vfs = os.statvfs(cur)
        except OSError:
            vfs = None
        if vfs is not None and hasattr(os, "ST_RDONLY"):
            fl = getattr(vfs, "f_flag", None)
            if isinstance(fl, int) and (fl & os.ST_RDONLY):
                raise PermissionError(f"{label}: read-only filesystem ({_scrub_pii(str(cur))})")
    return p


def _write_json_atomic_0600(path: pathlib.Path, payload: dict) -> None:
    path = _assert_safe_path(path, label="run.json")
    try:
        st = os.lstat(str(path))
    except FileNotFoundError:
        st = None
    if st is not None and not stat.S_ISREG(st.st_mode):
        raise ValueError(f"run.json: refusing non-regular target {_scrub_pii(str(path))}")
    parent = path.parent
    _assert_writable_dir(parent, label="output directory")
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    _assert_safe_path(parent, label="run.json parent")
    data = json.dumps(payload, indent=1, allow_nan=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".corpus-", dir=str(parent))
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def sha256(path):
    p = _assert_safe_path(path, label="sha256 target")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    fd = os.open(str(p), flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f"sha256: refusing non-regular file {_scrub_pii(str(p))}")
        with os.fdopen(fd, "rb") as f:
            fd = -1
            return hashlib.file_digest(f, "sha256").hexdigest()
    finally:
        if fd >= 0:
            os.close(fd)


def entries(corpus):
    return corpus.get("app", []) + corpus.get("bundle", [])


def missing_files(corpus, apps, appdirs):
    """Corpus apps whose file is absent or does not match its pin."""
    out = []
    for a in entries(corpus):
        if "install_dir" in a:
            path, pin = appdirs / a["install_dir"] / a["exe"], a.get("exe_sha256")
        else:
            path, pin = apps / a["file"], a.get("member_sha256") or a.get("sha256")
        if not path.is_file():
            out.append(f"{a['id']}: file missing")
        elif sha256(path) != pin:
            out.append(f"{a['id']}: file does not match its pinned hash")
    return out


def judge(corpus, log):
    """(problems, per-app rows) for a serial log."""
    log = log.replace("\r", "")
    seen = {}
    for name, result in CHECK.findall(log):
        seen.setdefault(name, set()).add(result)
    problems, rows = [], []
    apps = entries(corpus)
    if not apps:
        problems.append("the corpus lists no apps")
    for a in apps:
        checks = a.get("checks") or []
        bad = [f"{c} {'/'.join(sorted(seen.get(c, {'did not run'})))}" for c in checks if seen.get(c) != {"PASS"}]
        if not checks:
            bad = ["the corpus names no check for it"]
        rows.append((a["id"], not bad, ", ".join(bad or checks)))
        if bad:
            problems.append(f"{a['id']}: {', '.join(bad)}")
    named = {c for a in apps for c in a.get("checks") or []}
    for name, results in sorted(seen.items()):
        if name not in named and results != {"PASS"}:
            problems.append(f"{name}: {'/'.join(sorted(results))}")
    for what, pattern in MARKERS:
        if not re.search(pattern, log, re.M):
            problems.append(f"not confirmed: {what}")
    if re.search(r"WCOS-BOOTCHECK: FAIL|WCOS-SYSTEMD-FAIL", log):
        problems.append("the image reported a failed boot check")
    return problems, rows


def report(problems, rows):
    for name, ok, detail in rows:
        print(f"  {'ok  ' if ok else 'FAIL'} {name}: {detail}")
    for p in problems:
        print(f"  problem: {p}")
    print(f"CORPUS-SIGNOFF: {sum(ok for _, ok, _ in rows)} of {len(rows)} corpus apps passed")
    print(f"CORPUS-SIGNOFF: {'FAIL' if problems else 'PASS'}")
    return 1 if problems else 0


def criterion2(corpus, wanted, dirs):
    """Problems that stop these run folders from being 3 runs in a row with every wanted app passing."""
    safe_dirs = [_assert_safe_path(pathlib.Path(d), label="--criterion2") for d in dirs]
    dirs = sorted({d.resolve() for d in safe_dirs}, key=lambda d: d.name)
    problems, images, modes = [], set(), set()
    known = {a["id"] for a in entries(corpus)}
    problems += [f"{w}: not in the corpus" for w in wanted if w not in known]
    if not 5 <= len(set(wanted)) <= 10:
        problems.append(f"the list has {len(set(wanted))} apps, the criterion asks for 5 to 10")
    if len(dirs) < 3:
        problems.append(f"{len(dirs)} different runs given, 3 needed")
    if len({d.parent for d in dirs}) > 1:
        problems.append("the runs are in different folders, so a run left out would not be noticed")
    elif dirs:  # every run leaves a folder, so a failed or killed run in between cannot be passed over
        between = [d for d in dirs[0].parent.iterdir() if d.is_dir() and dirs[0].name < d.name < dirs[-1].name]
        problems += [f"{d.name}: ran in between but was left out" for d in sorted(between) if d not in dirs]
    for d in dirs:
        try:
            info = _strict_json_loads(_read_regular_text(d / "run.json", MAX_JSON_BYTES, label="run.json"))
            if not isinstance(info, dict):
                raise ValueError("run.json is not a JSON object")
            found, rows = judge(corpus, _read_regular_text(d / "serial.log", MAX_LOG_BYTES, errors="replace", label="serial.log"))
        except (OSError, ValueError) as e:
            problems.append(f"{d.name}: unreadable ({type(e).__name__})")
            continue
        images.add(info.get("image_sha256"))
        modes.add(info.get("accel"))
        if info.get("image_unchanged") is not True:
            problems.append(f"{d.name}: did not finish, or the image file changed")
        others = {i for i, ok, _ in rows if not ok and i not in wanted}
        problems += [f"{d.name}: {p}" for p in found if p.split(": ")[0] not in others]
        print(f"  {d.name}: {sum(ok for i, ok, _ in rows if i in wanted)} of {len(set(wanted))} listed apps, "
              f"{sum(ok for _, ok, _ in rows)} of {len(rows)} in the whole corpus"
              + (f"; failed outside the list: {', '.join(sorted(others))}" if others else ""))
    if len(images) > 1:
        problems.append("the runs used different images")
    if len(modes) > 1:
        problems.append("the runs mix KVM and emulation")
    return problems


def wanted_apps(path=HERE / "criterion2.txt"):
    return [ln.strip() for ln in _read_regular_text(pathlib.Path(path), MAX_LIST_BYTES, label="criterion2.txt").splitlines() if ln.strip() and not ln.startswith("#")]


def skip(why):
    print(f"CORPUS-SIGNOFF: SKIP {why}")
    return 77


def boot(image, corpus, out):
    """Boot the image with the payload attached. Returns the serial log text."""
    with tempfile.TemporaryDirectory(prefix="wcos-corpus-", dir=out) as tmp:
        tmp = pathlib.Path(tmp)
        opt = tmp / "payload/opt"
        (opt / "appdirs").mkdir(parents=True)
        shutil.copytree(APPS, opt / "apps")
        for b in corpus.get("bundle", []):
            shutil.copytree(APPDIRS / b["install_dir"], opt / "appdirs" / b["install_dir"], symlinks=True)
        shutil.copy(GUEST_TESTS, opt / "wcos-wine-tests.sh")
        # The guest account is not the owner here, and some apps write next to their own exe (same as install-guest.sh).
        subprocess.run(["chmod", "-R", "a+rwX", str(opt)], check=True)
        size = sum(f.stat().st_size for f in opt.rglob("*") if f.is_file()) // 2**20 + 256
        disk = tmp / "payload.ext4"
        with open(disk, "wb") as f:
            f.truncate(size * 2**20)
        mkfs = shutil.which("mkfs.ext4", path=os.environ.get("PATH", "") + ":/usr/sbin:/sbin")
        subprocess.run([mkfs, "-q", "-F", "-d", str(tmp / "payload"), str(disk)], check=True)
        units = tmp / "units"
        for src, dst in ((HERE / "guest_corpus.py", "usr/local/sbin/wcos-corpus"),
                         (HERE / "wcos-corpus.service", "etc/systemd/system/wcos-corpus.service")):
            (units / dst).parent.mkdir(parents=True)
            shutil.copy(src, units / dst)
        serial, limit = out / "serial.log", os.environ.get("WCOS_CORPUS_TIMEOUT", "5400")
        extra = []
        for path, name, opts in ((disk, "wcoscorpus", "snapshot=on"), (DONOR, "wcosdonor", "readonly=on")):
            extra += ["-drive", f"file={path},if=none,id={name},format=raw,{opts}",
                      "-device", f"virtio-blk-pci,drive={name},serial={name}"]
        env = dict(os.environ, QEMU_LOG=str(serial), QEMU_TIMEOUT=limit,
                   QEMU_EXTRA=" ".join([os.environ.get("QEMU_EXTRA", ""), *extra]).strip())
        with open(out / "qemu.out", "w") as f:
            rc = subprocess.run([str(UEFI), "--extra-units", str(units), str(image)], env=env, stdout=f,
                                stderr=subprocess.STDOUT).returncode
        print(f"CORPUS-SIGNOFF: QEMU exit {rc}")
        return serial.read_text(errors="replace") if serial.exists() else ""


def main(argv=None):
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="Run the full app corpus inside the systemd Wine image.")
    ap.add_argument("--image", type=str, default=str(os.environ.get("WCOS_CORPUS_IMAGE") or IMAGE))
    ap.add_argument("--image-sha256", default=os.environ.get("WCOS_CORPUS_IMAGE_SHA256"))
    ap.add_argument("--verdict-only", type=str, default=None, metavar="LOG")
    ap.add_argument("--criterion2", nargs="+", metavar="DIR")
    args = ap.parse_args(argv)
    try:
        corpus = tomllib.loads(_read_regular_text(ROOT / "compat/apps/corpus.toml", MAX_TOML_BYTES, label="corpus.toml"))
        if args.verdict_only is not None:
            vpath = _assert_safe_path(args.verdict_only, label="--verdict-only")
            log_text = _read_regular_text(vpath, MAX_LOG_BYTES, errors="replace", label="--verdict-only")
            return report(*judge(corpus, log_text))
        if args.criterion2 is not None:
            c2_dirs = [_assert_safe_path(d, label="--criterion2") for d in args.criterion2]
            for d in c2_dirs:
                if not d.is_dir():
                    raise ValueError(f"--criterion2: not a directory ({_scrub_pii(str(d))})")
                dst = os.lstat(d)
                if (stat.S_IMODE(dst.st_mode) & 0o555) == 0 or not os.access(d, os.R_OK | os.X_OK):
                    raise PermissionError(f"--criterion2: unreadable directory ({_scrub_pii(str(d))})")
            problems = criterion2(corpus, wanted_apps(), c2_dirs)
            for p in problems:
                print(f"  problem: {p}")
            print(f"CORPUS-CRITERION2: {'FAIL' if problems else 'PASS'}")
            return 1 if problems else 0
        if args.image_sha256 is not None and (_has_control_chars(args.image_sha256) or not re.fullmatch(r"[0-9a-fA-F]{64}", args.image_sha256)):
            raise ValueError("--image-sha256 must be a 64-character hex SHA-256 digest")
        args.image = _assert_safe_path(args.image, label="--image")
        if args.image.exists() and not args.image.is_file():
            raise ValueError(f"--image: not a regular file ({_scrub_pii(str(args.image))})")
    except (OSError, ValueError, tomllib.TOMLDecodeError) as e:
        print(f"CORPUS-SIGNOFF: ERROR {_scrub_pii(str(e))}", file=sys.stderr)
        return 2
    for path in (args.image, DONOR, pathlib.Path("/usr/share/OVMF/OVMF_CODE_4M.fd")):
        if not path.is_file():
            return skip(f"{path.name} not found")
    if not shutil.which("qemu-system-x86_64"):
        return skip("qemu-system-x86_64 not found")
    absent = missing_files(corpus, APPS, APPDIRS)
    if absent:
        for a in absent:
            print(f"  problem: {a} (run compat/apps/fetch-apps.sh)")
        print("CORPUS-SIGNOFF: FAIL")
        return 1
    before = sha256(args.image)
    print(f"CORPUS-SIGNOFF: image {args.image.name} sha256 {before}", flush=True)
    if args.image_sha256 and args.image_sha256.lower() != before:
        print(f"  problem: expected image sha256 {args.image_sha256}\nCORPUS-SIGNOFF: FAIL")
        return 1
    out = ROOT / "testing/results/corpus-signoff" / f"{datetime.datetime.now():%Y%m%d-%H%M%S}-{os.getpid()}"
    try:
        _assert_writable_dir(out, label="output directory")
        out.mkdir(parents=True, mode=0o700)
    except OSError as e:
        print(f"CORPUS-SIGNOFF: ERROR cannot create output directory {_scrub_pii(str(out))}: {_scrub_pii(str(e))}", file=sys.stderr)
        return 2
    git = subprocess.run(["git", "describe", "--always", "--dirty", "--abbrev=12"], cwd=ROOT, capture_output=True, text=True)
    info = {"image_sha256": before, "accel": os.environ.get("QEMU_ACCEL", "tcg"),
            "qemu_extra": os.environ.get("QEMU_EXTRA", ""), "commit": git.stdout.strip(),
            "started": datetime.datetime.now().astimezone().isoformat(timespec="seconds"), "image_unchanged": None}
    _write_json_atomic_0600(out / "run.json", info)
    log = boot(args.image.resolve(), corpus, out)
    problems, rows = judge(corpus, log)
    info["image_unchanged"] = sha256(args.image) == before
    _write_json_atomic_0600(out / "run.json", info)
    if not info["image_unchanged"]:
        problems.append("the image file changed during the run")
    print(f"CORPUS-SIGNOFF: logs in {out.relative_to(ROOT)}")
    return report(problems, rows)


if __name__ == "__main__":
    sys.exit(main())
