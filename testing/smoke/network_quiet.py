#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""The whole system sends nothing when update checks are off (P12). Boots the desktop image with a network card and
records every packet outside the guest.

Checks are off, with a server filled in, from early in the boot. In that phase the desktop starts, the update check runs
from its service and from "Check now", every other enabled timer's job runs, and a Windows program runs in Wine. Then two
more phases that must be quiet: the setting as shipped, and "manual". Last, two phases where a request must show up in
the recording, by name and by address. Without them an empty recording would prove nothing.

    python3 testing/smoke/network_quiet.py --image IMAGE
    python3 testing/smoke/network_quiet.py --verdict-only DIR

Allowed in every phase: finding neighbours and routers on the local network (ARP, ICMPv6 neighbour and router messages,
multicast membership). They go no further than the local network. Not covered: anything our own firewall
blocked inside the guest, and what an app the user installs does by itself.
"""
import argparse
import base64
import hashlib
import os
import pathlib
import re
import shutil
import errno
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
UEFI = ROOT / "kernel/systemd-image/run-uefi-qemu.sh"
GUEST = pathlib.Path(__file__).resolve().parent / "network"
APP = ROOT / "compat/peloader/fixtures/bin/hello_min.exe"
sys.path.insert(0, str(GUEST))
import guest_network as g  # noqa: E402

CHECK = re.compile(r"NETWORK-GUEST: CHECK (\S+) (PASS|FAIL) - (.*)")
SETTING = '{"mirror": "%s", "mode": "off"}\n' % g.BY_NAME
KEY = hashlib.sha256(b"WCOS network test key; nobody has its private half").digest()
MAX_LOG_BYTES = 32 * 1024 * 1024
MAX_PCAP_BYTES = 64 * 1024 * 1024
MAX_TIMEOUT_SEC = 86400
_FORBIDDEN_SYS_PREFIXES = ("/dev", "/proc", "/sys")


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


def _is_forbidden_sys_path(raw: str) -> bool:
    collapsed = "/" + raw.lstrip("/") if raw.startswith("/") else raw
    norm = os.path.normpath(collapsed)
    return any(norm == p or norm.startswith(p + "/") for p in _FORBIDDEN_SYS_PREFIXES)


def _assert_safe_path(path, label: str = "path") -> pathlib.Path:
    raw = os.fspath(path) if not isinstance(path, str) else path
    if not isinstance(raw, str) or not raw or not raw.strip() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise ValueError(f"{label}: empty, whitespace-only, or control-character path refused")
    p = pathlib.Path(raw)
    if ".." in raw.replace("\\", "/").split("/") or ".." in p.parts:
        raise ValueError(f"{label}: '..' traversal refused ({_scrub_pii(raw)!r})")
    abs_norm = os.path.normpath(os.path.abspath(raw))
    real_norm = os.path.normpath(os.path.realpath(abs_norm))
    for cand in (raw, abs_norm, real_norm):
        if _is_forbidden_sys_path(cand):
            raise ValueError(f"{label}: /dev, /proc, and /sys paths are refused ({_scrub_pii(repr(raw))})")
    cur = p if p.is_absolute() else (pathlib.Path.cwd() / p)
    for anc in cur.parents:
        try:
            ast = os.lstat(anc)
        except FileNotFoundError:
            continue
        except NotADirectoryError as exc:
            raise ValueError(f"{label}: non-directory ancestor refused ({_scrub_pii(str(anc))})") from exc
        if stat.S_ISLNK(ast.st_mode) or not stat.S_ISDIR(ast.st_mode):
            raise ValueError(f"{label}: non-directory or symlinked ancestor directory refused ({_scrub_pii(str(anc))})")
    try:
        st = os.lstat(cur)
    except FileNotFoundError:
        st = None
    except NotADirectoryError as exc:
        raise ValueError(f"{label}: non-directory ancestor refused ({_scrub_pii(str(cur))})") from exc
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"{label}: symlink refused ({_scrub_pii(repr(raw))})")
        if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            raise ValueError(f"{label}: special file refused ({_scrub_pii(repr(raw))})")
    return p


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


def _read_regular_bytes(path, max_bytes: int, label: str = "file") -> bytes | None:
    p = _assert_safe_path(path, label=label)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOCTTY", 0)
    )
    try:
        fd = os.open(str(p), flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"{label}: symlink refused ({_scrub_pii(str(p))})") from exc
        if exc.errno in (errno.ENXIO, errno.EAGAIN, errno.EWOULDBLOCK):
            raise ValueError(f"{label}: non-regular file or FIFO refused ({_scrub_pii(str(p))})") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label}: non-regular file refused ({_scrub_pii(str(p))})")
        if (stat.S_IMODE(st.st_mode) & 0o444) == 0:
            raise PermissionError(f"{label}: file has no read permission bits ({_scrub_pii(str(p))})")
        if st.st_size > max_bytes:
            raise ValueError(f"{label}: exceeds {max_bytes} byte limit ({_scrub_pii(str(p))})")
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"{label}: exceeds {max_bytes} byte limit ({_scrub_pii(str(p))})")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def frames(data):
    """The Ethernet frames in a pcap file, as QEMU's filter-dump writes it."""
    if len(data) < 24 or data[:4] not in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
        raise ValueError("not a pcap recording")
    order, at = "<" if data[:1] == b"\xd4" else ">", 24
    while at < len(data):
        if at + 16 > len(data):
            raise ValueError("the recording is cut short")
        size = struct.unpack(order + "I", data[at + 8:at + 12])[0]
        at += 16
        if at + size > len(data):
            raise ValueError("the recording is cut short")
        yield data[at:at + size]
        at += size


def dns_name(q):
    labels, at = [], 12
    while at < len(q) and 0 < q[at] < 64:
        labels.append(q[at + 1:at + 1 + q[at]].decode("ascii", "replace"))
        at += 1 + q[at]
    return ".".join(labels)


def describe(frame):
    """None for local housekeeping, ("mark", phase) for a marker, or ("sent", what) for anything else."""
    kind, p = struct.unpack("!H", frame[12:14])[0], frame[14:]
    if kind == 0x0806:
        return None
    if kind == 0x0800 and len(p) >= 20:
        proto, to, body = p[9], socket.inet_ntoa(p[16:20]), p[(p[0] & 15) * 4:struct.unpack("!H", p[2:4])[0]]
        if proto == 2:
            return None
    elif kind == 0x86DD and len(p) >= 40:
        proto, to, body = p[6], socket.inet_ntop(socket.AF_INET6, p[24:40]), p[40:]
        if proto == 0 and len(body) >= 8:       # hop-by-hop options, used by multicast membership reports
            proto, body = body[0], body[(body[1] + 1) * 8:]
        if proto == 58 and body and body[0] in (131, 132, 133, 135, 136, 143):
            return None
    else:
        return "sent", f"a frame of type {kind:#06x}"
    if proto not in (6, 17) or len(body) < 8:
        return "sent", f"protocol {proto} to {to}"
    port = struct.unpack("!H", body[2:4])[0]
    if proto == 17 and (to, port) == (g.HOST, g.MARK_PORT) and body[8:].startswith(g.MARK):
        return "mark", body[8 + len(g.MARK):].decode("ascii", "replace")
    if port == 53:
        q = body[8:] if proto == 17 else b""
        return "sent", f"a name lookup for {dns_name(q) or '(unreadable)'} at {to}"
    return "sent", f"{'TCP' if proto == 6 else 'UDP'} to {to} port {port}"


def by_phase(data):
    """{phase: [what the guest sent]}, in order. "early" holds anything before the first marker."""
    guest = bytes.fromhex(g.MAC.replace(":", ""))
    phases, now = {"early": []}, "early"
    for frame in frames(data):
        if len(frame) < 14 or frame[6:12] != guest:
            continue
        got = describe(frame)
        if got and got[0] == "mark":
            now = got[1]
            phases.setdefault(now, [])
        elif got:
            phases[now].append(got[1])
    return phases


def judge(log, capture):
    log, problems, seen = log.replace("\r", ""), [], {}
    for name, result, detail in CHECK.findall(log):
        seen.setdefault(name, []).append((result, detail))
    for name in g.CHECKS:
        got = seen.pop(name, [])
        if len(got) != 1:
            problems.append(f"guest check {name}: {'did not run' if not got else 'ran more than once'}")
        elif got[0][0] != "PASS":
            problems.append(f"guest check {name}: {got[0][1]}")
    problems += [f"unknown guest check: {name}" for name in seen]
    if not re.search(r"WCOS-SYSTEMD-OK\s*$", log, re.M) or "WCOS-SYSTEMD-FAIL" in log:
        problems.append("the image's own self-test didn't pass")
    if capture is None:
        return problems + ["no recording"]
    try:
        phases = by_phase(capture)
    except ValueError as e:
        return problems + [str(e)]
    want = ["early", *g.QUIET, *g.CONTROL, "end"]
    if list(phases) != want:
        problems.append(f"phases in the recording: {list(phases)}, expected {want}")
    for name in ("early", *g.QUIET, "end"):
        problems += [f"sent while quiet ({name}): {what}" for what in dict.fromkeys(phases.get(name, []))]
    if not any(f"lookup for {g.SERVER_NAME} " in w for w in phases.get("control-name", [])):
        problems.append("control: the name lookup isn't in the recording")
    if f"TCP to {g.HOST} port 4443" not in phases.get("control-address", []):
        problems.append("control: the connection isn't in the recording")
    return problems


def payload(root):
    key_id = hashlib.sha256(KEY).digest()[:8].hex()
    for dst, data, mode in (
            ("usr/local/sbin/wcos-network-check", (GUEST / "guest_network.py").read_bytes(), 0o755),
            ("etc/systemd/system/wcos-network-up.service", (GUEST / "wcos-network-up.service").read_bytes(), 0o644),
            ("etc/systemd/system/wcos-network-check.service", (GUEST / "wcos-network-check.service").read_bytes(), 0o644),
            (str(g.SETTING)[1:], SETTING.encode(), 0o644),
            # Without a key the program never asks anybody, so the control phases need one.
            (f"usr/lib/wcos/security/keys/{key_id}.pub", b"ed25519 " + base64.b64encode(KEY) + b"\n", 0o644),
            (g.APP[1:], APP.read_bytes(), 0o644)):
        path = root / dst
        _assert_writable_dir(path.parent, label="payload directory")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        _safe_chmod(path, mode)


def boot(image, out, limit):
    with tempfile.TemporaryDirectory(prefix="wcos-net-") as tmp, open(out / "qemu.out", "w") as err:
        payload(pathlib.Path(tmp))
        # restrict=on: QEMU passes nothing on to the real network
        extra = ("-vga none -device virtio-gpu-pci -device virtio-keyboard-pci -device virtio-tablet-pci "
                 f"-netdev user,id=net0,restrict=on -device virtio-net-pci,netdev=net0,mac={g.MAC} "
                 f"-object filter-dump,id=rec0,netdev=net0,file={out / 'network.pcap'}")
        env = dict(os.environ, QEMU_LOG=str(out / "serial.log"), QEMU_TIMEOUT=str(limit), WCOS_EXTRA_UNITS=tmp,
                   QEMU_EXTRA=f"{os.environ.get('QEMU_EXTRA', '')} {extra}".strip())
        subprocess.run([str(UEFI), str(image)], env=env, stdout=err, stderr=subprocess.STDOUT)


def verdict(out):
    out = _assert_safe_path(out, label="verdict dir")
    if not out.is_dir():
        raise ValueError(f"verdict dir: not a directory ({_scrub_pii(str(out))})")
    vst = os.lstat(out)
    if (stat.S_IMODE(vst.st_mode) & 0o555) == 0 or not os.access(out, os.R_OK | os.X_OK):
        raise PermissionError(f"verdict dir: unreadable directory ({_scrub_pii(str(out))})")
    serial, capture = out / "serial.log", out / "network.pcap"
    data = _read_regular_bytes(capture, MAX_PCAP_BYTES, label="network.pcap")
    serial_bytes = _read_regular_bytes(serial, MAX_LOG_BYTES, label="serial.log")
    serial_text = serial_bytes.decode("utf-8", errors="replace") if serial_bytes is not None else ""
    problems = judge(serial_text, data)
    try:
        for name, sent in by_phase(data or b"").items():
            print(f"  {name}: {len(sent)} packet(s) {sorted(set(sent)) or ''}")
    except ValueError:
        pass
    for p in problems:
        print(f"  problem: {p}")
    print(f"NETWORK-QUIET: {'FAIL' if problems else 'PASS'}")
    return 1 if problems else 0


def main(argv=None):
    os.umask(0o077)
    ap = argparse.ArgumentParser(description="No connections from the whole system while update checks are off.")
    ap.add_argument("--image", type=str, default=os.environ.get("WCOS_DESKTOP_IMAGE"))
    ap.add_argument("--timeout", type=int, default=1500)
    ap.add_argument("--verdict-only", type=str, metavar="DIR")
    args = ap.parse_args(argv)
    try:
        if args.timeout < 1 or args.timeout > MAX_TIMEOUT_SEC:
            raise ValueError(f"--timeout must be between 1 and {MAX_TIMEOUT_SEC}")
        if args.verdict_only is not None:
            return verdict(args.verdict_only)
        if args.image is None:
            print("SKIP: no desktop image was given")
            return 77
        img = _assert_safe_path(args.image, label="image")
        if img.exists() and not img.is_file():
            raise ValueError(f"image: not a regular file ({_scrub_pii(str(img))})")
        if not img.is_file() or not shutil.which("qemu-system-x86_64"):
            print(f"  problem: {_scrub_pii(str(img))} or qemu-system-x86_64 not found\nNETWORK-QUIET: FAIL")
            return 1
        out = ROOT / "testing/results/network-quiet" / f"{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}"
        _assert_writable_dir(out, label="results directory")
        out.mkdir(parents=True, mode=0o700)
        boot(img.resolve(), out, args.timeout)
        print(f"NETWORK-QUIET: recording and logs in {out.relative_to(ROOT)}")
        return verdict(out)
    except (ValueError, OSError) as exc:
        print(f"network_quiet: {_scrub_pii(str(exc))}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
