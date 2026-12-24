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
import socket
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
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(mode)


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
    serial, capture = out / "serial.log", out / "network.pcap"
    data = capture.read_bytes() if capture.is_file() else None
    problems = judge(serial.read_text(errors="replace") if serial.is_file() else "", data)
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
    ap = argparse.ArgumentParser(description="No connections from the whole system while update checks are off.")
    ap.add_argument("--image", type=pathlib.Path, default=os.environ.get("WCOS_DESKTOP_IMAGE"))
    ap.add_argument("--timeout", type=int, default=1500)
    ap.add_argument("--verdict-only", type=pathlib.Path, metavar="DIR")
    args = ap.parse_args(argv)
    if args.verdict_only:
        return verdict(args.verdict_only)
    if not args.image:
        print("SKIP: no desktop image was given")
        return 77
    if not args.image.is_file() or not shutil.which("qemu-system-x86_64"):
        print(f"  problem: {args.image} or qemu-system-x86_64 not found\nNETWORK-QUIET: FAIL")
        return 1
    out = ROOT / "testing/results/network-quiet" / f"{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}"
    out.mkdir(parents=True)
    boot(args.image.resolve(), out, args.timeout)
    print(f"NETWORK-QUIET: recording and logs in {out.relative_to(ROOT)}")
    return verdict(out)


if __name__ == "__main__":
    sys.exit(main())
