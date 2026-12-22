#!/usr/bin/python3
# SPDX-License-Identifier: MIT
"""Guest side of testing/smoke/corpus_signoff.py. Runs as root in the systemd Wine image, for one test boot only.

The image under test ships Wine and the launcher, but only one app and no X server. This script takes the apps and
the current Wine test script from the payload disk, adds the X server and test tools from the older test root disk
(files of packages the image does not have; nothing in the image is replaced), and runs the Wine checks as wcos-app.
Every line that matters starts with "CORPUS-GUEST:" or "WCOS-WINE:".
"""
import os
import pathlib
import re
import subprocess
import sys
import threading

# openssl: the age check makes its throwaway key with it, and the image ships only the library.
WANT_PKGS = ("openssl", "xvfb", "x11-apps", "x11-utils", "netpbm", "psmisc")
PAYLOAD, DONOR = pathlib.Path("/run/corpus/payload"), pathlib.Path("/run/corpus/donor")
APP_USER, APP_HOME, RESULTS = "wcos-app", "/var/lib/wcos-app", pathlib.Path("/results")
BM = "/proc/sys/fs/binfmt_misc"
BM_ALLOWED = {
    "register :wcos-pe:M::MZ::/tmp/bin/wcos-binfmt-stub:", "register :wine:M::MZ::/usr/bin/wine:",
    "wine 0", "wine 1", "wcos-pe -1",
}


def say(msg):
    print(f"CORPUS-GUEST: {msg}", flush=True)


def packages(status_text):
    """{name: set of names it depends on} for the installed packages in a dpkg status file (first alternative only)."""
    out = {}
    for block in status_text.split("\n\n"):
        name = re.search(r"^Package: (\S+)", block, re.M)
        if not name or "\nStatus: install ok installed" not in block:
            continue
        deps = out.setdefault(name.group(1), set())
        for line in re.findall(r"^(?:Pre-)?Depends: (.*)", block, re.M):
            deps.update(re.split(r"[ (:|]", d.strip())[0] for d in line.split(",") if d.strip())
    return out


def missing_packages(image_status, donor_status, want=WANT_PKGS):
    """Packages to take from the donor: the closure of `want`, minus what the image has."""
    have, donor = packages(image_status), packages(donor_status)
    absent = [p for p in want if p not in donor and p not in have]
    if absent:
        raise SystemExit(f"CORPUS-GUEST: FAIL donor disk has no {' '.join(absent)}")
    need, queue = set(), list(want)
    while queue:
        p = queue.pop()
        if p in need or p not in donor:
            continue
        need.add(p)
        queue.extend(donor[p])
    return sorted(need - set(have))


def disk(serial):
    for s in pathlib.Path("/sys/block").glob("*/serial"):
        if s.read_text().strip() == serial:
            return f"/dev/{s.parent.name}"
    raise SystemExit(f"CORPUS-GUEST: FAIL no disk with serial {serial}")


def run(*cmd, **kw):
    return subprocess.run(cmd, check=True, **kw)


def add_x_server():
    status = "var/lib/dpkg/status"
    pkgs = missing_packages(pathlib.Path("/", status).read_text(), (DONOR / status).read_text())
    files, info = [], DONOR / "var/lib/dpkg/info"
    for p in pkgs:
        lists = [f for f in (info / f"{p}.list", info / f"{p}:amd64.list") if f.exists()]
        if not lists:
            raise SystemExit(f"CORPUS-GUEST: FAIL donor disk has no file list for {p}")
        for line in lists[0].read_text().splitlines():
            src = DONOR / line.lstrip("/")
            if line != "/." and not line.startswith(("/usr/share/doc", "/usr/share/man")) and \
               (src.is_symlink() or src.is_file()) and not os.path.lexists(line):
                files.append(line.lstrip("/"))
    listing = "\0".join(files).encode()
    tar = subprocess.Popen(["tar", "-C", str(DONOR), "--null", "-T", "-", "-cf", "-"],
                           stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    out = subprocess.Popen(["tar", "-C", "/", "--skip-old-files", "-xf", "-"], stdin=tar.stdout)
    tar.stdout.close()
    tar.stdin.write(listing)
    tar.stdin.close()
    if out.wait() or tar.wait():
        raise SystemExit("CORPUS-GUEST: FAIL copying the X server and test tools")
    run("ldconfig")
    say(f"added {len(files)} files from {len(pkgs)} packages the image does not have (X server and test tools)")


def serve_binfmt():
    """Same contract as wcos-guest-init: a FIFO pair that accepts only the test's own registrations."""
    req, ack = "/run/wcos/bm.req", "/run/wcos/bm.ack"
    for f in (req, ack):
        os.mkfifo(f, 0o600)
        run("chown", f"{APP_USER}:{APP_USER}", f)

    def loop():
        while True:
            with open(req) as f:
                line = f.readline().rstrip("\n")
            rc = 1
            if line in BM_ALLOWED:
                name, value = line.split(" ", 1)
                try:
                    pathlib.Path(BM, name).write_text(value + "\n")
                    rc = 0
                except OSError:
                    pass
            with open(ack, "w") as f:
                f.write(f"{rc}\n")
    threading.Thread(target=loop, daemon=True).start()


def main():
    for path, serial, opts in ((PAYLOAD, "wcoscorpus", "rw"), (DONOR, "wcosdonor", "ro,noload")):
        path.mkdir(parents=True, exist_ok=True)
        run("mount", "-t", "ext4", "-o", opts, disk(serial), str(path))
    image_7zr = pathlib.Path("/opt/wcos/apps/7zr.exe")
    same = image_7zr.is_file() and image_7zr.read_bytes() == (PAYLOAD / "opt/apps/7zr.exe").read_bytes()
    say(f"7zr.exe in the image matches the corpus: {'yes' if same else 'NO'}")
    run("mount", "--bind", str(PAYLOAD / "opt"), "/opt/wcos")
    add_x_server()
    RESULTS.mkdir(exist_ok=True)
    run("chown", f"{APP_USER}:{APP_USER}", str(RESULTS))
    run("install", "-d", "-m", "1777", "/tmp/.X11-unix")
    if os.path.exists("/dev/ntsync"):
        run("chgrp", APP_USER, "/dev/ntsync")
        run("chmod", "g+rw", "/dev/ntsync")
    serve_binfmt()
    say("running the Wine checks")
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin", "HOME": APP_HOME,
           "USER": APP_USER, "LOGNAME": APP_USER, "LANG": "C.UTF-8"}
    p = subprocess.Popen(["setpriv", f"--reuid={APP_USER}", f"--regid={APP_USER}", "--init-groups",
                          "sh", "/opt/wcos/wcos-wine-tests.sh"],
                         env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    keep = []
    for line in p.stdout:
        print(line, end="", flush=True)
        if re.match(r"WCOS-WINE: (CHECK|summary|done)", line):
            keep.append(line.strip())
    rc = p.wait()
    # Said twice on purpose: kernel messages can cut a serial line in half, so the host reads both copies.
    for line in keep:
        print(f"CORPUS-REPEAT {line}", flush=True)
    say(f"DONE rc={rc}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
