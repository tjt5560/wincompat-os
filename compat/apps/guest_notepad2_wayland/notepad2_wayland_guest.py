#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Guest side of the opt-in Notepad2 smoke: pinned Notepad2 x64 under headless labwc.

Adapted from the Wine notepad guest smoke (kernel/systemd-image/guest_notepad_wayland).
Runs as the unprivileged test user inside a disposable guest. It checks the staged
Notepad2.exe against its pin, starts labwc with its headless backend and pixman renderer,
makes a Wine prefix (template copy, or wineboot), selects Wine's Wayland driver in the
registry, opens an empty file in Notepad2, waits for its window, types a line with the
wcos-vkbd-type helper, saves it with Ctrl+S, and takes a grim screenshot. Every step
prints one "NOTEPAD2-WAYLAND:" line on the console. The screenshot is printed base64-encoded between BEGIN/END lines so the
host can recover it from the serial log.
"""

from __future__ import annotations

import base64
import glob
import hashlib
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

TAG = "NOTEPAD2-WAYLAND:"
LINE = "WCOS Notepad2 guest smoke line 2026"
TEMPLATE = Path(os.environ.get("WCOS_NP2_TEMPLATE", "/usr/share/wcos/wine-prefix-template"))
SCALE = float(os.environ.get("WCOS_NP2_TIME_SCALE", "1"))
EXE = Path(os.environ.get("WCOS_NP2_EXE", "/usr/local/lib/wcos-notepad2-wayland/Notepad2.exe"))
EXE_SHA256 = "c6086336a827a9852ee5cf6f46ffb7b1fccf82f194132a0c8a217d1240654f9f"
VKBD = os.environ.get("WCOS_NP2_VKBD", "/usr/local/lib/wcos-notepad2-wayland/wcos-vkbd-type")
TOOLS = ("wine", "wineserver", "labwc", "grim")
LABWC_RC = """<?xml version="1.0"?>
<labwc_config>
  <core><decoration>server</decoration></core>
  <focus><followMouse>no</followMouse></focus>
</labwc_config>
"""


def say(msg: str) -> None:
    print(f"{TAG} {msg}", flush=True)


class Fail(Exception):
    pass


def t(seconds: float) -> float:
    return seconds * SCALE


def wait_for(pred, timeout: float, step: float = 0.5):
    end = time.monotonic() + t(timeout)
    while time.monotonic() < end:
        val = pred()
        if val:
            return val
        time.sleep(step)
    return None


def ppm_stats(path: Path) -> tuple[int, int]:
    """Return (distinct colours, per-mille of non-black pixels) of a P6 PPM, sampling every 7th pixel."""
    data = path.read_bytes()
    fields, i = [], 0
    while len(fields) < 4:
        while data[i:i + 1].isspace():
            i += 1
        if data[i:i + 1] == b"#":
            i = data.index(b"\n", i) + 1
            continue
        j = i
        while not data[j:j + 1].isspace():
            j += 1
        fields.append(data[i:j])
        i = j
    if fields[0] != b"P6" or int(fields[3]) != 255:
        raise Fail("grim did not write an 8-bit P6 image")
    px = data[i + 1:]
    samples = [px[k:k + 3] for k in range(0, len(px) - 2, 21)]
    lit = sum(1 for v in samples if v != b"\0\0\0")
    return len(set(samples)), (1000 * lit) // max(1, len(samples))


class Session:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.env = {k: v for k, v in os.environ.items() if k not in ("DISPLAY", "WAYLAND_DISPLAY")}
        self.env.update(HOME=str(root / "home"), XDG_RUNTIME_DIR=str(root / "xdg"),
                        WINEPREFIX=str(root / "prefix"), WINEDEBUG="-all", WINEDLLOVERRIDES="mscoree,mshtml=",
                        WLR_BACKENDS="headless", WLR_RENDERER="pixman", WLR_LIBINPUT_NO_DEVICES="1",
                        WLR_HEADLESS_OUTPUTS="1", LANG="C.UTF-8")
        for d in ("home", "xdg", "cfg/labwc", "out"):
            (root / d).mkdir(parents=True, mode=0o700, exist_ok=True)
        self.labwc: subprocess.Popen | None = None
        self.notepad: subprocess.Popen | None = None
        self.logs = root / "logs"
        self.logs.mkdir(mode=0o700)

    def run(self, argv, timeout=60, **kw) -> subprocess.CompletedProcess:
        return subprocess.run(argv, env=self.env, capture_output=True, text=True,
                              timeout=t(timeout), check=False, **kw)

    def start_labwc(self) -> None:
        cfg = self.root / "cfg/labwc"
        (cfg / "rc.xml").write_text(LABWC_RC, encoding="utf-8")
        log = (self.logs / "labwc.log").open("wb")
        self.labwc = subprocess.Popen(["labwc", "-C", str(cfg)], env=self.env, stdout=log,
                                      stderr=subprocess.STDOUT, start_new_session=True)
        xdg = Path(self.env["XDG_RUNTIME_DIR"])
        sock = wait_for(lambda: sorted(xdg.glob("wayland-[0-9]")), 60)
        if not sock or self.labwc.poll() is not None:
            raise Fail("labwc did not create a Wayland socket")
        self.env["WAYLAND_DISPLAY"] = sock[0].name
        say(f"PASS compositor labwc headless pixman {sock[0].name}")

    def make_prefix(self) -> None:
        prefix = Path(self.env["WINEPREFIX"])
        ver = self.run(["wine", "--version"]).stdout.strip()
        tv = TEMPLATE / ".wcos-template-version"
        how = "wineboot"
        if tv.is_file() and not tv.is_symlink() and tv.read_text(errors="replace")[:256].strip() == ver:
            shutil.copytree(TEMPLATE, prefix, symlinks=True)
            for p in [prefix, *prefix.rglob("*")]:
                if not p.is_symlink():
                    p.chmod(p.stat().st_mode | 0o200)
            prefix.chmod(0o700)
            how = "template"
        else:
            prefix.mkdir(mode=0o700)
            r = self.run(["wineboot", "-i"], timeout=900)
            self.run(["wineserver", "-w"], timeout=300)
            if r.returncode != 0:
                raise Fail(f"wineboot -i exit {r.returncode}")
        user_reg = prefix / "user.reg"
        if not user_reg.is_file():
            raise Fail("prefix has no user.reg")
        with user_reg.open("a", encoding="utf-8", newline="\n") as f:
            f.write('\n[Software\\\\Wine\\\\Drivers] 1767000000\n"Graphics"="wayland"\n')
        say(f"PASS prefix {how} {ver} Graphics=wayland")

    def start_notepad(self, target: Path) -> int:
        target.write_bytes(b"")
        log = (self.logs / "notepad.log").open("wb")
        self.notepad = subprocess.Popen(["wine", str(EXE), "Z:" + str(target).replace("/", "\\")], env=self.env, stdout=log,
                                        stderr=subprocess.STDOUT, start_new_session=True)

        def driver_pid():
            for maps in glob.glob("/proc/[0-9]*/maps"):
                pid = maps.split("/")[2]
                try:
                    cmd = Path(f"/proc/{pid}/cmdline").read_bytes().lower()
                    if b"notepad2" not in cmd:
                        continue
                    if "winewayland.so" in Path(maps).read_text(errors="replace"):
                        return int(pid)
                except OSError:
                    continue
            return 0

        pid = wait_for(driver_pid, 300, 1.0)
        if not pid:
            raise Fail("Notepad2 never loaded winewayland.so")
        say(f"PASS notepad-started winewayland.so loaded pid={pid}")
        return pid

    def shot(self, name: str, fmt: str = "png") -> Path:
        out = self.root / "out" / f"{name}.{fmt}"
        r = self.run(["grim", "-t", fmt, str(out)], timeout=60)
        if r.returncode != 0 or not out.is_file():
            raise Fail(f"grim exit {r.returncode}: {(r.stderr or '').strip()[:200]}")
        return out

    def wait_window(self) -> None:
        def drawn():
            colours, lit = ppm_stats(self.shot("probe", "ppm"))
            return (colours, lit) if lit >= 100 and colours >= 8 else None

        got = wait_for(drawn, 300, 2.0)
        if not got:
            raise Fail("no Notepad2 window appeared on the output")
        say(f"PASS window-drawn colours={got[0]} lit_permille={got[1]}")

    def keys(self, *args: str) -> None:
        r = self.run([VKBD, *args], timeout=60)
        if r.returncode != 0:
            raise Fail(f"wcos-vkbd-type exit {r.returncode}: {(r.stderr or '').strip()[:200]}")
        if self.notepad is not None and self.notepad.poll() is not None:
            raise Fail(f"Notepad2 exited after typing (exit {self.notepad.returncode})")

    def type_and_save(self, target: Path) -> Path:
        time.sleep(t(3))
        self.keys("--text", LINE)
        time.sleep(t(4))
        evidence = self.shot("notepad2-typed")
        say("PASS typed")
        self.keys("--ctrl", "s")

        def saved():
            try:
                return LINE in target.read_bytes().decode("utf-8-sig", errors="replace")
            except OSError:
                return False

        if not wait_for(saved, 120, 1.0):
            raise Fail("saved file missing or without the typed line")
        say(f"PASS saved {target.stat().st_size} bytes")
        return evidence

    def stop(self) -> None:
        try:
            self.run(["wineserver", "-k"], timeout=60)
        except Exception:
            pass
        for p in (self.notepad, self.labwc):
            if p and p.poll() is None:
                try:
                    os.killpg(p.pid, signal.SIGTERM)
                    p.wait(timeout=t(20))
                except Exception:
                    try:
                        os.killpg(p.pid, signal.SIGKILL)
                    except OSError:
                        pass


def emit_png(path: Path) -> None:
    data = path.read_bytes()
    say(f"SCREENSHOT sha256={hashlib.sha256(data).hexdigest()} bytes={len(data)}")
    print(f"{TAG} BEGIN-PNG", flush=True)
    enc = base64.b64encode(data).decode("ascii")
    for i in range(0, len(enc), 76):
        print(f"NPB64 {enc[i:i + 76]}", flush=True)
    print(f"{TAG} END-PNG", flush=True)


def main() -> int:
    os.umask(0o077)
    missing = [x for x in TOOLS if shutil.which(x) is None]
    if not os.access(VKBD, os.X_OK):
        missing.append("wcos-vkbd-type")
    if not EXE.is_file() or EXE.is_symlink():
        missing.append("Notepad2.exe")
    elif hashlib.sha256(EXE.read_bytes()).hexdigest() != EXE_SHA256:
        say("FAIL tools Notepad2.exe does not match its pin")
        say("RESULT FAIL")
        return 1
    if missing:
        say(f"FAIL tools missing {' '.join(missing)}")
        say("RESULT FAIL")
        return 1
    say("PASS tools " + " ".join(TOOLS) + " wcos-vkbd-type Notepad2.exe-pin-ok")
    root = Path(tempfile.mkdtemp(prefix="wcos-np2-"))
    s = Session(root)
    try:
        s.start_labwc()
        s.make_prefix()
        target = root / "out" / "notepad2-smoke.txt"
        s.start_notepad(target)
        s.wait_window()
        evidence = s.type_and_save(target)
        emit_png(evidence)
    except (Fail, subprocess.TimeoutExpired, OSError, ValueError) as e:
        say(f"FAIL {e}")
        for name in ("labwc.log", "notepad.log"):
            p = s.logs / name
            if p.is_file():
                for ln in p.read_text(errors="replace").splitlines()[-8:]:
                    print(f"{TAG} log {name}: {ln[:200]}", flush=True)
        s.stop()
        say("RESULT FAIL")
        return 1
    s.stop()
    if os.environ.get("WCOS_NP2_KEEP") != "1":
        shutil.rmtree(root, ignore_errors=True)
    say("RESULT GUEST PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
