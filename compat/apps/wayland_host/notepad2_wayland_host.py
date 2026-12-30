#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Run pinned Notepad2 under Wine's Wayland driver in a headless labwc session.

Host-only: no X server, no QEMU, no network. Everything lives in a fresh
temporary directory (Wayland runtime dir, Wine prefix, the file being edited)
that is deleted afterwards; only the screenshots and a JSON summary are kept
in --out.

Steps: start labwc with the headless wlroots backend, create a fresh Wine
prefix with the graphics driver set to "wayland", open a temp file in
Notepad2 with only WAYLAND_DISPLAY set, wait for its toplevel to map, type a
line through the virtual-keyboard helper, press Ctrl+S, and check the bytes
on disk. Exit 0 when every step passed, 1 when a step failed, 2 when a
prerequisite is missing (the summary says which).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
ZIP = ROOT / "kernel/boot/work/app-cache/notepad2_4.2.25_x64.zip"
ZIP_SHA256 = "37a62f7e891335a1e671f444cefe761fcd814a2fa1a3141fe2501d8433d8920b"
EXE_SHA256 = "c6086336a827a9852ee5cf6f46ffb7b1fccf82f194132a0c8a217d1240654f9f"
LINE = "Hello from Notepad2 on Wine Wayland"
TOOLS = ("wine", "wineboot", "wineserver", "labwc", "grim", "gcc")


def missing_prereqs() -> list[str]:
    miss = [t for t in TOOLS if not shutil.which(t)]
    for hdr in ("/usr/include/wayland-client.h", "/usr/include/xkbcommon/xkbcommon.h"):
        if not Path(hdr).is_file():
            miss.append(hdr)
    if not ZIP.is_file():
        miss.append(str(ZIP.relative_to(ROOT)))
    elif hashlib.sha256(ZIP.read_bytes()).hexdigest() != ZIP_SHA256:
        miss.append("pinned zip SHA-256 mismatch")
    return miss


def wait_for(pred, timeout: float, step: float = 0.25) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(step)
    return bool(pred())


def run(out: Path, timeout: float) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    steps: dict[str, int] = {}
    summary: dict = {"schema": "wcos.notepad2_wayland_host.v1", "steps": steps}
    miss = missing_prereqs()
    if miss:
        summary["missing"] = miss
        summary["result"] = "SKIP"
        return summary
    with tempfile.TemporaryDirectory(prefix="wcos-np2-wl-") as td:
        base = Path(td)
        rt = base / "xdg"
        rt.mkdir(mode=0o700)
        cfg = base / "labwc"
        cfg.mkdir()
        (cfg / "rc.xml").write_text('<?xml version="1.0"?>\n<labwc_config></labwc_config>\n', encoding="utf-8")
        with zipfile.ZipFile(ZIP) as z:
            exe_bytes = z.read("Notepad2.exe")
        steps["exe_pin_ok"] = int(hashlib.sha256(exe_bytes).hexdigest() == EXE_SHA256)
        exe = base / "Notepad2.exe"
        exe.write_bytes(exe_bytes)
        vkbd = base / "wcos-vkbd-type"
        cc = subprocess.run(
            ["gcc", "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror", str(HERE / "wcos_vkbd_type.c"),
             "-o", str(vkbd), "-lwayland-client", "-lxkbcommon"],
            capture_output=True, text=True,
        )
        steps["vkbd_built"] = int(cc.returncode == 0)
        if cc.returncode:
            summary["vkbd_build_error"] = cc.stderr[-800:]
            summary["result"] = "FAIL"
            return summary

        clean = {k: v for k, v in os.environ.items()
                 if k not in ("DISPLAY", "WAYLAND_DISPLAY", "WAYLAND_SOCKET", "XAUTHORITY", "WINEPREFIX")}
        clean["XDG_RUNTIME_DIR"] = str(rt)
        comp_env = dict(clean, WLR_BACKENDS="headless", WLR_RENDERER="pixman",
                        WLR_LIBINPUT_NO_DEVICES="1", WLR_HEADLESS_OUTPUTS="1")
        comp_log = base / "labwc.log"
        comp = subprocess.Popen(["labwc", "-C", str(cfg), "-d"], env=comp_env,
                                stdout=comp_log.open("wb"), stderr=subprocess.STDOUT,
                                start_new_session=True)
        wine_log = base / "wine.log"
        try:
            sock = rt / "wayland-0"
            steps["compositor_up"] = int(wait_for(sock.exists, 15))
            if not steps["compositor_up"]:
                summary["result"] = "FAIL"
                return summary
            env = dict(clean, WAYLAND_DISPLAY="wayland-0", WINEPREFIX=str(base / "prefix"),
                       WINEDLLOVERRIDES="mscoree,mshtml=", WINEDEBUG="err+all,fixme-all")
            summary["x_display_set"] = int("DISPLAY" in env)
            rc = subprocess.run(["wineboot", "-i"], env=env, capture_output=True, timeout=timeout).returncode
            reg = subprocess.run(["wine", "reg", "add", r"HKCU\Software\Wine\Drivers", "/v", "Graphics",
                                  "/d", "wayland", "/f"], env=env, capture_output=True, timeout=timeout)
            subprocess.run(["wineserver", "-w"], env=env, timeout=timeout)
            steps["prefix_created"] = int(rc == 0 and reg.returncode == 0)
            note = base / "note.txt"
            note.write_bytes(b"")
            app = subprocess.Popen(["wine", str(exe), "Z:" + str(note).replace("/", "\\")], env=env,
                                   stdout=wine_log.open("wb"), stderr=subprocess.STDOUT)

            def mapped() -> bool:
                text = comp_log.read_text(encoding="utf-8", errors="replace")
                return "[map] identifier=notepad2.exe" in text

            steps["window_mapped"] = int(wait_for(mapped, timeout))
            time.sleep(2)
            shot = lambda name: subprocess.run(["grim", str(out / name)], env=dict(env), capture_output=True).returncode == 0
            steps["screenshot_opened"] = int(shot("notepad2-opened.png"))
            t = subprocess.run([str(vkbd), "--text", LINE], env=env, capture_output=True, text=True, timeout=60)
            steps["typed"] = int(t.returncode == 0)
            time.sleep(1)
            steps["screenshot_typed"] = int(shot("notepad2-typed.png"))
            s = subprocess.run([str(vkbd), "--ctrl", "s"], env=env, capture_output=True, text=True, timeout=60)
            steps["save_chord_sent"] = int(s.returncode == 0)
            steps["saved_bytes_match"] = int(wait_for(lambda: note.read_bytes() == LINE.encode(), 15))
            steps["screenshot_saved"] = int(shot("notepad2-saved.png"))
            steps["app_alive_after_save"] = int(app.poll() is None)
            log = wine_log.read_text(encoding="utf-8", errors="replace")
            steps["no_compositor_read_failure"] = int("Failed to read events from the compositor" not in log)
            subprocess.run(["wineserver", "-k"], env=env, capture_output=True, timeout=30)
            try:
                app.wait(timeout=15)
            except subprocess.TimeoutExpired:
                app.kill()
        finally:
            os.killpg(comp.pid, signal.SIGTERM)
            try:
                comp.wait(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(comp.pid, signal.SIGKILL)
            for name in ("labwc.log", "wine.log"):
                if (base / name).exists():
                    lines = (base / name).read_text(encoding="utf-8", errors="replace").splitlines()
                    (out / name).write_text("\n".join(lines[-200:]) + "\n", encoding="utf-8")
    summary["result"] = "PASS" if steps and all(steps.values()) and not summary.get("x_display_set") else "FAIL"
    return summary


def main() -> int:
    os.umask(0o077)
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", type=Path, default=HERE / "work" / "notepad2-wayland")
    ap.add_argument("--timeout", type=float, default=90.0)
    args = ap.parse_args()
    summary = run(args.out, args.timeout)
    (args.out / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(summary, sort_keys=True))
    return {"PASS": 0, "SKIP": 2}.get(summary["result"], 1)


if __name__ == "__main__":
    sys.exit(main())
