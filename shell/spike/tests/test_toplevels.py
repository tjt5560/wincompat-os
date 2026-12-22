#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Live check of window listing (shell/spike/toplevels) in a headless labwc.

    python3 shell/spike/tests/test_toplevels.py

Exit codes: 0 all checks passed, 1 a check failed, 77 skipped because something needed is
not installed (the missing pieces are named). A skip is never reported as a pass.
"""
import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
TL_DIR = os.path.join(os.path.dirname(HERE), "toplevels")
SKIP = 77


def missing_pieces() -> list:
    missing = []
    for tool in ("labwc", "xfce4-terminal", "wayland-scanner", "gcc", "pkg-config", "make"):
        if not shutil.which(tool):
            missing.append(tool)
    if shutil.which("pkg-config"):
        for pc in ("wayland-client", "gtk4"):
            if subprocess.run(["pkg-config", "--exists", pc]).returncode != 0:
                missing.append(f"pkg-config file {pc}")
    return missing


class Labwc:
    def __init__(self):
        self.tmp = tempfile.mkdtemp(prefix="wcos-toplevels-")
        os.chmod(self.tmp, 0o700)
        self.procs = []

    def __enter__(self):
        env = dict(os.environ)
        env.update({"XDG_RUNTIME_DIR": self.tmp, "WLR_BACKENDS": "headless",
                    "WLR_LIBINPUT_NO_DEVICES": "1", "WLR_RENDERER": "pixman"})
        env.pop("WAYLAND_DISPLAY", None)
        env.pop("DISPLAY", None)
        cfg = os.path.join(self.tmp, "labwc")
        os.makedirs(cfg)
        self.labwc = subprocess.Popen(["labwc", "-C", cfg], env=env, stdout=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL)
        socks = []
        for _ in range(200):
            socks = [s for s in glob.glob(os.path.join(self.tmp, "wayland-*"))
                     if not s.endswith(".lock")]
            if socks:
                break
            time.sleep(0.05)
        if not socks:
            raise RuntimeError("labwc did not create a Wayland socket")
        env["WAYLAND_DISPLAY"] = os.path.basename(socks[0])
        time.sleep(0.3)
        self.env = env
        return self

    def spawn(self, argv):
        p = subprocess.Popen(argv, env=self.env, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
        self.procs.append(p)
        return p

    def __exit__(self, *a):
        for p in self.procs + [self.labwc]:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(3)
                except subprocess.TimeoutExpired:
                    p.kill()
        shutil.rmtree(self.tmp, ignore_errors=True)


def wait_for(read, pattern, timeout=6.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        m = re.search(pattern, read(), re.M)
        if m:
            return m
        time.sleep(0.1)
    return None


def main() -> int:
    missing = missing_pieces()
    if missing:
        print("SKIP: window-listing test not run; missing: " + ", ".join(missing))
        return SKIP
    build = subprocess.run(["make", "-C", TL_DIR], capture_output=True, text=True)
    if build.returncode != 0:
        print("FAIL: could not build the toplevels clients\n" + build.stderr)
        return 1
    failures = []

    def check(cond, what):
        print(("PASS " if cond else "FAIL ") + what)
        if not cond:
            failures.append(what)

    with Labwc() as lab:
        a = lab.spawn(["xfce4-terminal", "--disable-server", "--title", "Window A"])
        lab.spawn(["xfce4-terminal", "--disable-server", "--title", "Window B"])
        time.sleep(2.5)
        logf = tempfile.TemporaryFile(mode="w+")
        cli = subprocess.Popen([os.path.join(TL_DIR, "toplevels")], env=lab.env,
                               stdin=subprocess.PIPE, stdout=logf, stderr=subprocess.STDOUT,
                               text=True)
        lab.procs.append(cli)

        def read():
            logf.flush()
            logf.seek(0)
            return logf.read()

        def cmd(c):
            cli.stdin.write(c + "\n")
            cli.stdin.flush()

        check(wait_for(read, r"^TL INITIAL_LIST_DONE") is not None, "client listed globals")
        text = read()
        check(re.search(r"interface=zwlr_foreign_toplevel_manager_v1 version=(\d+)", text)
              is not None, "labwc advertises zwlr_foreign_toplevel_manager_v1")
        initial = re.findall(r'^TL INITIAL id=(\d+) title="([^"]*)" app_id="([^"]*)"', text, re.M)
        check(len(initial) >= 2, f"initial list has both windows (saw {len(initial)})")
        by_title = {t: i for i, t, _ in initial}
        check("Window A" in by_title and "Window B" in by_title, "titles Window A and Window B")
        check(all(app == "xfce4-terminal" for _, _, app in initial), "app_id xfce4-terminal")
        if "Window A" not in by_title or "Window B" not in by_title:
            print("FAIL: cannot continue without both windows")
            return 1
        ida, idb = by_title["Window A"], by_title["Window B"]

        c = lab.spawn(["xfce4-terminal", "--disable-server", "-x", "sh", "-c",
                       "printf '\\033]0;Title One\\007'; sleep 2; "
                       "printf '\\033]0;Title Two\\007'; sleep 60"])
        m = wait_for(read, r'^TL NEW id=(\d+) title="[^"]*Title One" app_id="xfce4-terminal"')
        check(m is not None, "new window appears")
        check(wait_for(read, r'^TL TITLE_CHANGE id=\d+ title="[^"]*Title Two"') is not None,
              "title change")

        cmd(f"activate {ida}")
        check(wait_for(read, rf"^TL STATE id={ida} .*activated=1") is not None,
              "activate request activates the window")
        cmd(f"minimize {idb}")
        check(wait_for(read, rf"^TL STATE id={idb} maximized=\d minimized=1") is not None,
              "minimise request sets minimised state")
        cmd(f"restore {idb}")
        check(wait_for(read, rf"^TL STATE id={idb} maximized=\d minimized=0") is not None,
              "restore request clears minimised state")
        cmd(f"maximize {ida}")
        check(wait_for(read, rf"^TL STATE id={ida} maximized=1") is not None,
              "maximise request sets maximised state")
        cmd(f"unmaximize {ida}")
        check(wait_for(read, rf"^TL STATE id={ida} maximized=0") is not None,
              "unmaximise request clears maximised state")
        cmd(f"close {idb}")
        check(wait_for(read, rf'^TL REMOVED id={idb} title="Window B"') is not None,
              "close request removes the window")
        a.terminate()
        check(wait_for(read, rf"^TL REMOVED id={ida} ") is not None,
              "window closed by its app is removed")
        c.terminate()
        cmd("quit")

        shared = subprocess.run([os.path.join(TL_DIR, "shared_conn")], env=lab.env,
                                capture_output=True, text=True, timeout=15)
        check("SHARED manager_seen=1" in shared.stdout,
              "window list bound on GTK's own Wayland connection")

    if failures:
        print(f"FAILED: {len(failures)} check(s)")
        return 1
    print("OK: all window-listing checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
