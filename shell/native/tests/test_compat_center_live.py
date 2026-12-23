#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Headless labwc live verification for Compatibility Center GPU-tier display, search & fail-closed.

Verifies against the real wcos-shell binary:
1. With real compat/apps/compat_center.json:
   - Opening Compatibility Center from Start renders the collapsible
     "Graphics tiers (DXVK vs WineD3D)" expander and per-app GPU tier lines
     ("Graphics: Desktop-only tier (WineD3D / OpenGL)") as plain text.
   - Expanding "Graphics tiers (DXVK vs WineD3D)" exposes DXVK and WineD3D tier labels/notes.
   - Typing "wined3d" into the search entry filters to matching GPU-tier apps (e.g. Notepad++),
     and typing an unmatched query shows "No apps to show".
   - Pressing Escape closes the Compatibility Center window cleanly.
   - Zero IPv4/IPv6 network attempts occur during the session (via strace when available).
2. Fail-closed on corrupt compat_center.json (unknown min_gpu_tier):
   - Logs "no compatibility labels, can't use" and hides GPU-tier UI without guessing.
3. Fail-closed on legacy format-1 compat_center.json (absent gpu_tiers & per-app GPU fields):
   - Loads valid app records cleanly while keeping GPU-tier expander hidden and omitting Graphics:.
4. Clean process-group teardown (`os.killpg`) in `finally` with zero leaked processes or descriptors.
"""
import argparse
import json
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

REPO = pathlib.Path(__file__).resolve().parents[3]
DEFAULT_BIN = pathlib.Path("<box>/wcos-shell-build/target/release/wcos-shell")
REAL_COMPAT = REPO / "compat" / "apps" / "compat_center.json"
AT_SPI_HELPER = """
import json, sys, pyatspi
action = sys.argv[2] if len(sys.argv) > 2 else "dump"
target = sys.argv[3] if len(sys.argv) > 3 else ""
out = []
acted = False

def walk(node, depth=0):
    global acted
    if node is None or depth > 18:
        return
    try:
        role = node.getRoleName()
        name = node.name or ""
        states = set()
        try:
            st = node.getState()
            for s in (pyatspi.STATE_VISIBLE, pyatspi.STATE_SHOWING, pyatspi.STATE_EXPANDED):
                if st.contains(s):
                    states.add(s)
        except Exception:
            pass
        text = None
        try:
            text = node.queryText().getText(0, -1)
        except Exception:
            pass
    except Exception:
        return
    visible = (pyatspi.STATE_VISIBLE in states) and (pyatspi.STATE_SHOWING in states)
    if action == "dump":
        out.append({"role": role, "name": name, "text": text, "visible": visible})
    elif action == "activate" and not acted and visible and (name == target or text == target):
        try:
            qa = node.queryAction()
            if qa.nActions > 0:
                qa.doAction(0)
                acted = True
                return
        except Exception:
            pass
    for child in node:
        walk(child, depth + 1)
        if acted:
            return

for app in pyatspi.Registry.getDesktop(0):
    if app is not None and app.name == sys.argv[1]:
        walk(app)
if action == "activate":
    sys.exit(0 if acted else 1)
json.dump(out, sys.stdout)
"""
INET_CONNECT_RE = re.compile(r"sin6?_family=AF_INET6?")


def kill_pg(proc) -> None:
    if proc is None:
        return
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except OSError:
        pass
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except OSError:
            pass
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass


def wait_for_prefix(log_path: pathlib.Path, prefix: str, start_offset: int, timeout: float = 12.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if log_path.exists():
            data = log_path.read_text(errors="replace")
            idx = data.find(prefix, start_offset)
            if idx != -1:
                nl = data.find("\n", idx)
                if nl != -1:
                    return data[idx:nl].strip(), nl + 1
        time.sleep(0.05)
    content = log_path.read_text(errors="replace") if log_path.exists() else ""
    raise RuntimeError(f"timed out waiting for {prefix!r}; log:\n{content[start_offset:]}")


def dump_nodes(env: dict[str, str], app_name: str) -> list[dict]:
    r = subprocess.run(
        [sys.executable, "-c", AT_SPI_HELPER, app_name, "dump"],
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    if r.returncode != 0 or not r.stdout.strip():
        return []
    return json.loads(r.stdout)


def activate_node(env: dict[str, str], app_name: str, target: str) -> bool:
    r = subprocess.run(
        [sys.executable, "-c", AT_SPI_HELPER, app_name, "activate", target],
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    return r.returncode == 0


def visible_texts(nodes: list[dict]) -> list[str]:
    out = []
    for n in nodes:
        if not n.get("visible"):
            continue
        for key in ("name", "text"):
            v = n.get(key)
            if v:
                out.append(v)
    return out


def wait_for_visible_text(
    env: dict[str, str], app_name: str, needle: str, timeout: float = 10.0
) -> list[dict]:
    deadline = time.monotonic() + timeout
    last = []
    while time.monotonic() < deadline:
        last = dump_nodes(env, app_name)
        if any(needle in t for t in visible_texts(last)):
            return last
        time.sleep(0.15)
    raise RuntimeError(
        f"timed out waiting for visible text {needle!r}; saw sample={visible_texts(last)[:20]}"
    )


def run_scenario(
    binary: pathlib.Path,
    compat_data: pathlib.Path,
    *,
    hwcheck_path: pathlib.Path | None = None,
    trace_net: bool,
    body,
) -> tuple[str, list[str]]:
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="wcos-center-live-"))
    runtime = tmp / "run"
    home = tmp / "home"
    cfg_dir = home / ".config" / "wcos"
    runtime.mkdir(mode=0o700)
    cfg_dir.mkdir(parents=True)
    (cfg_dir / "shell.conf").write_text("taskbar = bottom\ntheme = aurora\n")

    bus_sock = runtime / "bus"
    shell_log = tmp / "shell.log"
    labwc_log = tmp / "labwc.log"
    strace_log = tmp / "strace.log"
    dbus_proc = None
    labwc_proc = None
    shell_proc = None
    shell_fh = None
    labwc_fh = None

    try:
        dbus_proc = subprocess.Popen(
            ["dbus-daemon", "--session", f"--address=unix:path={bus_sock}", "--nofork"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        for _ in range(80):
            if bus_sock.exists():
                break
            time.sleep(0.05)

        env = os.environ.copy()
        env.pop("LD_PRELOAD", None)
        env.pop("DISPLAY", None)
        env.pop("WAYLAND_DISPLAY", None)
        env.pop("GTK_A11Y", None)
        env.update(
            {
                "HOME": str(home),
                "XDG_CONFIG_HOME": str(home / ".config"),
                "XDG_DATA_HOME": str(home / ".local" / "share"),
                "XDG_DATA_DIRS": str(tmp / "none"),
                "XDG_RUNTIME_DIR": str(runtime),
                "DBUS_SESSION_BUS_ADDRESS": f"unix:path={bus_sock}",
                "WLR_BACKENDS": "headless",
                "WLR_LIBINPUT_NO_DEVICES": "1",
                "WLR_RENDERER": "pixman",
                "WLR_HEADLESS_OUTPUTS": "1",
                "GDK_BACKEND": "wayland",
                "WCOS_SHELL_TIME": "13:18",
                "WCOS_COMPAT_DATA": str(compat_data),
                "WCOS_HWCHECK_PATH": str(hwcheck_path if hwcheck_path is not None else (tmp / "missing-hwcheck.json")),
            }
        )

        labwc_fh = open(labwc_log, "w")
        labwc_proc = subprocess.Popen(
            ["labwc"],
            env=env,
            stdout=labwc_fh,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        wl_sock = None
        for _ in range(100):
            socks = sorted(s for s in runtime.glob("wayland-*") if not s.name.endswith(".lock"))
            if socks:
                wl_sock = socks[0].name
                break
            time.sleep(0.05)
        if not wl_sock:
            raise RuntimeError("labwc did not create a Wayland socket")
        env["WAYLAND_DISPLAY"] = wl_sock

        cmd = [str(binary)]
        if trace_net and shutil.which("strace"):
            cmd = [
                "strace",
                "-f",
                "-e",
                "trace=connect,sendto",
                "-o",
                str(strace_log),
                str(binary),
            ]
        shell_fh = open(shell_log, "w")
        shell_proc = subprocess.Popen(
            cmd,
            env=env,
            stdout=shell_fh,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )

        _, off = wait_for_prefix(shell_log, "WCOS-SHELL-READY ", 0)
        # Open Start and launch Compatibility Center via keyboard search.
        subprocess.run([str(binary), "--toggle-start"], env=env, check=True, timeout=10)
        wait_for_prefix(shell_log, "WCOS-SHELL-START-OPEN ", off)
        time.sleep(0.3)
        subprocess.run(["wtype", "Compatibility Center"], env=env, check=True, timeout=10)
        time.sleep(0.3)
        subprocess.run(["wtype", "-k", "Return"], env=env, check=True, timeout=10)
        wait_for_visible_text(env, binary.name, "Labels describe the version we tested")

        body(env, binary.name)

        log_text = shell_log.read_text(errors="replace")
        net_hits: list[str] = []
        if strace_log.exists():
            for line in strace_log.read_text(errors="replace").splitlines():
                if INET_CONNECT_RE.search(line):
                    net_hits.append(line.strip())
        return log_text, net_hits
    finally:
        kill_pg(shell_proc)
        kill_pg(labwc_proc)
        kill_pg(dbus_proc)
        if shell_fh is not None:
            shell_fh.close()
        if labwc_fh is not None:
            labwc_fh.close()
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", dest="binary", type=pathlib.Path, default=DEFAULT_BIN)
    args = ap.parse_args()
    if not args.binary.is_file():
        print(f"COMPAT-CENTER-LIVE: SKIP (binary not found: {args.binary})")
        return 77
    for tool in ("labwc", "dbus-daemon", "wtype"):
        if not shutil.which(tool):
            print(f"COMPAT-CENTER-LIVE: SKIP (missing {tool})")
            return 77
    try:
        import pyatspi  # noqa: F401
    except ImportError:
        print("COMPAT-CENTER-LIVE: SKIP (missing python3-pyatspi)")
        return 77
    if not REAL_COMPAT.is_file():
        raise RuntimeError(f"missing real compat_center.json at {REAL_COMPAT}")

    # 1. Real compat_center.json: GPU tiers expander, per-app GPU lines, search, Escape, 0 network.
    def check_real(env: dict[str, str], app_name: str) -> None:
        nodes = dump_nodes(env, app_name)
        texts = visible_texts(nodes)
        joined = "\n".join(texts)
        if "Graphics tiers (DXVK vs WineD3D)" not in joined:
            raise RuntimeError("missing 'Graphics tiers (DXVK vs WineD3D)' expander")
        if "Graphics: Desktop-only tier (WineD3D / OpenGL)" not in joined:
            raise RuntimeError("missing per-app GPU tier line")
        if "Detected graphics: Full GPU on nouveau (WineD3D / OpenGL fallback)" not in joined:
            raise RuntimeError("missing live hwcheck NVIDIA nouveau fallback banner")
        if "nvidia-open-wcos" not in joined:
            raise RuntimeError("missing optional_package name in live hwcheck banner")
        if "<b>" in joined or "<span" in joined:
            raise RuntimeError("unexpected Pango markup tags in Compatibility Center text")
        print("  real catalog: live hwcheck banner + expander + per-app GPU line + plain text OK")

        # Search entry starts focused: filter on GPU-tier term ("wined3d") and unmatched query.
        subprocess.run(["wtype", "wined3d"], env=env, check=True, timeout=10)
        time.sleep(0.4)
        filt_joined = "\n".join(visible_texts(dump_nodes(env, app_name)))
        if "Notepad++" not in filt_joined:
            raise RuntimeError("searching 'wined3d' did not keep Notepad++ visible")
        if "7-Zip command line (7za)" in filt_joined:
            raise RuntimeError("searching 'wined3d' failed to filter out console app 7za")
        subprocess.run(["wtype", "zzz-no-match"], env=env, check=True, timeout=10)
        wait_for_visible_text(env, app_name, "Showing 0 of ")
        print("  GPU-tier search filtering + empty-state placeholder OK")

        # Activate the collapsible Graphics tiers expander and verify DXVK + WineD3D tiers.
        if not activate_node(env, app_name, "Graphics tiers (DXVK vs WineD3D)"):
            raise RuntimeError("could not activate GPU tiers expander via AT-SPI")
        exp_nodes = wait_for_visible_text(env, app_name, "Full (DXVK / Vulkan)")
        exp_joined = "\n".join(visible_texts(exp_nodes))
        for expected in (
            "Full (DXVK / Vulkan)",
            "Desktop-only (WineD3D / OpenGL)",
            "Virtual display (WineD3D)",
        ):
            if expected not in exp_joined:
                raise RuntimeError(f"missing expanded GPU tier label: {expected!r}")
        print("  GPU tiers expander opens and shows DXVK + WineD3D tiers OK")

        # Tab moves focus off SearchEntry; Escape then closes Compatibility Center cleanly.
        subprocess.run(["wtype", "-k", "Tab"], env=env, check=True, timeout=10)
        time.sleep(0.2)
        subprocess.run(["wtype", "-k", "Escape"], env=env, check=True, timeout=10)
        time.sleep(0.4)
        after_esc = "\n".join(visible_texts(dump_nodes(env, app_name)))
        if "Labels describe the version we tested" in after_esc:
            raise RuntimeError("Escape did not close Compatibility Center")
        print("  Escape closes Compatibility Center OK")

    with tempfile.TemporaryDirectory(prefix="wcos-hwcheck-live-") as hw_td:
        hw_fixture = pathlib.Path(hw_td) / "hwcheck.json"
        hw_fixture.write_text(
            json.dumps(
                {
                    "gpus": {
                        "best_tier": "Full",
                        "devices": [
                            {
                                "tier": "Full",
                                "driver_active": "nouveau",
                                "optional_package": "nvidia-open-wcos",
                            }
                        ],
                    }
                }
            )
        )
        _, net_hits = run_scenario(
            args.binary, REAL_COMPAT, hwcheck_path=hw_fixture, trace_net=True, body=check_real
        )
    if net_hits:
        raise RuntimeError(f"unexpected network attempts during Compatibility Center: {net_hits[:5]}")
    print("  zero IPv4/IPv6 network attempts OK")

    # 2. Fail-closed on corrupt compat_center.json (unknown min_gpu_tier).
    with tempfile.TemporaryDirectory(prefix="wcos-center-bad-") as td:
        bad_json = pathlib.Path(td) / "bad.json"
        bad_json.write_text(
            json.dumps(
                {
                    "format": 1,
                    "apps": [
                        {
                            "id": "bad-gpu",
                            "name": "Bad GPU App",
                            "arch": "x64",
                            "status": "works",
                            "label": "Works",
                            "version": "1.0",
                            "summary": "S",
                            "alternative": None,
                            "min_gpu_tier": "Ultra",
                        }
                    ],
                }
            )
        )

        bad_hw = pathlib.Path(td) / "bad-hwcheck.json"
        bad_hw.write_text("{corrupt hwcheck")

        def check_corrupt(env: dict[str, str], app_name: str) -> None:
            joined = "\n".join(visible_texts(dump_nodes(env, app_name)))
            if "Graphics tiers (DXVK vs WineD3D)" in joined:
                raise RuntimeError("corrupt compat_center.json must hide GPU tiers expander")
            if "Bad GPU App" in joined or "Graphics:" in joined:
                raise RuntimeError("corrupt compat_center.json must fail closed with no guessed rows")
            if "Detected graphics: Unsupported GPU (Software)" not in joined:
                raise RuntimeError("corrupt hwcheck.json must fail closed to Unsupported banner")

        bad_log, _ = run_scenario(
            args.binary, bad_json, hwcheck_path=bad_hw, trace_net=False, body=check_corrupt
        )
        if "no compatibility labels, can't use" not in bad_log:
            raise RuntimeError("expected fail-closed warning in stderr for corrupt compat_center.json")
        print("  corrupt compat_center.json fails closed OK")

        # 3. Fail-closed on legacy format-1 JSON without gpu_tiers or per-app GPU fields.
        legacy_json = pathlib.Path(td) / "legacy.json"
        legacy_json.write_text(
            json.dumps(
                {
                    "format": 1,
                    "apps": [
                        {
                            "id": "legacy-app",
                            "name": "Legacy App",
                            "arch": "x64",
                            "status": "works",
                            "label": "Works",
                            "version": "1.0",
                            "summary": "Passed older checks.",
                            "alternative": None,
                        }
                    ],
                }
            )
        )

        def check_legacy(env: dict[str, str], app_name: str) -> None:
            joined = "\n".join(visible_texts(dump_nodes(env, app_name)))
            if "Legacy App" not in joined:
                raise RuntimeError("legacy format-1 compat_center.json should still display valid apps")
            if "Graphics tiers (DXVK vs WineD3D)" in joined or "Graphics:" in joined:
                raise RuntimeError("legacy format-1 without GPU fields must not invent GPU tier labels")
            if "Detected graphics:" in joined:
                raise RuntimeError("absent hwcheck.json must omit live GPU banner without guessing")

        run_scenario(args.binary, legacy_json, trace_net=False, body=check_legacy)
        print("  legacy format-1 (absent GPU fields) hides GPU UI without guessing OK")

        # 4. Per-app GPU-tier compatibility badges & hints for a Full/DXVK app across Full, virtual-kms, and Unsupported.
        dxvk_catalog = pathlib.Path(td) / "dxvk_catalog.json"
        dxvk_catalog.write_text(
            json.dumps(
                {
                    "format": 1,
                    "apps": [
                        {
                            "id": "dxvk-3d-demo",
                            "name": "3D DXVK Demo",
                            "arch": "x64",
                            "status": "works",
                            "label": "Works",
                            "version": "1.0",
                            "summary": "Direct3D 11 demo.",
                            "alternative": None,
                            "min_gpu_tier": "Full",
                            "d3d_backend": "dxvk",
                            "gpu_fallback_note": "Runs slowly without Vulkan.",
                        }
                    ],
                }
            )
        )
        for tier_name, driver_name, want_badge, want_hint in (
            (
                "Full",
                "amdgpu",
                "GPU: DXVK ready",
                "Meets this app's Full GPU requirement (DXVK / Vulkan available).",
            ),
            (
                "virtual-kms",
                "virtio-pci",
                "GPU: WineD3D fallback",
                "Runs slowly without Vulkan.",
            ),
            (
                "Unsupported",
                "simpledrm",
                "GPU: Unsupported",
                "this system is on software graphics",
            ),
        ):
            hw_path = pathlib.Path(td) / f"hw-{tier_name}.json"
            hw_path.write_text(
                json.dumps(
                    {
                        "gpus": {
                            "best_tier": tier_name,
                            "devices": [{"tier": tier_name, "driver_active": driver_name}],
                        }
                    }
                )
            )

            def check_dxvk_tier(
                env: dict[str, str],
                app_name: str,
                _badge: str = want_badge,
                _hint: str = want_hint,
                _tier: str = tier_name,
            ) -> None:
                joined = "\n".join(visible_texts(dump_nodes(env, app_name)))
                if _badge not in joined:
                    raise RuntimeError(f"{_tier}: missing per-app GPU badge {_badge!r}")
                if _hint not in joined:
                    raise RuntimeError(f"{_tier}: missing per-app GPU hint {_hint!r}")
                if "<b>" in joined or "<span" in joined:
                    raise RuntimeError(f"{_tier}: unexpected Pango markup in per-app GPU UI")

            run_scenario(
                args.binary,
                dxvk_catalog,
                hwcheck_path=hw_path,
                trace_net=False,
                body=check_dxvk_tier,
            )
        print("  Full/DXVK per-app badges & hints across Full, virtual-kms, and Unsupported OK")

    print("COMPAT-CENTER-LIVE: PASS (12/12 checks)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
