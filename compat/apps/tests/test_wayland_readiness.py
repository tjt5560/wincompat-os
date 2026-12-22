#!/usr/bin/env python3
"""Unit tests for compat/apps/wayland_readiness.py and WINE_WAYLAND_READINESS.md."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "compat" / "apps"))

import wayland_readiness as wr  # noqa: E402

ok_count = 0
fail_count = 0


def check(cond: bool, msg: str) -> None:
    global ok_count, fail_count
    if cond:
        ok_count += 1
        print(f"  ok   {msg}")
    else:
        fail_count += 1
        print(f"  FAIL {msg}", file=sys.stderr)


def touch(root: Path, rel_abs: str) -> None:
    p = root / rel_abs.lstrip("/")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("", encoding="utf-8")


def populate_complete_rootfs(root: Path) -> None:
    for paths in wr.WINE_DRIVERS.values():
        for p in paths:
            touch(root, p)
    for libdir, libs in wr.WAYLAND_LIBS.values():
        for lib in libs:
            touch(root, f"{libdir}/{lib}")
    for libdir, libs in wr.GRAPHICS_LIBS.values():
        for lib in libs:
            touch(root, f"{libdir}/{lib}")
    touch(root, "/usr/lib/x86_64-linux-gnu/dri/virtio_gpu_dri.so")
    touch(root, "/usr/lib/x86_64-linux-gnu/dri/swrast_dri.so")
    touch(root, "/usr/lib/i386-linux-gnu/dri/swrast_dri.so")
    touch(root, "/usr/share/glvnd/egl_vendor.d/50_mesa.json")
    touch(root, "/usr/share/vulkan/icd.d/lvp_icd.x86_64.json")
    touch(root, "/usr/bin/labwc")
    touch(root, "/usr/bin/Xwayland")
    touch(root, "/usr/bin/grim")
    touch(root, "/usr/lib/systemd/systemd-logind")


def main() -> int:
    # 1. Doc exists and covers key sections
    doc = REPO_ROOT / "docs" / "compat" / "WINE_WAYLAND_READINESS.md"
    check(doc.is_file(), "docs/compat/WINE_WAYLAND_READINESS.md exists")
    doc_text = doc.read_text(encoding="utf-8")
    for needle in ("winewayland.drv", "libEGL.so.1", "Xwayland", "mac,x11,wayland", "virtio_gpu_dri.so", "wcos-wintext.exe"):
        check(needle in doc_text, f"WINE_WAYLAND_READINESS.md documents {needle}")

    # 2. The launcher keeps the caller's display away from apps and sets its own; an old launcher fails the check
    launcher = wr.check_launcher_env(REPO_ROOT)
    check(launcher["ok"], "compat/launcher ignores the caller's display variables and sets the app's own")
    with tempfile.TemporaryDirectory(prefix="wcos-wl-old-") as td:
        old = Path(td) / "compat" / "launcher"
        old.mkdir(parents=True)
        (old / "wcos-run").write_text('ALLOW = ("WINEPREFIX", "WAYLAND_DISPLAY", "DISPLAY", "XDG_RUNTIME_DIR")\n')
        (old / "wcos-run-helper").write_text('ENV_RULES = {"DISPLAY": "", "WAYLAND_DISPLAY": "", "XDG_RUNTIME_DIR": ""}\n')
        check(not wr.check_launcher_env(Path(td))["ok"], "a launcher that forwards the caller's display fails the check")

    with tempfile.TemporaryDirectory(prefix="wcos-wl-test-") as td:
        # 3. Empty/minimal rootfs fails --require-wayland-ready and reports P0/P1/P2 gaps
        empty_root = Path(td) / "empty"
        empty_root.mkdir()
        rep_empty = wr.audit_rootfs(empty_root, REPO_ROOT)
        check(rep_empty["schema"] == "wcos-wayland-readiness-v1", "schema version matches")
        check(not rep_empty["ready_for_wayland_p0"], "empty rootfs is not P0 ready")
        gap_items = {g["item"] for g in rep_empty["gaps"]}
        for expected in (
            "winewayland (amd64)",
            "winewayland (i386)",
            "EGL / libegl-mesa0 (amd64)",
            "Wayland compositor",
            "Xwayland",
            "seat manager",
            "32-bit Mesa/EGL/GL (i386)",
            "Vulkan ICDs (amd64 + i386)",
            "grim",
        ):
            check(expected in gap_items, f"empty rootfs reports gap: {expected}")

        p_fail = subprocess.run(
            [sys.executable, str(REPO_ROOT / "compat/apps/wayland_readiness.py"), "--rootfs", str(empty_root), "--require-wayland-ready"],
            capture_output=True,
            text=True,
        )
        check(p_fail.returncode == 1, "CLI --require-wayland-ready exits 1 on incomplete rootfs")

        # 4. Complete synthetic rootfs passes both P0 and full readiness
        full_root = Path(td) / "full"
        populate_complete_rootfs(full_root)
        rep_full = wr.audit_rootfs(full_root, REPO_ROOT)
        check(rep_full["ready_for_wayland_p0"], "complete rootfs is P0 ready")
        check(rep_full["ready_for_wayland_full"], "complete rootfs is fully ready")
        check(rep_full["gaps"] == [], "complete rootfs reports zero gaps")

        p_ok = subprocess.run(
            [sys.executable, str(REPO_ROOT / "compat/apps/wayland_readiness.py"), "--rootfs", str(full_root), "--json", "--require-wayland-ready"],
            capture_output=True,
            text=True,
        )
        check(p_ok.returncode == 0, "CLI --json --require-wayland-ready exits 0 on complete rootfs")
        parsed = json.loads(p_ok.stdout)
        check(parsed["ready_for_wayland_full"] is True, "CLI --json parses cleanly with ready_for_wayland_full=true")

        # 5. Missing only P1/P2 still passes P0 gate
        p0_only = Path(td) / "p0_only"
        populate_complete_rootfs(p0_only)
        (p0_only / "usr/bin/grim").unlink()
        (p0_only / "usr/share/vulkan/icd.d/lvp_icd.x86_64.json").unlink()
        rep_p0 = wr.audit_rootfs(p0_only, REPO_ROOT)
        check(rep_p0["ready_for_wayland_p0"], "P0-only rootfs passes ready_for_wayland_p0")
        check(not rep_p0["ready_for_wayland_full"], "P0-only rootfs flags missing P1/P2 items")

    print(f"test_wayland_readiness: {ok_count} passed, {fail_count} failed")
    return 0 if fail_count == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
