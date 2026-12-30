#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Verify optional Security Center --hardware-diagnostics in a disposable guest.

Stage an injection directory with --stage DIR, then pass --extra-units DIR to
run-uefi-qemu.sh on a disposable desktop image. Run without --guest for the
host-side checks.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
STAGED = (HERE / "manifest.json").exists()
PROTO = HERE if STAGED else HERE.parent
GUEST_DIR = Path("usr/local/lib/wcos-hardware-diagnostics-test")
UNIT = "wcos-hardware-diagnostics-test.service"
DESKTOP_SERVICE = "wcos-security-status.service"
LIVE_STATUS_PATH = Path("/run/wcos/security-status/status.json")

SCANNER_MODULES = (
    "amsi_stub",
    "archive_scan",
    "behavioural_cli",
    "behavioural_rules",
    "crash_rollback",
    "definitions",
    "installer_image_verify",
    "ipc",
    "live_usb_trust",
    "quarantine",
    "sandbox",
    "security_center_status",
    "security_system_check",
    "wcos_broker",
    "wcos_dbus",
    "wcos_scan",
)
FILES = tuple(name + ".py" for name in SCANNER_MODULES) + (
    "verify_hardware_diagnostics.py",
)

EXPECTED_SERVICE_PROPS = {
    "NoNewPrivileges": "yes",
    "ProtectSystem": "strict",
    "ProtectHome": "yes",
    "PrivateNetwork": "yes",
    "RestrictAddressFamilies": "AF_UNIX",
    "ProtectKernelTunables": "yes",
    "ProtectKernelModules": "yes",
    "ProtectControlGroups": "yes",
    "LockPersonality": "yes",
}

ENV = {
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
    "LC_ALL": "C",
    "PYTHONDONTWRITEBYTECODE": "1",
}


class CheckFailed(Exception):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise CheckFailed(message)


def say(message: str) -> None:
    print("HARDWARE-DIAGNOSTICS: " + message, flush=True)


def passed(name: str) -> None:
    say(f"CHECK {name} PASS")


def is_regular(path: Path) -> bool:
    try:
        return stat.S_ISREG(os.lstat(path).st_mode)
    except OSError:
        return False


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def run_cmd(args: list[str], *, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        capture_output=True,
        text=True,
        env=ENV,
        timeout=timeout,
        check=False,
    )


def stage_bundle(dest: Path) -> None:
    if dest.exists() or dest.is_symlink():
        raise CheckFailed(f"stage destination already exists: {dest}")
    unit_src = HERE / UNIT
    require(is_regular(unit_src), f"missing unit file: {unit_src}")
    lib_dir = dest / GUEST_DIR
    sys_dir = dest / "etc" / "systemd" / "system"
    wants_dir = sys_dir / "multi-user.target.wants"
    lib_dir.mkdir(parents=True, mode=0o755)
    wants_dir.mkdir(parents=True, mode=0o755)
    # mkdir modes are masked by the umask; keep the staged tree traversable (0755 as under 022).
    for staged_dir in (dest, dest / "usr", dest / "usr/local", dest / "usr/local/lib",
                       lib_dir,
                       dest / "etc", dest / "etc/systemd", sys_dir, wants_dir):
        os.chmod(staged_dir, 0o755)

    manifest: dict[str, str] = {}
    for filename in FILES:
        src = (HERE if filename == "verify_hardware_diagnostics.py" else PROTO) / filename
        require(is_regular(src), f"missing source file: {src}")
        dst = lib_dir / filename
        shutil.copyfile(src, dst)
        os.chmod(dst, 0o755 if filename in ("verify_hardware_diagnostics.py", "security_center_status.py", "security_system_check.py") else 0o644)
        manifest[filename] = sha256_file(dst)

    manifest_path = lib_dir / "manifest.json"
    manifest_path.write_text(
        json.dumps({"schema": "wcos.guest_hardware_diagnostics.manifest.v1", "files": manifest}, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    os.chmod(manifest_path, 0o644)

    unit_dst = sys_dir / UNIT
    shutil.copyfile(unit_src, unit_dst)
    os.chmod(unit_dst, 0o644)
    os.symlink(f"/etc/systemd/system/{UNIT}", wants_dir / UNIT)
    say(f"STAGED {dest} ({len(manifest)} files)")


def check_bundle_integrity() -> None:
    if STAGED:
        manifest_path = HERE / "manifest.json"
        require(is_regular(manifest_path), "manifest.json missing or not regular")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        require(manifest.get("schema") == "wcos.guest_hardware_diagnostics.manifest.v1", "unexpected manifest schema")
        files = manifest.get("files")
        require(isinstance(files, dict) and set(files.keys()) == set(FILES), "manifest file list mismatch")
        for name, expected in files.items():
            target = HERE / name
            require(is_regular(target), f"staged file missing or symlink: {name}")
            actual = sha256_file(target)
            require(actual == expected, f"sha256 mismatch for {name}")
    else:
        for name in FILES:
            target = (HERE if name == "verify_hardware_diagnostics.py" else PROTO) / name
            require(is_regular(target), f"source file missing: {target}")
    passed("bundle-integrity")


def _snapshot_live_status() -> dict[str, object] | None:
    if not LIVE_STATUS_PATH.exists():
        return None
    require(is_regular(LIVE_STATUS_PATH), f"live status is not a regular file: {LIVE_STATUS_PATH}")
    st = os.lstat(LIVE_STATUS_PATH)
    raw = LIVE_STATUS_PATH.read_bytes()
    return {
        "ino": st.st_ino,
        "size": st.st_size,
        "mtime_ns": st.st_mtime_ns,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "doc": json.loads(raw.decode("utf-8")),
    }


def check_default_omits_hardware_diagnostics() -> None:
    sc = PROTO / "security_center_status.py"
    with tempfile.TemporaryDirectory(prefix="wcos-hwdiag-def-") as td:
        out_path = Path(td) / "status.json"
        p_stdout = run_cmd([sys.executable, "-B", str(sc)])
        require(p_stdout.returncode == 0, f"default stdout exit {p_stdout.returncode}: {p_stdout.stderr}")
        doc = json.loads(p_stdout.stdout)
        require(doc.get("schema") == "wcos.security_center.status.v1", "unexpected status schema")
        require("hardware_diagnostics" not in doc, "default stdout unexpectedly included hardware_diagnostics")
        require(not any(r.startswith("hardware_diagnostics_") for r in doc.get("reasons", [])),
                "default stdout included hardware_diagnostics_* reason")

        p_out = run_cmd([sys.executable, "-B", str(sc), "--output", str(out_path)])
        require(p_out.returncode == 0, f"default --output exit {p_out.returncode}: {p_out.stderr}")
        require(p_out.stdout == "", "default --output wrote unexpected stdout")
        pub = json.loads(out_path.read_text(encoding="utf-8"))
        require("hardware_diagnostics" not in pub, "default --output unexpectedly included hardware_diagnostics")
    passed("default-omits-hardware-diagnostics")


def check_matches_system_check() -> None:
    sc = PROTO / "security_center_status.py"
    ssc = PROTO / "security_system_check.py"

    with tempfile.TemporaryDirectory(prefix="wcos-hwdiag-live-") as td:
        out_path = Path(td) / "status-hw.json"
        p_sc = run_cmd([sys.executable, "-B", str(sc), "--hardware-diagnostics"])
        require(p_sc.returncode == 0, f"security_center_status --hardware-diagnostics exit {p_sc.returncode}: {p_sc.stderr}")
        sc_doc = json.loads(p_sc.stdout)

        p_pub = run_cmd([sys.executable, "-B", str(sc), "--hardware-diagnostics", "--output", str(out_path)])
        require(p_pub.returncode == 0, f"security_center_status --output exit {p_pub.returncode}: {p_pub.stderr}")
        pub_doc = json.loads(out_path.read_text(encoding="utf-8"))

        p_ssc = run_cmd([sys.executable, "-B", str(ssc), "--hardware-diagnostics", "--json"])
        require(p_ssc.returncode in (0, 1), f"security_system_check --hardware-diagnostics exit {p_ssc.returncode}: {p_ssc.stderr}")
        ssc_doc = json.loads(p_ssc.stdout)

    sc_hw = sc_doc.get("hardware_diagnostics")
    pub_hw = pub_doc.get("hardware_diagnostics")
    ssc_hw = ssc_doc.get("hardware_diagnostics")
    require(isinstance(sc_hw, dict), "Security Center missing hardware_diagnostics")
    require(isinstance(ssc_hw, dict), "System Check missing hardware_diagnostics")
    require(sc_hw.get("schema") == "wcos.security_hardware_diagnostics.v1", "wrong hardware_diagnostics schema")
    require(sc_hw == ssc_hw, f"Security Center hardware_diagnostics != System Check: {sc_hw!r} vs {ssc_hw!r}")
    require(pub_hw == ssc_hw, "Published --output hardware_diagnostics != System Check")
    require(len(sc_hw.get("checks", [])) == 5, f"expected 5 hardware checks, got {len(sc_hw.get('checks', []))}")

    counts = sc_hw["counts"]
    status = sc_hw["status"]
    say(f"INFO status={status} pass={counts['pass']} warn={counts['warn']} unknown={counts['unknown']}")
    reasons = sc_doc.get("reasons", [])
    if status == "pass":
        require(not any(r.startswith("hardware_diagnostics_") for r in reasons),
                f"pass status unexpectedly added reason: {reasons}")
    else:
        expected_reason = f"hardware_diagnostics_{status}"
        require(expected_reason in reasons, f"missing {expected_reason} in {reasons}")
        require(sc_doc.get("overall") in ("attention", "degraded"),
                f"unexpected overall={sc_doc.get('overall')} for hardware status={status}")
    passed("matches-system-check")


def _write_file(root: Path, rel: str, content: str) -> None:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


def _make_hw_root(root: Path, *, lockdown: str, vuln_state: str) -> Path:
    _write_file(root, "proc/sys/kernel/randomize_va_space", "2\n")
    _write_file(root, "proc/sys/kernel/kptr_restrict", "2\n")
    _write_file(root, "proc/sys/kernel/yama/ptrace_scope", "1\n")
    _write_file(root, "sys/kernel/security/lockdown", lockdown)
    _write_file(root, "sys/devices/system/cpu/vulnerabilities/meltdown", vuln_state)
    return root


def check_synthetic_roots_and_guardrails() -> None:
    sc = PROTO / "security_center_status.py"
    with tempfile.TemporaryDirectory(prefix="wcos-hwdiag-syn-") as td:
        base = Path(td).resolve()
        pass_root = _make_hw_root(base / "pass", lockdown="none [integrity] confidentiality\n", vuln_state="Not affected\n")
        warn_root = _make_hw_root(base / "warn", lockdown="[none] integrity confidentiality\n", vuln_state="Vulnerable\n")
        empty_root = base / "empty"
        empty_root.mkdir()
        link_root = base / "link"
        link_root.symlink_to(pass_root)

        p_pass = run_cmd([sys.executable, "-B", str(sc), "--hardware-diagnostics", "--hardware-root", str(pass_root)])
        require(p_pass.returncode == 0, f"pass root failed: {p_pass.stderr}")
        d_pass = json.loads(p_pass.stdout)
        require(d_pass["hardware_diagnostics"]["status"] == "pass", "expected pass status")
        require(d_pass["hardware_diagnostics"]["counts"] == {"pass": 5, "warn": 0, "unknown": 0}, "unexpected pass counts")

        p_warn = run_cmd([sys.executable, "-B", str(sc), "--hardware-diagnostics", "--hardware-root", str(warn_root)])
        require(p_warn.returncode == 0, f"warn root failed: {p_warn.stderr}")
        d_warn = json.loads(p_warn.stdout)
        require(d_warn["hardware_diagnostics"]["status"] == "warn", "expected warn status")
        require("hardware_diagnostics_warn" in d_warn["reasons"], "expected hardware_diagnostics_warn reason")

        p_unk = run_cmd([sys.executable, "-B", str(sc), "--hardware-diagnostics", "--hardware-root", str(empty_root)])
        require(p_unk.returncode == 0, f"empty root failed: {p_unk.stderr}")
        d_unk = json.loads(p_unk.stdout)
        require(d_unk["hardware_diagnostics"]["status"] == "unknown", "expected unknown status")
        require(d_unk["hardware_diagnostics"]["counts"] == {"pass": 0, "warn": 0, "unknown": 5}, "unexpected unknown counts")
        require("hardware_diagnostics_unknown" in d_unk["reasons"], "expected hardware_diagnostics_unknown reason")

        p_no_flag = run_cmd([sys.executable, "-B", str(sc), "--hardware-root", str(pass_root)])
        require(p_no_flag.returncode == 2, f"expected exit 2 without --hardware-diagnostics, got {p_no_flag.returncode}")

        p_link = run_cmd([sys.executable, "-B", str(sc), "--hardware-diagnostics", "--hardware-root", str(link_root)])
        require(p_link.returncode == 2, f"expected exit 2 for symlinked --hardware-root, got {p_link.returncode}")

        p_inside = run_cmd([
            sys.executable, "-B", str(sc), "--hardware-diagnostics",
            "--hardware-root", str(pass_root), "--output", str(pass_root / "status.json"),
        ])
        require(p_inside.returncode == 2, f"expected exit 2 for --output inside --hardware-root, got {p_inside.returncode}")
    passed("synthetic-roots-and-guardrails")


def check_desktop_service_restrictions() -> None:
    p_show = run_cmd([
        "systemctl", "show", DESKTOP_SERVICE,
        "--property=" + ",".join(list(EXPECTED_SERVICE_PROPS.keys()) + ["ExecStart", "DropInPaths", "LoadState"]),
    ])
    require(p_show.returncode == 0, f"systemctl show failed: {p_show.stderr}")
    props: dict[str, str] = {}
    for line in p_show.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            props[k] = v
    require(props.get("LoadState") == "loaded", f"unexpected LoadState: {props.get('LoadState')}")
    for k, expected in EXPECTED_SERVICE_PROPS.items():
        actual = props.get(k)
        require(actual == expected, f"{DESKTOP_SERVICE} {k}={actual!r}, expected {expected!r}")
    exec_start = props.get("ExecStart", "")
    require("--hardware-diagnostics" not in exec_start, f"{DESKTOP_SERVICE} unexpectedly enables --hardware-diagnostics")
    require(not props.get("DropInPaths", "").strip(), f"unexpected drop-ins on {DESKTOP_SERVICE}: {props.get('DropInPaths')}")
    passed("desktop-service-restrictions")


def check_live_status_untouched(before: dict[str, object] | None) -> None:
    after = _snapshot_live_status()
    require(before is not None, f"live status.json missing before verification: {LIVE_STATUS_PATH}")
    require(after is not None, f"live status.json disappeared during verification: {LIVE_STATUS_PATH}")
    before_doc = before["doc"]
    after_doc = after["doc"]
    require(isinstance(before_doc, dict) and isinstance(after_doc, dict), "live status.json is not a JSON object")
    require(after_doc.get("schema") == "wcos.security_center.status.v1", "unexpected live status.json schema")
    require("hardware_diagnostics" not in after_doc, "live status.json unexpectedly contains hardware_diagnostics")
    require(not any(r.startswith("hardware_diagnostics_") for r in after_doc.get("reasons", [])),
            "live status.json unexpectedly contains hardware_diagnostics_* reason")
    if after["sha256"] != before["sha256"]:
        # Allow only a scheduled 60s publisher tick that updates generated_at without altering fields.
        b_cmp = {k: v for k, v in before_doc.items() if k != "generated_at"}
        a_cmp = {k: v for k, v in after_doc.items() if k != "generated_at"}
        require(a_cmp == b_cmp, "live status.json content changed beyond generated_at")
    passed("live-status-untouched")


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    p = argparse.ArgumentParser(description="Verify Security Center optional --hardware-diagnostics.")
    p.add_argument("--stage", metavar="DIR", help="Stage an --extra-units injection directory at DIR")
    p.add_argument("--guest", action="store_true", help="Run full guest checks (including systemd service and live status.json)")
    args = p.parse_args(argv)

    try:
        if args.stage:
            stage_bundle(Path(args.stage))
            return 0

        before_live = _snapshot_live_status() if args.guest else None
        check_bundle_integrity()
        check_default_omits_hardware_diagnostics()
        check_matches_system_check()
        check_synthetic_roots_and_guardrails()
        if args.guest:
            check_desktop_service_restrictions()
            check_live_status_untouched(before_live)
            say("RESULT GUEST PASS")
        else:
            say("RESULT HOST PASS")
        return 0
    except CheckFailed as exc:
        say(f"RESULT FAIL: {exc}")
        return 1
    except Exception as exc:
        say(f"RESULT ERROR: {type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
