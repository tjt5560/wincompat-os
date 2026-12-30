#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only check that a staged Security Center status command can publish reports."""
from __future__ import annotations

import argparse
import ast
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
INSTALL_DIR = "usr/lib/wcos/security"
STATUS_FILE = "run/wcos/security-status/status.json"
ENTRY = "security_center_status"
MAX_BYTES = 65536
OPTIONAL_THIRD_PARTY = {"cryptography", "dbus_next", "yara"}
DYNAMIC = {
    "security_center_status": ("app_permissions", "app_receipts"),
}
BASE_MODULES = (
    "amsi_stub", "app_permissions", "app_receipts", "archive_scan",
    "behavioural_cli", "behavioural_rules", "crash_rollback", "definitions",
    "ipc", "quarantine", "sandbox", "security_center_status", "wcos_broker",
    "wcos_dbus", "wcos_scan",
)
CAPABILITIES = (
    "microphone", "camera", "screen_capture", "network", "documents",
    "downloads", "pictures", "removable_drives", "usb_hid", "autostart",
)


class CheckError(Exception):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise CheckError(message)


def safe_path(path: Path) -> Path:
    raw = str(path)
    require(bool(raw.strip()), "empty path")
    require(".." not in Path(raw).parts, "path traversal is refused")
    absolute = Path(os.path.abspath(raw))
    for part in reversed((absolute, *absolute.parents)):
        try:
            st = part.lstat()
        except FileNotFoundError:
            continue
        require(not stat.S_ISLNK(st.st_mode), f"symlink is refused: {part.name or '/'}")
    return absolute


def regular(path: Path) -> bool:
    try:
        return stat.S_ISREG(path.lstat().st_mode)
    except FileNotFoundError:
        return False


def discover(source: Path) -> tuple[list[str], list[str]]:
    """Find local imports, including lazy and dynamically loaded modules."""
    known = set(BASE_MODULES)
    if source.is_dir():
        known.update(p.stem for p in source.glob("*.py"))
    pending = [ENTRY, *BASE_MODULES]
    seen: set[str] = set()
    missing: set[str] = set()
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        seen.add(name)
        path = source / (name + ".py")
        if not os.path.lexists(path):
            missing.add(name + ".py")
            continue
        safe_path(path)
        require(regular(path), f"dependency is not a regular file: {name}.py")
        try:
            tree = ast.parse(path.read_bytes(), filename=name + ".py")
        except (SyntaxError, ValueError) as exc:
            raise CheckError(f"cannot parse dependency: {name}.py") from exc
        pending.extend(DYNAMIC.get(name, ()))
        for node in ast.walk(tree):
            imports: list[str] = []
            if isinstance(node, ast.Import):
                imports = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                require(node.level == 0, f"unsupported relative import in {name}.py")
                imports = [node.module or ""]
            for imported in imports:
                top = imported.split(".")[0]
                if top in known:
                    pending.append(top)
                elif top not in sys.stdlib_module_names and top != "__future__" and top not in OPTIONAL_THIRD_PARTY:
                    missing.add(top)
    return sorted(n + ".py" for n in seen), sorted(missing)


def guest_installer_missing(files: list[str]) -> dict:
    installer = REPO / "kernel" / "boot" / "install-security.sh"
    try:
        text = installer.read_text(encoding="utf-8")
    except OSError:
        return {"checked": False, "missing": []}
    match = re.search(r'^MODS="([A-Za-z0-9_ ]+)"$', text, re.MULTILINE)
    if not match:
        return {"checked": False, "missing": []}
    installed = {m + ".py" for m in match.group(1).split()}
    return {
        "checked": True,
        "missing": ["/" + INSTALL_DIR + "/" + f for f in files if f not in installed],
    }


RUNNER = r"""
import os, sys, runpy
installed, source, mode, script = sys.argv[1:5]
args = sys.argv[5:]

def inside(path, root):
    return path == root or path.startswith(root + os.sep)

def audit(event, values):
    if event in ("socket.connect", "socket.bind", "socket.getaddrinfo", "socket.sendto"):
        raise RuntimeError("network is disabled during the staged status check")
    if event == "open" and values and isinstance(values[0], (str, bytes, os.PathLike)):
        path = os.path.abspath(os.fsdecode(values[0]))
        if inside(path, source) and not inside(path, installed):
            raise RuntimeError("staged status command tried to read its source tree")

sys.addaudithook(audit)
sys.path.insert(0, installed)
if mode == "fixture":
    sys.argv = ["fixture", *args]
    exec(compile(script, "<synthetic-fixture>", "exec"), {"__name__": "__main__"})
else:
    sys.argv = [script, *args]
    runpy.run_path(script, run_name="__main__")
"""


FIXTURE = r"""
import base64, hashlib, json, os, subprocess, sys, time
from pathlib import Path
import definitions as d
import quarantine as q
import app_receipts as ar

work = Path(sys.argv[1])
keys = work / "keys"
keys.mkdir()
try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError:
    keyfile = work / "test-key.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(keyfile)],
                   check=True, capture_output=True, timeout=30)
    der = subprocess.run(["openssl", "pkey", "-in", str(keyfile), "-pubout", "-outform", "DER"],
                         check=True, capture_output=True, timeout=30).stdout
    pub = der[-32:]
    def sign(message):
        msg = work / "test-message"
        msg.write_bytes(message)
        try:
            return subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(keyfile),
                                   "-rawin", "-in", str(msg)],
                                  check=True, capture_output=True, timeout=30).stdout
        finally:
            msg.unlink()
else:
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    sign = key.sign

try:
    kid = d.key_id_of(pub)
    (keys / (kid + ".pub")).write_text("ed25519 " + base64.b64encode(pub).decode() + "\n")
    src = work / "definition-set"
    (src / "rules").mkdir(parents=True)
    files = {
        "rules/synthetic.yar": b'rule Synthetic { condition: false }\n',
        "hashes.json": json.dumps({"format": "wcos-hash-list-v1", "sha256": {}}).encode(),
    }
    entries = []
    for name, data in files.items():
        (src / name).write_bytes(data)
        entries.append({"path": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                        "license": "CC0-1.0", "source": "WCOS project, original test rules"})
    now = int(time.time())
    manifest = {"format": 1, "type": "wcos-definitions", "sequence": 1, "version": "2026.12.1",
                "created": d.fmt_ts(now - 3600), "expires": d.fmt_ts(now + 86400),
                "key_id": kid, "min_engine": 1, "files": entries}
    mb = json.dumps(manifest, indent=1).encode()
    (src / "manifest.json").write_bytes(mb)
    (src / "manifest.sig").write_text(f"{d.SIG_MAGIC} {kid} {base64.b64encode(sign(d.DOMAIN + mb)).decode()}\n")
    # The fixture does not need YARA; publishing still verifies the signature and file hashes.
    store = d.DefinitionStore(str(work / "defs"), d.load_keys(str(keys)), validator=lambda _: None)
    store.apply(str(src))
finally:
    keyfile = work / "test-key.pem"
    if keyfile.exists():
        keyfile.unlink()

q.ensure_store(str(work / "quarantine"))
receipt = ar.build_receipt(
    app_id="org.example.editor", app_name="Example Editor", event_type="scan_verdict",
    resource="editor.exe", outcome="clean", summary="Synthetic activity", timestamp_unix=1000,
)
(work / "receipts.jsonl").write_text(json.dumps(receipt) + "\n")
"""


def write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value), encoding="utf-8")


def permissions(count: int) -> dict:
    apps = {}
    for i in range(count):
        aid = f"org.example.app{i:04d}"
        caps = {cap: "deny" for cap in CAPABILITIES}
        caps["network"] = "allow"
        apps[aid] = {
            "app_id": aid,
            "display_name": "Example Application" + (" " + "x" * 100 if count > 1 else ""),
            "origin": "linux",
            "capabilities": caps,
            "updated_unix": 1000,
        }
    return {
        "schema": "wcos-app-permissions-v1",
        "schema_version": 1,
        "telemetry_enabled": False,
        "default_policy": "deny",
        "updated_unix": 1000,
        "apps": apps,
    }


def run_check(installed_root: str | None = None, source_dir: str | None = None) -> dict:
    result: dict = {
        "result": "fail",
        "install_dir": "/" + INSTALL_DIR,
        "status_file": "/" + STATUS_FILE,
        "files": [],
        "missing_dependencies": [],
        "checks": {},
    }
    try:
        if installed_root is not None:
            root = safe_path(Path(installed_root))
            require(root != Path("/"), "the host root cannot be used as a staged root")
            require(root.is_dir(), "staged root is not a directory")
            source = safe_path(root / INSTALL_DIR)
        else:
            source = safe_path(Path(source_dir) if source_dir is not None else HERE)

        files, missing = discover(source)
        if installed_root is not None:
            # Also require dependencies introduced by the current source tree.
            current, current_missing = discover(HERE)
            files = sorted(set(files) | set(current))
            missing = sorted(set(missing) | set(current_missing) | {
                f for f in current if not os.path.lexists(source / f)
            })
        result["files"] = ["/" + INSTALL_DIR + "/" + f for f in files]
        result["missing_dependencies"] = [
            "/" + INSTALL_DIR + "/" + f if f.endswith(".py") else f for f in missing
        ]
        result["guest_installer"] = guest_installer_missing(files)
        if missing:
            raise CheckError("missing dependencies: " + ", ".join(missing))

        with tempfile.TemporaryDirectory(prefix="wcos-status-install-") as td:
            work = Path(td).resolve()
            root = work / "root"
            installed = root / INSTALL_DIR
            installed.mkdir(parents=True)
            for name in files:
                src = safe_path(source / name)
                require(regular(src), f"dependency is not a regular file: {name}")
                fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, "rb") as inp:
                    require(stat.S_ISREG(os.fstat(inp.fileno()).st_mode), f"dependency is not regular: {name}")
                    data = inp.read()
                dest = installed / name
                with dest.open("xb") as out:
                    out.write(data)
                dest.chmod(0o644)

            inputs = work / "inputs"
            inputs.mkdir()
            home = work / "home"
            home.mkdir()
            env = {
                "PATH": "/usr/bin:/bin",
                "HOME": str(home),
                "TMPDIR": str(work),
                "LC_ALL": "C.UTF-8",
                "PYTHONDONTWRITEBYTECODE": "1",
            }

            def invoke(mode: str, script: str, args: list[str]) -> subprocess.CompletedProcess:
                return subprocess.run(
                    [sys.executable, "-I", "-B", "-W", "error::ResourceWarning", "-c", RUNNER,
                     str(installed), str(source), mode, script, *args],
                    cwd=str(work), env=env, capture_output=True, text=True,
                    timeout=60, check=False,
                )

            fixture = invoke("fixture", FIXTURE, [str(inputs)])
            require(fixture.returncode == 0, "could not create synthetic inputs: " + fixture.stderr.strip())

            broker = inputs / "broker.json"
            alerts = inputs / "alerts.jsonl"
            exclusions = inputs / "exclusions.json"
            perms = inputs / "permissions.json"
            receipts = inputs / "receipts.jsonl"
            write_json(broker, {"state": "ready", "degraded_reason": "", "capabilities": ["scan-fd"]})
            alerts.write_text("", encoding="utf-8")
            write_json(exclusions, {"exclusions": {"paths": [], "extensions": [], "app_ids": []}})
            write_json(perms, permissions(1))

            output = root / STATUS_FILE
            output.parent.mkdir(parents=True)
            os.chown(output.parent, -1, os.getgid())
            output.parent.chmod(0o2750)
            args = [
                "--broker-status", str(broker),
                "--defs-dir", str(inputs / "defs"),
                "--keys-dir", str(inputs / "keys"),
                "--quarantine-dir", str(inputs / "quarantine"),
                "--alerts-log", str(alerts),
                "--exclusions-file", str(exclusions),
                "--permissions-store", str(perms),
                "--receipts-store", str(receipts),
            ]

            def command(dest: Path, *extra: str) -> subprocess.CompletedProcess:
                return invoke("status", str(installed / (ENTRY + ".py")),
                              [*args, "--output", str(dest), *extra])

            def publish(label: str, *extra: str) -> dict:
                cp = command(output, *extra)
                require(cp.returncode == 0, f"{label}: status command failed: {cp.stderr.strip()}")
                require(cp.stdout == "", f"{label}: unexpected standard output")
                st = output.lstat()
                require(stat.S_ISREG(st.st_mode), f"{label}: output is not a regular file")
                data = output.read_bytes()
                require(0 < len(data) <= MAX_BYTES, f"{label}: output size is outside the desktop limit")
                doc = json.loads(data.decode("utf-8"))
                require(isinstance(doc, dict), f"{label}: output is not a JSON object")
                require(doc.get("schema") == "wcos.security_center.status.v1"
                        and doc.get("schema_version") == 1, f"{label}: unexpected report schema")
                require(doc.get("telemetry_enabled") is False and doc.get("network_io") is False,
                        f"{label}: unexpected telemetry or network state")
                require(stat.S_IMODE(st.st_mode) == 0o640 and st.st_gid == output.parent.stat().st_gid,
                        f"{label}: unexpected output permissions")
                require(sorted(p.name for p in output.parent.iterdir()) == [output.name],
                        f"{label}: temporary output files remain")
                result["checks"][label] = {
                    "overall": doc.get("overall"), "bytes": len(data), "mode": "0640",
                }
                return doc

            snapshot = {p: p.read_bytes() for p in (broker, alerts, exclusions, perms, receipts)}
            healthy = publish("protected")
            require(healthy.get("overall") == "protected" and healthy.get("reasons") == [],
                    f"synthetic report is not protected: {healthy.get('reasons')}")
            require(healthy.get("definitions", {}).get("status") == "ok", "signed definitions were not verified")
            require(healthy.get("app_permissions", {}).get("status") == "ok"
                    and healthy["app_permissions"].get("granted_count") == 1,
                    "permissions were not included")
            require(healthy.get("app_receipts", {}).get("status") == "ok"
                    and healthy["app_receipts"].get("total_count") == 1,
                    "receipts were not included")
            require(all(p.read_bytes() == data for p, data in snapshot.items()), "publishing changed an input")

            with output.open("rb") as previous:
                old = previous.read()
                perms.write_text("{broken", encoding="utf-8")
                receipts.unlink()
                broker.unlink()
                degraded = publish("degraded")
                previous.seek(0)
                require(previous.read() == old, "publishing did not replace the previous report atomically")
            require(degraded.get("overall") == "degraded", "degraded inputs did not publish a degraded report")
            for reason in ("app_permissions_invalid", "app_receipts_missing", "broker_status_missing"):
                require(reason in degraded.get("reasons", []), f"degraded report lacks {reason}")
            require(degraded["app_permissions"].get("granted_permissions") == [],
                    "degraded permissions report retained grants")
            require(degraded["app_receipts"].get("receipts") == [],
                    "degraded receipts report retained receipts")
            require(not receipts.exists() and not broker.exists(), "publishing created a missing input")

            broker.write_bytes(snapshot[broker])
            receipts.write_bytes(snapshot[receipts])
            perms.write_bytes(snapshot[perms])
            restored = publish("restored")
            require(restored.get("overall") == "protected", "restored inputs did not restore protected status")

            active = json.loads((inputs / "defs" / "state.json").read_text())["active"]
            signature = inputs / "defs" / "slots" / active / "manifest.sig"
            signature_before = signature.read_bytes()
            signature.write_text("invalid signature\n", encoding="utf-8")
            tampered = publish("tampered_definitions")
            require(tampered.get("overall") == "degraded"
                    and tampered.get("definitions", {}).get("status") == "corrupt",
                    "tampered definitions did not publish a degraded report")
            signature.write_bytes(signature_before)

            write_json(perms, permissions(300))
            oversized = publish("oversized", "--pretty")
            require(oversized.get("overall") == "degraded"
                    and "security_status_too_large" in oversized.get("reasons", []),
                    "oversized report did not publish a bounded degraded report")
            perms.write_bytes(snapshot[perms])

            refused = command(perms)
            require(refused.returncode == 2 and perms.read_bytes() == snapshot[perms],
                    "status command did not refuse to overwrite an input store")
            link = output.parent / "link.json"
            link.symlink_to(output)
            before = output.read_bytes()
            refused = command(link)
            require(refused.returncode == 2 and link.is_symlink() and output.read_bytes() == before,
                    "status command did not refuse a symlink")
            link.unlink()
            result["checks"]["unsafe_outputs"] = {"refused": True}
            require(not (installed / "__pycache__").exists(), "staged command wrote bytecode")
        result["result"] = "pass"
    except (CheckError, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        result["error"] = str(exc)
    return result


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--installed-root", metavar="DIR",
                       help="check files already installed under DIR without changing DIR")
    group.add_argument("--source-dir", metavar="DIR",
                       help="stage files from DIR instead of this script's directory")
    args = parser.parse_args(argv)
    result = run_check(args.installed_root, args.source_dir)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["result"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
