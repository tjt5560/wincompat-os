#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only integration contract for the desktop archive hook and status publisher."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
DESKTOP = ROOT / "kernel/systemd-image/desktop"
SOURCE = ROOT / "security/scanner-proto"
SRC = ROOT / "shell/native/src"
STAGERS = ("stage_archive_hook.py", "stage_security_status.py")

HOOK_RUNNER = r"""
import importlib.util, sys
from pathlib import Path
root = Path(sys.argv[1])
hook = root / "usr/libexec/wcos/archive_scan_hook.py"
spec = importlib.util.spec_from_file_location("staged_archive_scan_hook", hook)
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)
assert mod.INSTALLED_HOOK_DIR == Path("/usr/libexec/wcos")
assert mod.INSTALLED_SCANNER == Path("/usr/lib/wcos/security/wcos_scan.py")
mod.INSTALLED_HOOK_DIR = root / "usr/libexec/wcos"
mod.INSTALLED_SCANNER = root / "usr/lib/wcos/security/wcos_scan.py"
raise SystemExit(mod.main(sys.argv[2:]))
"""

FIXTURES = r"""
import json, sys
from pathlib import Path
root = Path(sys.argv[1])
sys.path.insert(0, str(root / "usr/lib/wcos/security"))
import app_permissions as ap
import app_receipts as ar
base = root / "var/lib/wcos-security"
(base / "receipts").mkdir(parents=True, mode=0o700)
store = ap.empty_store(1000)
ap.register_app(store, "org.example.recorder", display_name="Example Recorder",
                origin="linux", timestamp_unix=1000)
ap.set_capability(store, "org.example.recorder", "microphone", "allow", timestamp_unix=1000)
ap.set_capability(store, "org.example.recorder", "network", "ask", timestamp_unix=1000)
(base / "app-permissions.json").write_text(json.dumps(store), encoding="utf-8")
rows = [
    ar.build_receipt(app_id="org.example.recorder", app_name="Example Recorder",
                     event_type="scan_verdict", resource="recorder.exe", outcome="clean",
                     summary="Synthetic scan found no threats", timestamp_unix=1000),
    ar.build_receipt(app_id="org.example.recorder", app_name="Example Recorder",
                     event_type="permission_denied", resource="camera", outcome="denied",
                     summary="Synthetic camera access was blocked", timestamp_unix=1001),
]
(base / "receipts/receipts.jsonl").write_text(
    "".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
"""

DESKTOP_READER = r"""
fn main() {
    match app_permissions::from_env() {
        None => println!("permissions\tlegacy"),
        Some(app_permissions::Section::Error(e)) => println!("permissions\terror\t{}", e),
        Some(app_permissions::Section::Apps(apps)) => {
            println!("permissions\tok");
            for a in apps {
                println!("{}\t{}\t{}", a.title, a.allowed, a.ask.as_deref().unwrap_or(""));
            }
        }
    }
    match app_receipts::from_env() {
        None => println!("receipts\tlegacy"),
        Some(app_receipts::Section::Error(e)) => println!("receipts\terror\t{}", e),
        Some(app_receipts::Section::Activity(a)) => {
            println!("receipts\tok");
            println!("{}\t{}\t{}", a.overview, a.events, a.outcomes);
            for r in a.receipts {
                println!("{}\t{}\t{}", r.title, r.event, r.summary);
            }
        }
    }
}
"""


def eicar() -> bytes:
    return b"".join((
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}",
        b"$EICAR-STANDARD-",
        b"ANTIVIRUS-TEST-FILE!$H+H*",
    ))


class DesktopSecurityComponentsIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.build = tempfile.TemporaryDirectory(prefix="wcos-desktop-reader-")
        cls.addClassCleanup(cls.build.cleanup)
        base = Path(cls.build.name).resolve()
        panel = (SRC / "security_panel.rs").read_text(encoding="utf-8")
        readers = panel[
            panel.index("// BEGIN app permissions reader"):
            panel.index("// END app receipts reader")
        ]
        modules = [
            f"#[path = {json.dumps(str(SRC / (name + '.rs')))}]\nmod {name};"
            for name in ("json", "text")
        ]
        status = (SRC / "security_status.rs").read_text(encoding="utf-8")
        constant = re.search(r"pub const MAX_DISPLAY_UNIX_SECS:[^\n]+", status)
        if constant is None:
            raise AssertionError("desktop time display constant is missing")
        formatter = status[status.index("pub fn format_unix_time"):]
        formatter = formatter[:formatter.index("\n}\n") + 3]
        modules.append("mod security_status {\n" + constant.group(0) + "\n" + formatter + "\n}")
        harness = base / "reader.rs"
        harness.write_text(
            "#![allow(dead_code)]\n#![forbid(unsafe_code)]\n"
            + "\n".join(modules) + "\n" + readers + "\n" + DESKTOP_READER,
            encoding="utf-8",
        )
        if shutil.which("rustc") is None:
            raise AssertionError("rustc is required to compile the desktop readers")
        cls.reader = base / "reader"
        cmd = ["rustc", "--edition=2021", "-o", str(cls.reader), str(harness)]
        if shutil.which("nice"):
            cmd = ["nice", "-n", "19"] + cmd
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if result.returncode != 0:
            raise AssertionError(result.stderr)

    def setUp(self) -> None:
        td = tempfile.TemporaryDirectory(prefix="wcos-desktop-integration-")
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name).resolve()
        self.root = self.tmp / "rootfs"
        (self.root / "etc/wcos/security").mkdir(parents=True)
        (self.root / "run").mkdir()
        self.gid = os.getgid()
        app_gid = self.gid + 1
        (self.root / "etc/group").write_text(
            f"wcos-users:x:{self.gid}:wcos-user\nwcos-app:x:{app_gid}:\n", encoding="utf-8"
        )
        (self.root / "etc/passwd").write_text(
            f"wcos-user:x:1002:{self.gid}::/:/bin/false\n"
            f"wcos-app:x:1001:{app_gid}::/:/bin/false\n",
            encoding="utf-8",
        )
        shutil.copyfile(
            SOURCE / "dbus/broker.guest.json", self.root / "etc/wcos/security/broker.json"
        )
        self.security = self.root / "usr/lib/wcos/security"
        self.launcher = self.root / "usr/libexec/wcos/wcos_scan.py"
        self.launcher.parent.mkdir(parents=True)
        shutil.copyfile(ROOT / "compat/launcher/wcos_scan.py", self.launcher)
        self.launcher.chmod(0o644)
        self.launcher_before = self.identity(self.launcher)
        self.out = self.tmp / "extracted"
        self.out.mkdir(mode=0o700)
        self.env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.tmp / "home"),
            "TMPDIR": str(self.tmp),
            "PYTHONDONTWRITEBYTECODE": "1",
        }

    @staticmethod
    def identity(path: Path) -> tuple:
        st = path.lstat()
        return (path.read_bytes(), stat.S_IMODE(st.st_mode), st.st_ino, st.st_uid, st.st_gid)

    def run_cmd(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-B", "-I", *args], cwd=self.tmp, env=self.env,
            capture_output=True, text=True, timeout=60,
        )

    def ok(self, result: subprocess.CompletedProcess) -> subprocess.CompletedProcess:
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def security_files(self) -> dict[str, tuple]:
        return {
            str(p.relative_to(self.security)): (p.read_bytes(), stat.S_IMODE(p.stat().st_mode))
            for p in self.security.rglob("*") if p.is_file()
        }

    def stage_both(self) -> None:
        installer = (DESKTOP / "install-desktop.sh").read_text(encoding="utf-8")
        order = []
        for line in installer.splitlines():
            if line.lstrip().startswith("#"):
                continue
            match = re.match(
                r'\s*sudo python3 -B "\$HERE/(stage_archive_hook\.py|stage_security_status\.py)"'
                r' --root-owner "\$DIR" \|\| die ',
                line,
            )
            if match:
                order.append(match.group(1))
        self.assertEqual(order, list(STAGERS), "desktop installer staging order changed")
        previous: dict[str, tuple] = {}
        for name in order:
            # The image build uses root ownership; a host temporary root does not.
            self.ok(self.run_cmd(str(DESKTOP / name), str(self.root)))
            current = self.security_files()
            for rel, value in previous.items():
                self.assertIn(rel, current, f"{name} removed {rel}")
                self.assertEqual(current[rel], value, f"{name} changed {rel}")
            previous = current
            self.assertEqual(self.identity(self.launcher), self.launcher_before)

    def extract(self, archive: Path, member: str) -> subprocess.CompletedProcess:
        return self.run_cmd(
            "-c", HOOK_RUNNER, str(self.root), "extract",
            "--staging-root", str(self.out), "--", str(archive), member,
        )

    def publish(self, action: str = "run") -> subprocess.CompletedProcess:
        args = [
            str(self.root / "usr/libexec/wcos/wcos_security_status_publisher.py"),
            action, "--test-root", str(self.root),
        ]
        if action == "run":
            args.append("--once")
        return self.run_cmd(*args)

    def desktop_output(self) -> Path:
        service = (self.root / "etc/systemd/system/wcos-desktop.service").read_text(
            encoding="utf-8"
        )
        values = re.findall(r"^Environment=WCOS_SECURITY_STATUS_FILE=(\S+)$", service, re.M)
        self.assertEqual(values, ["/run/wcos/security-status/status.json"])
        return self.root / values[0].lstrip("/")

    def read_desktop(self) -> str:
        env = dict(self.env, WCOS_SECURITY_STATUS_FILE=str(self.desktop_output()))
        return self.ok(subprocess.run(
            [str(self.reader)], cwd=self.tmp, env=env,
            capture_output=True, text=True, timeout=20,
        )).stdout

    def test_shared_dependencies_preserve_launcher_client(self) -> None:
        self.stage_both()
        files = self.security_files()
        expected = {
            str(p.relative_to(SOURCE))
            for p in (SOURCE / "rules").rglob("*") if p.is_file()
        }
        doc = (ROOT / "docs/security/SECURITY_CENTER_STATUS_FILE.md").read_text(encoding="utf-8")
        block = doc.split("Install these 15 files", 1)[1].split("```text", 1)[1].split("```", 1)[0]
        core = set(block.split())
        self.assertEqual(len(core), 15, sorted(core))
        expected.update(core)
        expected.add("engine_worker.py")
        # Optional helpers for --pack-status, documented separately from the core set.
        optional = {"precompiled_rules.py", "wcos_defs.py"}
        self.assertTrue(optional.isdisjoint(core), sorted(optional & core))
        opt_block = doc.split("two optional helpers", 1)[1].split("```text", 1)[1].split("```", 1)[0]
        self.assertEqual(set(opt_block.split()), optional)
        expected.update(optional)
        self.assertEqual(set(files), expected)
        for rel, (data, mode) in files.items():
            self.assertEqual(data, (SOURCE / rel).read_bytes(), rel)
            self.assertEqual(mode, 0o644, rel)
        self.assertNotEqual(
            (self.security / "wcos_scan.py").read_bytes(), self.launcher.read_bytes()
        )
        copies = [
            p for p in self.root.rglob("*")
            if p.is_file() and not p.is_symlink()
            and p.read_bytes() == (SOURCE / "wcos_scan.py").read_bytes()
        ]
        self.assertEqual(copies, [self.security / "wcos_scan.py"])
        self.stage_both()
        self.assertEqual(self.security_files(), files)
        self.assertEqual(self.identity(self.launcher), self.launcher_before)

    def test_clean_members_extract_and_eicar_members_are_refused(self) -> None:
        self.stage_both()
        clean = b"synthetic clean archive member\n"
        entries = {"clean.txt": clean, "eicar.com": eicar()}
        zipped = self.tmp / "sample.zip"
        with zipfile.ZipFile(zipped, "w") as archive:
            for name, data in entries.items():
                archive.writestr(name, data)
        tarred = self.tmp / "sample.tar"
        with tarfile.open(tarred, "w") as archive:
            for name, data in entries.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
        for archive in (zipped, tarred):
            with self.subTest(archive=archive.name):
                result = self.ok(self.extract(archive, "clean.txt"))
                doc = json.loads(result.stdout)
                self.assertEqual(doc["verdict"], "clean")
                path = Path(doc["extracted_path"])
                self.assertEqual(path.read_bytes(), clean)
                self.assertEqual(doc["sha256"], hashlib.sha256(clean).hexdigest())
                before = sorted(str(p.relative_to(self.out)) for p in self.out.rglob("*"))
                refused = self.extract(archive, "eicar.com")
                self.assertEqual(refused.returncode, 1, refused.stdout + refused.stderr)
                self.assertEqual(refused.stdout, "")
                self.assertTrue(refused.stderr.strip())
                self.assertNotIn("Traceback", refused.stderr)
                after = sorted(str(p.relative_to(self.out)) for p in self.out.rglob("*"))
                self.assertEqual(after, before)
                self.assertEqual(path.read_bytes(), clean)
                shutil.rmtree(path.parent)
        self.assertEqual(list(self.out.iterdir()), [])
        self.assertEqual(self.identity(self.launcher), self.launcher_before)

    def test_desktop_reads_published_permissions_and_receipts(self) -> None:
        self.stage_both()
        self.ok(self.run_cmd("-c", FIXTURES, str(self.root)))
        permissions = self.root / "var/lib/wcos-security/app-permissions.json"
        receipts = self.root / "var/lib/wcos-security/receipts/receipts.jsonl"
        before = (permissions.read_bytes(), receipts.read_bytes())
        self.ok(self.publish())
        output = self.desktop_output()
        st = output.stat()
        self.assertEqual(stat.S_IMODE(output.parent.stat().st_mode), 0o2750)
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o640)
        self.assertEqual(st.st_gid, self.gid)
        self.assertLessEqual(st.st_size, 65536)
        report = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(report["schema"], "wcos.security_center.status.v1")
        self.assertEqual(report["app_permissions"]["status"], "ok")
        self.assertEqual(report["app_receipts"]["status"], "ok")
        self.assertEqual(report["app_receipts"]["total_count"], 2)
        shown = self.read_desktop()
        self.assertIn("permissions\tok\n", shown)
        self.assertIn("receipts\tok\n", shown)
        self.assertIn("Example Recorder (org.example.recorder)\tAllowed: Microphone\tAsk first: Network", shown)
        self.assertIn("Synthetic scan found no threats", shown)
        self.assertIn("Synthetic camera access was blocked", shown)
        self.assertEqual((permissions.read_bytes(), receipts.read_bytes()), before)

        receipts.write_text("{broken\n", encoding="utf-8")
        self.ok(self.publish())
        report = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(report["overall"], "degraded")
        self.assertEqual(report["app_receipts"]["receipts"], [])
        shown = self.read_desktop()
        self.assertIn("permissions\tok\n", shown)
        self.assertIn("receipts\terror\t", shown)
        self.assertNotIn("Synthetic scan found no threats", shown)

        self.ok(self.publish("cleanup"))
        self.assertFalse(output.exists())
        shown = self.read_desktop()
        self.assertIn("permissions\terror\t", shown)
        self.assertNotIn("Example Recorder", shown)
        self.assertEqual(self.identity(self.launcher), self.launcher_before)

    def test_missing_shared_scanner_blocks_extraction_without_launcher_fallback(self) -> None:
        self.stage_both()
        (self.security / "wcos_scan.py").unlink()
        archive = self.tmp / "sample.zip"
        with zipfile.ZipFile(archive, "w") as zipped:
            zipped.writestr("clean.txt", b"synthetic clean archive member\n")
        result = self.extract(archive, "clean.txt")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn("file scanner is not installed", result.stderr)
        self.assertEqual(list(self.out.iterdir()), [])
        self.assertEqual(self.identity(self.launcher), self.launcher_before)


if __name__ == "__main__":
    unittest.main()
