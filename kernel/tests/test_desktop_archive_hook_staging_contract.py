# SPDX-License-Identifier: MPL-2.0
"""Host-only contract for staging the archive scan hook into the desktop image."""

from __future__ import annotations

import ast
import hashlib
import io
import json
import os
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
STAGER = ROOT / "kernel/systemd-image/desktop/stage_archive_hook.py"
DESKTOP = ROOT / "kernel/systemd-image/desktop/install-desktop.sh"
SOURCE = ROOT / "security/scanner-proto"

# Run the staged hook in its own process. Only the two absolute guest locations
# are relocated into the temporary root, so the hook's own selection logic runs.
RUNNER = r"""
import importlib.util, sys
from pathlib import Path
root = Path(sys.argv[1])
hook = root / "usr/libexec/wcos/archive_scan_hook.py"
spec = importlib.util.spec_from_file_location("staged_archive_scan_hook", hook)
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)
assert mod.INSTALLED_HOOK_DIR == Path("/usr/libexec/wcos"), mod.INSTALLED_HOOK_DIR
assert mod.INSTALLED_SCANNER == Path("/usr/lib/wcos/security/wcos_scan.py"), mod.INSTALLED_SCANNER
mod.INSTALLED_HOOK_DIR = root / "usr/libexec/wcos"
mod.INSTALLED_SCANNER = root / "usr/lib/wcos/security/wcos_scan.py"
raise SystemExit(mod.main(sys.argv[2:]))
"""


class DesktopArchiveHookStaging(unittest.TestCase):
    def setUp(self) -> None:
        td = tempfile.TemporaryDirectory(prefix="wcos-desktop-archive-")
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name).resolve()
        self.root = self.tmp / "rootfs"
        self.root.mkdir()
        self.out = self.tmp / "extracted"
        self.out.mkdir(mode=0o700)
        self.hook = self.root / "usr/libexec/wcos/archive_scan_hook.py"
        self.security = self.root / "usr/lib/wcos/security"
        self.launcher = self.root / "usr/libexec/wcos/wcos_scan.py"
        self.marker = self.tmp / "launcher-was-run"
        self.launcher.parent.mkdir(parents=True)
        self.launcher_bytes = (
            "from pathlib import Path\n"
            f"Path({str(self.marker)!r}).write_text('run')\n"
            "raise SystemExit(99)\n"
        ).encode()
        self.launcher.write_bytes(self.launcher_bytes)
        self.env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.tmp / "home"),
            "XDG_STATE_HOME": str(self.tmp / "state"),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        self.clean = b"synthetic clean archive member\n"
        self.blocked = b"synthetic blocked archive member\n"
        self.entries = {"docs/clean.txt": self.clean, "blocked.txt": self.blocked}
        self.zip = self.tmp / "sample.zip"
        with zipfile.ZipFile(self.zip, "w") as archive:
            for name, data in self.entries.items():
                archive.writestr(name, data)
        self.tar = self.tmp / "sample.tar"
        with tarfile.open(self.tar, "w") as archive:
            for name, data in self.entries.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
        self.hashes = self.tmp / "hashes.json"
        self.hashes.write_text(json.dumps({
            "sha256": {hashlib.sha256(self.blocked).hexdigest(): "Synthetic-Test"}
        }), encoding="utf-8")

    def run_cmd(self, args: list[str]) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-B", *args], cwd=self.tmp, env=self.env,
            capture_output=True, text=True, timeout=60,
        )

    def stage(self, root: Path | None = None, stager: Path = STAGER) -> subprocess.CompletedProcess:
        return self.run_cmd([str(stager), str(self.root if root is None else root)])

    def stage_ok(self) -> None:
        result = self.stage()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def run_hook(self, *args: str) -> subprocess.CompletedProcess:
        return self.run_cmd(["-c", RUNNER, str(self.root), *args])

    def extract(self, archive: Path, member: str = "docs/clean.txt", *extra: str) -> subprocess.CompletedProcess:
        return self.run_hook(
            "extract", "--staging-root", str(self.out), *extra, "--", str(archive), member
        )

    def assert_blocked(self, result: subprocess.CompletedProcess, code: int) -> None:
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertTrue(result.stderr.strip())
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(list(self.out.iterdir()), [])
        self.assertFalse(self.marker.exists())

    def test_desktop_installer_stages_hook_at_file_manager_path(self) -> None:
        desktop = DESKTOP.read_text(encoding="utf-8")
        call = 'sudo python3 -B "$HERE/stage_archive_hook.py" --root-owner "$DIR"'
        self.assertIn(call, desktop)
        self.assertGreater(desktop.index(call), desktop.index('if [ "$DIR" = --check ]'))
        shell = (ROOT / "shell/native/src/files_tabs_archive.rs").read_text(encoding="utf-8")
        self.assertIn('ARCHIVE_HOOK_SCRIPT: &str = "/usr/libexec/wcos/archive_scan_hook.py"', shell)
        build = (ROOT / "kernel/systemd-image/build-image.sh").read_text(encoding="utf-8")
        self.assertIn('[ "$WCOS_DESKTOP" != 1 ] || "$HERE/desktop/install-desktop.sh" "$DIR"', build)

    def test_stages_unchanged_files_and_preserves_launcher(self) -> None:
        self.stage_ok()
        self.stage_ok()
        self.assertEqual(self.hook.read_bytes(), (SOURCE / "archive_scan_hook.py").read_bytes())
        for path in [self.hook, *[p for p in self.security.rglob("*") if p.is_file()]]:
            rel = Path("archive_scan_hook.py") if path == self.hook else path.relative_to(self.security)
            self.assertEqual(path.read_bytes(), (SOURCE / rel).read_bytes(), str(rel))
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644, str(rel))
        for directory in (self.root / "usr", self.hook.parent, self.security, self.security / "rules"):
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o755, str(directory))
        for name in ("wcos-test.yar", "hashes.json"):
            self.assertTrue((self.security / "rules" / name).is_file())
        self.assertEqual(self.launcher.read_bytes(), self.launcher_bytes)

    def test_includes_transitive_scanner_imports(self) -> None:
        self.stage_ok()
        local = {p.stem for p in SOURCE.glob("*.py")}
        pending = ["wcos_scan", "engine_worker"]
        seen: set[str] = set()
        while pending:
            name = pending.pop()
            if name in seen:
                continue
            seen.add(name)
            installed = self.security / f"{name}.py"
            self.assertTrue(installed.is_file(), f"missing scanner dependency: {name}")
            for node in ast.walk(ast.parse(installed.read_text(encoding="utf-8"))):
                names: list[str] = []
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names = [node.module]
                pending.extend(n.split(".")[0] for n in names if n.split(".")[0] in local)

    def test_inspect_and_extract_zip_and_tar(self) -> None:
        self.stage_ok()
        for archive in (self.zip, self.tar):
            with self.subTest(archive=archive.name):
                before = archive.read_bytes()
                listing = self.run_cmd([str(self.hook), "inspect", str(archive)])
                self.assertEqual(listing.returncode, 0, listing.stderr)
                doc = json.loads(listing.stdout)
                self.assertEqual(doc["schema"], "wcos-archive-hook-v1")
                self.assertEqual([e["name"] for e in doc["entries"]], list(self.entries))

                result = self.extract(archive)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                doc = json.loads(result.stdout)
                self.assertEqual(doc["verdict"], "clean")
                self.assertEqual(doc["member"], "docs/clean.txt")
                path = Path(doc["extracted_path"])
                self.assertEqual(path.parent.parent, self.out)
                self.assertEqual(path.read_bytes(), self.clean)
                self.assertEqual(doc["sha256"], hashlib.sha256(self.clean).hexdigest())
                shutil.rmtree(path.parent)

                self.assert_blocked(
                    self.extract(archive, "blocked.txt", "--hashes", str(self.hashes)), 1
                )
                self.assertEqual(archive.read_bytes(), before)
        self.assertFalse(self.marker.exists())
        self.assertEqual(self.launcher.read_bytes(), self.launcher_bytes)

    def test_missing_scanner_blocks_extraction_without_fallback(self) -> None:
        self.stage_ok()
        (self.security / "wcos_scan.py").unlink()
        for archive in (self.zip, self.tar):
            with self.subTest(archive=archive.name):
                listing = self.run_hook("inspect", str(archive))
                self.assertEqual(listing.returncode, 0, listing.stderr)
                result = self.extract(archive)
                self.assert_blocked(result, 2)
                self.assertIn("file scanner is not installed", result.stderr)
        self.assertEqual(self.launcher.read_bytes(), self.launcher_bytes)

    def test_missing_source_dependency_installs_nothing(self) -> None:
        self.stage_ok()
        source_root = self.tmp / "source"
        stager = source_root / "kernel/systemd-image/desktop/stage_archive_hook.py"
        stager.parent.mkdir(parents=True)
        shutil.copyfile(STAGER, stager)
        source = source_root / "security/scanner-proto"
        source.mkdir(parents=True)
        for path in self.security.rglob("*"):
            if path.is_file():
                dest = source / path.relative_to(self.security)
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, dest)
        shutil.copyfile(self.hook, source / "archive_scan_hook.py")
        (source / "archive_scan.py").unlink()
        empty = self.tmp / "empty"
        empty.mkdir()
        result = self.stage(empty, stager)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertEqual(list(empty.iterdir()), [])

    def test_refuses_symlinked_destinations(self) -> None:
        outside = self.tmp / "outside"
        outside.write_bytes(b"unchanged")
        self.hook.symlink_to(outside)
        result = self.stage()
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertEqual(outside.read_bytes(), b"unchanged")
        self.assertFalse(self.security.exists())
        self.hook.unlink()

        other = self.tmp / "other"
        other.mkdir()
        (self.root / "usr/lib").symlink_to(other, target_is_directory=True)
        result = self.stage()
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertEqual(list(other.iterdir()), [])
        self.assertFalse(self.hook.exists())
        self.assertEqual(self.launcher.read_bytes(), self.launcher_bytes)

    def test_refuses_host_root_and_missing_root(self) -> None:
        for root in (Path("/"), self.tmp / "missing"):
            with self.subTest(root=str(root)):
                result = self.stage(root)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertFalse((self.tmp / "missing").exists())


if __name__ == "__main__":
    unittest.main()
