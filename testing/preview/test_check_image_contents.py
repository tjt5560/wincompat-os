# SPDX-License-Identifier: MPL-2.0
"""Unit tests for testing/preview/check_image_contents.py.

Builds a small throwaway git repo and matching GPT disk images with an ext4 root (mke2fs -d), so no
QEMU boot, sudo, network or prebuilt image is needed. Skips (exit 77 when run directly) without the tools.
"""
import contextlib
import importlib.util
import io
import json
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("check_image_contents",
                                               ROOT / "testing" / "preview" / "check_image_contents.py")
cic = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cic)

SBIN = "/usr/sbin:/sbin:/usr/bin:/bin"
MISSING = [t for t in ("git", "qemu-img", "mke2fs", "debugfs") if not (shutil.which(t) or shutil.which(t, path=SBIN))]

BUILD_SH = '''HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../.." && pwd)"
DIR="$WORK/rootfs"
WD="$HERE/wine"; L="$ROOT/compat/launcher"; APP7="$ROOT/kernel/boot/work/apps/7zr.exe"
S="$HERE/guest"
sudo install -d "$DIR/etc/wcos" \\
  "$DIR/usr/libexec/wcos"
sudo install -m 0644 "$S/a.service" "$S/b.service" "$DIR/etc/systemd/system/"
sudo install -m 0644 "${FW_POLICY:-$ROOT/security/firewall/allow.toml}" "$DIR/etc/wcos/firewall.toml"
"$ROOT/kernel/boot/install-security.sh" "$DIR"
if [ "$WCOS_WINE" = 1 ]; then
  sudo install -o root -g root -m 0755 "$L/wcos-run" "$DIR/usr/bin/wcos-run"
  sudo install -o root -g root -m 0644 "$APP7" "$DIR/opt/wcos/apps/7zr.exe"
fi
'''
INSTALL_SH = '''D="${1:?usage}"
SP="$ROOT/security/scanner-proto"
MODS="broker engine"
L="$D/usr/lib/wcos/security"
for m in $MODS; do sudo install -o root -g root -m 0644 "$SP/$m.py" "$L/"; done
sudo install -o root -g root -m 0644 "$SP/dbus/broker.guest.json" "$D/etc/wcos/security/broker.json"
'''
SP = "security/scanner-proto"
REPO = {
    cic.BUILD: BUILD_SH, cic.INSTALL_SEC: INSTALL_SH,
    "kernel/systemd-image/guest/a.service": "a\n", "kernel/systemd-image/guest/b.service": "b\n",
    "security/firewall/allow.toml": "allow\n", "compat/launcher/wcos-run": "run\n",
    f"{SP}/broker.py": "import json\nimport engine\n", f"{SP}/engine.py": "import os\n",
    f"{SP}/helper.py": "x = 1\n", f"{SP}/rules/t.yar": "rule\n", f"{SP}/dbus/broker.guest.json": "{}\n",
}
B = cic.BROKER_DIR
GUEST = {
    "/etc/systemd/system/a.service": "a\n", "/etc/systemd/system/b.service": "b\n",
    "/etc/wcos/firewall.toml": "allow\n", "/etc/wcos/security/broker.json": "{}\n",
    f"{B}/broker.py": REPO[f"{SP}/broker.py"], f"{B}/engine.py": "import os\n", f"{B}/rules/t.yar": "rule\n",
}
WINE = {"/usr/bin/wcos-run": "run\n", "/opt/wcos/apps/7zr.exe": "MZ\n"}


def write_tree(base, files):
    for name, text in files.items():
        p = base / name.lstrip("/")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)


@unittest.skipIf(MISSING, f"missing tools: {MISSING}")
class ImageContents(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name)
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        self.git("init", "-q")
        self.commit = self.commit_files(REPO)

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.repo), "-c", "user.name=t", "-c", "user.email=t@localhost",
                               "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", *args],
                              check=True, capture_output=True, text=True).stdout.strip()

    def commit_files(self, files):
        write_tree(self.repo, files)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "x")
        return self.git("rev-parse", "HEAD")

    def bundle(self, files, variant="systemd", commit=None, dirty=False, gpt=True):
        d = self.tmp / "bundle"
        shutil.rmtree(d, ignore_errors=True)
        tree = self.tmp / "tree"
        shutil.rmtree(tree, ignore_errors=True)
        d.mkdir()
        tree.mkdir()
        write_tree(tree, files)
        fs, raw = self.tmp / "fs", self.tmp / "disk.raw"
        fs.unlink(missing_ok=True)
        subprocess.run([cic.tool("mke2fs"), "-q", "-t", "ext4", "-d", str(tree), str(fs), "8M"],
                       check=True, capture_output=True)
        start = 2048
        head = bytearray(512)
        if gpt:
            head[:8] = b"EFI PART"
            struct.pack_into("<QII", head, 72, 2, 128, 128)
        entry = bytearray(128)
        entry[:16] = b"\1" * 16
        struct.pack_into("<QQ", entry, 32, start, start + 16383)
        name = cic.ROOT_PARTITION.encode("utf-16-le")
        entry[56:56 + len(name)] = name
        with open(raw, "wb") as f:
            f.seek(512)
            f.write(head)
            f.write(bytes(128) + entry)
            f.seek(start * 512)
            f.write(fs.read_bytes())
        subprocess.run(["qemu-img", "convert", "-f", "raw", "-O", "qcow2", str(raw), str(d / "disk.qcow2")],
                       check=True, capture_output=True)
        (d / "MANIFEST.json").write_text(json.dumps({
            "variant": variant, "git_commit": (commit or self.commit)[:12], "git_dirty": dirty,
            "packaged_image": {"name": "disk.qcow2"}}))
        return d

    def check(self, target):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cic.main(["--repo", str(self.repo), str(target)])
        return rc, out.getvalue() + err.getvalue()

    def test_matching_image_passes(self):
        rc, out = self.check(self.bundle(GUEST))
        self.assertEqual(rc, 0, out)
        self.assertIn("7 files match, 0 problem(s)", out)
        self.assertNotIn("7zr.exe", out)

    def test_archive_passes(self):
        d = self.bundle(GUEST)
        archive = self.tmp / "b.tar.gz"
        subprocess.run(["tar", "-czf", str(archive), "-C", str(self.tmp), d.name], check=True)
        rc, out = self.check(archive)
        self.assertEqual(rc, 0, out)

    def test_wine_variant_needs_the_launcher(self):
        rc, out = self.check(self.bundle({**GUEST, **WINE}, "wine"))
        self.assertEqual(rc, 0, out)
        self.assertIn("not checked (not in git): kernel/boot/work/apps/7zr.exe", out)
        rc, out = self.check(self.bundle(GUEST, "wine"))
        self.assertEqual(rc, 1)
        self.assertIn("missing from image: /usr/bin/wcos-run", out)

    def test_stale_file_fails(self):
        rc, out = self.check(self.bundle({**GUEST, f"{B}/engine.py": "import sys\n"}))
        self.assertEqual(rc, 1)
        self.assertIn(f"differs from commit: {B}/engine.py", out)

    def test_image_older_than_named_commit_fails(self):
        newer = self.commit_files({f"{SP}/broker.py": "import json\n"})
        rc, out = self.check(self.bundle(GUEST, commit=newer))
        self.assertEqual(rc, 1)
        self.assertIn(f"differs from commit: {B}/broker.py", out)
        self.assertEqual(self.check(self.bundle(GUEST))[0], 0, "the older commit still matches")

    def test_missing_broker_import_fails_even_when_files_match(self):
        src = "import json\nimport engine\nimport helper\n"
        c = self.commit_files({f"{SP}/broker.py": src})
        rc, out = self.check(self.bundle({**GUEST, f"{B}/broker.py": src}, commit=c))
        self.assertEqual(rc, 1)
        self.assertIn("broker module not in image: helper", out)
        self.assertIn("7 files match, 1 problem(s)", out)

    def test_leftover_broker_module_and_dirty_manifest_fail(self):
        rc, out = self.check(self.bundle({**GUEST, f"{B}/helper.py": "x = 1\n"}))
        self.assertEqual(rc, 1)
        self.assertIn(f"not installed by this commit: {B}/helper.py", out)
        rc, out = self.check(self.bundle(GUEST, dirty=True))
        self.assertEqual(rc, 1)
        self.assertIn("uncommitted changes", out)

    def test_status_gids_added_by_the_build(self):
        conf, group = "/etc/wcos/security/broker.json", {"/etc/group": "root:x:0:\nwcos-users:x:991:\n"}

        def run(text, files=group, commit=None):
            return self.check(self.bundle({**GUEST, **files, conf: text}, commit=commit))
        self.assertEqual(run('{"status_gids": [991]}')[0], 0)
        for text, files, want in (('{"status_gids": [990]}', group, "wcos-users group is [991]"),
                                  ('{"status_gids": [991]}', {}, "wcos-users group is missing"),
                                  ('{"status_gids": [991], "max_pending": 9}', group, "differs from commit"),
                                  ('{', group, "is not valid JSON")):
            rc, out = run(text, files)
            self.assertEqual(rc, 1, out)
            self.assertIn(want, out)
        self.assertEqual(run("{}")[0], 0, "older commits don't set it")
        newer = self.commit_files({cic.BUILD: BUILD_SH + 'sudo python3 "$HERE/set_status_gids.py" "$DIR"\n'})
        rc, out = run("{}", commit=newer)
        self.assertEqual(rc, 1, out)
        self.assertIn("only root can read the security status", out)
        self.assertEqual(run('{"status_gids": [991]}', commit=newer)[0], 0)

    def test_unusable_input_is_an_error_not_a_pass(self):
        self.assertEqual(self.check(self.bundle(GUEST, commit="0" * 40))[0], 2)
        self.assertEqual(self.check(self.bundle(GUEST, gpt=False))[0], 2)
        d = self.bundle(GUEST)
        (d / "MANIFEST.json").write_text("{")
        self.assertEqual(self.check(d)[0], 2)
        c = self.commit_files({cic.BUILD: "echo nothing installed\n"})
        rc, out = self.check(self.bundle(GUEST, commit=c))
        self.assertEqual(rc, 2)
        self.assertIn("could not read the install list", out)


if __name__ == "__main__":
    if MISSING:
        print(f"SKIP: missing tools: {', '.join(MISSING)}")
        sys.exit(77)
    unittest.main()
