#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Testing-only desktop image (DN-0002): build options, session unit and the placeholder shell.

No root, no image, no QEMU. The placeholder is drawn on a real headless labwc, or skipped without it."""
import configparser
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest

IMG = pathlib.Path(__file__).resolve().parents[1]
ROOT = IMG.parents[1]
BUILD, D = IMG / "build-image.sh", IMG / "desktop"
EXTRA = subprocess.run([D / "install-desktop.sh", "--packages"], capture_output=True, text=True, check=True).stdout.strip()


def dry_run(**env):
    """build-image.sh --dry-run with a stand-in kernel -> (exit code, {key: value}, all output)."""
    with tempfile.NamedTemporaryFile(prefix="bzImage-") as k:
        e = {k_: v for k_, v in os.environ.items() if not k_.startswith(("WCOS_", "GPU_", "IMG"))}
        r = subprocess.run(["bash", BUILD, "--dry-run"], capture_output=True, text=True,
                           env={**e, "KERNEL": k.name, **env})
    out = r.stdout + r.stderr
    return r.returncode, dict(l.strip().split("=", 1) for l in out.splitlines() if "=" in l and l.startswith("  ")), out


class Options(unittest.TestCase):
    def test_off_by_default(self):
        rc, v, out = dry_run()
        self.assertEqual(rc, 0, out)
        self.assertEqual((v["wcos_desktop"], v["root_label"]), ("0", "wcosroot"))
        self.assertTrue(v["image"].endswith("/wcos-systemd.img"))
        self.assertNotIn("labwc", v["packages"])

    def test_needs_the_wine_image(self):
        for wine in ({}, {"WCOS_WINE": "0"}):
            rc, _, out = dry_run(WCOS_DESKTOP="1", **wine)
            self.assertNotEqual(rc, 0)
            self.assertIn("needs WCOS_WINE=1", out)
        self.assertNotEqual(dry_run(WCOS_DESKTOP="yes")[0], 0)

    def test_the_label_is_the_one_packaging_refuses(self):
        text = BUILD.read_text()
        sys.path.insert(0, str(ROOT / "kernel/preview"))
        import check_test_only
        self.assertIn(f"ROOT_LABEL={check_test_only.TEST_ONLY_LABEL} ", text)
        self.assertNotIn("-L wcosroot", text)
        self.assertEqual(text.count('-L "$ROOT_LABEL"'), 2)
        self.assertLess(text.index("mkfs.ext4 -q"), text.index("check_test_only.py\" \"$IMG\""))

    def test_no_screen_capture_or_x_server(self):
        names = EXTRA.split(",")
        self.assertIn("labwc", names)
        self.assertIn("fonts-wine", names)
        self.assertFalse({"grim", "xwayland", "xserver-xorg", "seatd"} & set(names))


class SharedFiles(unittest.TestCase):
    """Files from the other teams that the build copies in, read the way the release check reads them."""

    def test_app_opener_and_update_check(self):
        sys.path.insert(0, str(ROOT / "testing/preview"))
        import check_image_contents as c
        env = {"ROOT": str(ROOT), "HERE": str(IMG), "DIR": "@DIR@"}
        files = {str(p) for d in ("compat", "security") for p in (ROOT / d).rglob("*") if p.is_file()}
        wine, base = (c.parse_installs(BUILD.read_text(), env, files, v)[0] for v in ("wine", "base"))
        for path in ("/usr/bin/wcos-open", "/usr/lib/wcos/desktop_metadata.py", "/usr/lib/wcos/gpu_tiers.py", "/usr/libexec/wcos/wcos_d3d.py", "/usr/share/wcos/compat_center.json"):
            self.assertIn(path, wine)
            self.assertNotIn(path, base)
        for path in ("/usr/lib/systemd/system/wcos-update-check.service", "/usr/lib/systemd/system/wcos-update-check.timer",
                     "/usr/lib/sysusers.d/wcos-update-check.conf", "/usr/lib/tmpfiles.d/wcos-update-check.conf"):
            self.assertIn(path, base)
        self.assertRegex(BUILD.read_text(), r"systemctl enable .*wcos-update-check\.timer")
        self.assertIn("wcos_update_check", (ROOT / "kernel/boot/install-security.sh").read_text())
        build_text = BUILD.read_text()
        self.assertIn("127.0.1.1\twcos", build_text)
        self.assertIn('install-extras.sh" "$DIR" --with-open-gate', build_text)
        self.assertRegex(build_text, r"systemctl enable .*wcos-update-check\.path wcos-update-install\.path")
        self.assertNotRegex(build_text, r"systemctl enable .*wcos-open-gate")


class HungCheck(unittest.TestCase):
    """The desktop image needs wcos-hung.exe and a wcos-open that knows its signals; without them the build stops."""

    def check(self, change=None, **env):
        with tempfile.TemporaryDirectory() as t:
            t = pathlib.Path(t)
            shutil.copytree(D, t / "kernel/systemd-image/desktop")
            shutil.copytree(ROOT / "shell/session", t / "shell/session")
            (t / "compat").mkdir()
            shutil.copytree(ROOT / "compat/launcher", t / "compat/launcher", ignore=shutil.ignore_patterns("work"))
            if change:
                change(t / "compat/launcher")
            r = subprocess.run([t / "kernel/systemd-image/desktop/install-desktop.sh", "--check"], capture_output=True,
                               text=True, env={**os.environ, "WCOS_SHELL_BIN": "", **env})
        return r.returncode, r.stdout + r.stderr

    @unittest.skipUnless(shutil.which("x86_64-w64-mingw32-gcc"), "mingw-w64 isn't installed")
    def test_files_are_ready(self):
        self.assertEqual(self.check(), (0, "install-desktop: files ok\n"))
        self.assertIn('put 0644 "$HUNG/wcos-hung.exe" /usr/lib/wcos/wcos-hung.exe', (D / "install-desktop.sh").read_text())
        text = BUILD.read_text()
        self.assertLess(text.index('install-desktop.sh" --check || exit 1'), text.index("\nstart=$(date"))

    def test_stops_when_something_is_missing(self):
        def old(l):
            p = l / "wcos-open"
            p.write_text(p.read_text().replace("signal.SIGUSR1", "signal.SIGHUP"))
        for change, env, want in ((lambda l: (l / "hung/wcos-hung.c").unlink(), {}, "missing "),
                                  (lambda l: (l / "wcos-open").unlink(), {}, "missing "),
                                  (old, {}, "too old"), (None, {"CC64": "false"}, "doesn't build")):
            rc, out = self.check(change, **env)
            self.assertNotEqual(rc, 0)
            self.assertIn(want, out)


class Session(unittest.TestCase):
    def setUp(self):
        self.u = configparser.ConfigParser(strict=False, interpolation=None, delimiters=("=",))
        self.u.optionxform = str
        self.text = (D / "wcos-desktop.service").read_text()
        self.u.read_string(self.text)

    def test_unit(self):
        s = self.u["Service"]
        want = {"User": "wcos-user", "TTYPath": "/dev/tty1", "StandardInput": "null", "Restart": "always",
                "StandardOutput": "journal+console", "PAMName": "wcos-desktop",
                "ExecStart": "/usr/bin/labwc -C /usr/share/wcos/labwc -S /usr/libexec/wcos/wcos-desktop-session"}
        self.assertEqual({k: s.get(k) for k in want}, want)
        for word in ("LIBSEAT_BACKEND=logind", "WLR_RENDERER=pixman", "GSK_RENDERER=cairo"):
            self.assertIn(word, self.text)
        self.assertEqual((self.u["Unit"]["StartLimitBurst"], self.u["Unit"]["StartLimitIntervalSec"]), ("5", "60"))

    def test_nobody_can_use_the_sign_in_with_a_password(self):
        lines = [l.split() for l in (D / "wcos-desktop.pam").read_text().splitlines() if l and l[0] != "#"]
        self.assertEqual([l[2] for l in lines if l[0] in ("auth", "password")], ["pam_deny.so"] * 2)
        self.assertIn(["session", "required", "pam_systemd.so"], lines)

    def test_windows_apps_get_only_the_restricted_socket(self):
        conf = tomllib.loads((D / "launcher.conf").read_text())
        self.assertEqual(conf, {"run_as": "wcos-app", "display": "wayland"})
        self.assertNotIn("display", tomllib.loads((IMG / "wine/launcher.conf").read_text()))


@unittest.skipUnless(shutil.which("labwc"), "labwc isn't installed")
class Placeholder(unittest.TestCase):
    def test_draws_and_then_ends_with_the_compositor(self):
        with tempfile.TemporaryDirectory() as t:
            os.chmod(t, 0o700)
            out = pathlib.Path(t, "out")
            env = {"PATH": os.environ["PATH"], "HOME": t, "XDG_RUNTIME_DIR": t, "WLR_BACKENDS": "headless",
                   "WLR_RENDERER": "pixman", "WLR_LIBINPUT_NO_DEVICES": "1"}
            with open(out, "wb") as f:
                p = subprocess.Popen(["labwc", "-C", str(ROOT / "shell/session/labwc"), "-s",
                                      str(D / "wcos-shell-placeholder")], env=env, stdout=f, stderr=f)
            try:
                end = time.monotonic() + 30
                while b"PLACEHOLDER-READY" not in out.read_bytes() and time.monotonic() < end:
                    self.assertIsNone(p.poll(), out.read_text())
                    time.sleep(0.1)
                self.assertRegex(out.read_text(), r"WCOS-SHELL-PLACEHOLDER-READY [1-9]\d+ [1-9]\d+")
                self.assertNotIn("refused", out.read_text())
            finally:
                p.terminate()
                p.wait(10)

    def test_start_menu_key_does_nothing(self):
        r = subprocess.run([D / "wcos-shell-placeholder", "--toggle-start"], capture_output=True, env={}, timeout=10)
        self.assertEqual((r.returncode, r.stdout), (0, b""))


    def test_install_desktop_checks_layer_shell_link_order(self):
        script = (ROOT / "kernel/systemd-image/desktop/install-desktop.sh").read_text()
        self.assertIn("libgtk4-layer-shell", script)
        self.assertIn("libwayland-client", script)
        bad = pathlib.Path("<box>/wcos-shell-build/handoff/wcos-shell-959102d")
        if bad.is_file():
            env = os.environ.copy()
            env["WCOS_SHELL_BIN"] = str(bad)
            r = subprocess.run(
                ["bash", str(ROOT / "kernel/systemd-image/desktop/install-desktop.sh"), "--check"],
                capture_output=True, text=True, env=env, cwd=ROOT,
            )
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("links libgtk4-layer-shell after libwayland-client", r.stderr)


    def test_explorer_desktop_and_win_e_wiring(self):
        script = (ROOT / "kernel/systemd-image/desktop/install-desktop.sh").read_text()
        self.assertIn("WCOS_EXPLORER_BIN", script)
        self.assertIn("/usr/bin/wcos-explorer", script)
        self.assertIn("/usr/share/applications/wcos-explorer.desktop", script)
        rc_xml = (ROOT / "shell/session/labwc/rc.xml").read_text()
        self.assertIn('key="W-e"', rc_xml)
        self.assertIn("/usr/bin/wcos-explorer", rc_xml)
        desktop = (ROOT / "shell/session/applications/wcos-explorer.desktop").read_text()
        self.assertIn("Exec=/usr/bin/wcos-explorer", desktop)

    def test_install_desktop_check_rejects_missing_explorer_bin(self):
        env = os.environ.copy()
        env["WCOS_EXPLORER_BIN"] = "/nonexistent/wcos-explorer"
        r = subprocess.run(
            ["bash", str(ROOT / "kernel/systemd-image/desktop/install-desktop.sh"), "--check"],
            capture_output=True, text=True, env=env, cwd=ROOT,
        )
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("missing WCOS_EXPLORER_BIN", r.stderr)

    def test_install_desktop_check_accepts_staged_explorer_bin(self):
        if not shutil.which("make"):
            self.skipTest("make not installed")
        staged = pathlib.Path("<box>/wcos-shell-build/handoff/wcos-explorer-e0ee032")
        if not staged.is_file():
            return
        env = os.environ.copy()
        env["WCOS_EXPLORER_BIN"] = str(staged)
        r = subprocess.run(
            ["bash", str(ROOT / "kernel/systemd-image/desktop/install-desktop.sh"), "--check"],
            capture_output=True, text=True, env=env, cwd=ROOT,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("files ok", r.stdout)


if __name__ == "__main__":
    unittest.main()
