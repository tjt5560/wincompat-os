#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host contract: the Files archive save panel remains reachable in small windows.
Suggested smoke ID: shell.files-archive-save-layout-safety-contract
Covers shell/native/src/explorer.rs.
Suggested smoke timeout: 1500 seconds, to allow a cold build and harness compilation."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest


REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "shell/native/src"

HARNESS = r'''
#![allow(dead_code, unused_variables)]
use gtk4 as gtk;
use gtk4::{gdk, glib};
use gtk4::prelude::*;
use std::path::Path;
use std::rc::Rc;

@@HELPERS@@

fn pump() {
    let context = glib::MainContext::default();
    for _ in 0..30 {
        while context.pending() { context.iteration(false); }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

fn bounds(w: &impl IsA<gtk::Widget>, parent: &impl IsA<gtk::Widget>) -> (f32, f32, f32, f32) {
    let b = w.compute_bounds(parent).expect("widget bounds");
    (b.x(), b.y(), b.width(), b.height())
}

fn inside(name: &str, w: &impl IsA<gtk::Widget>, parent: &impl IsA<gtk::Widget>) {
    assert!(w.is_mapped(), "{name} is not mapped");
    let (x, y, width, height) = bounds(w, parent);
    let pw = parent.width() as f32;
    let ph = parent.height() as f32;
    assert!(width > 0.0 && height > 0.0, "{name}: empty bounds");
    assert!(x >= -1.0 && y >= -1.0 && x + width <= pw + 1.0 && y + height <= ph + 1.0,
        "{name} outside parent: {:?} in {}x{}", (x, y, width, height), pw, ph);
}

fn check(width: i32, height: i32, opened: bool) {
    let name = "project.7z".to_string();
@@LAYOUT@@

    viewer_title.set_text("release-notes.txt — Read-only text");
    viewer.buffer().set_text("Synthetic release notes.");
    viewer_title.set_visible(opened);
    viewer_scroll.set_visible(opened);
    for i in 0..3 {
        list.append(&gtk::Label::new(Some(&format!("file-{i}.txt"))));
        save_browser.folders.append(&gtk::Button::with_label(&format!("Folder {i}")));
    }
    save_folder.set_text("/example/Documents");
    save_name.set_text("release-notes.txt");

    dialog.set_default_size(width, height);
    dialog.present();
    pump();
    assert!(dialog.width() <= width && dialog.height() <= height,
        "initial window {}x{} exceeds {}x{}", dialog.width(), dialog.height(), width, height);
    let initial = (dialog.width(), dialog.height());

    save_panel.set_visible(true);
    status.set_text("Choose where to save release-notes.txt. The file will be scanned before saving.");
    save_browser.message.set_text("the destination already exists. Choose another name.");
    pump();
    assert_eq!((dialog.width(), dialog.height()), initial, "opening save panel resized the window");
    assert!(!browse.is_mapped());
    assert!(save_panel.is_mapped());
    inside("Scan and save copy", &save_confirm, &dialog);
    inside("Cancel saving", &save_cancel, &dialog);

    let (min_width, _, _, _) = outer.measure(gtk::Orientation::Horizontal, -1);
    let (min_height, _, _, _) = outer.measure(gtk::Orientation::Vertical, -1);
    assert!(min_width <= width && min_height <= height,
        "minimum size {}x{} exceeds {}x{}", min_width, min_height, width, height);

    let fields: Vec<(&str, gtk::Widget)> = vec![
        ("Destination folder", save_folder.clone().upcast()),
        ("Up one folder", save_up.clone().upcast()),
        ("File name", save_name.clone().upcast()),
        ("Save message", save_browser.message.clone().upcast()),
    ];
    for (label, field) in fields {
        let (_, y, _, h) = bounds(&field, &content_scroll);
        let adjustment = content_scroll.vadjustment();
        let page = f64::from(content_scroll.height());
        let center = adjustment.value() + f64::from(y + h / 2.0) - page / 2.0;
        adjustment.set_value(center.clamp(0.0, (adjustment.upper() - adjustment.page_size()).max(0.0)));
        pump();
        inside(label, &field, &content_scroll);
    }

    save_panel.set_visible(false);
    pump();
    assert!(browse.is_mapped());
    assert!(actions.is_mapped());
    assert!(!save_confirm.is_mapped());
    assert_eq!(viewer_scroll.is_mapped(), opened);
    let buffer = viewer.buffer();
    assert_eq!(buffer.text(&buffer.start_iter(), &buffer.end_iter(), false).as_str(),
        "Synthetic release notes.");
    inside("Scan and open", &open, &dialog);
    inside("Save a copy", &save, &dialog);
    inside("Close", &close, &dialog);
    println!("layout {}x{} opened={} ok", width, height, opened);
    dialog.destroy();
    pump();
}

struct ArchiveSaveBrowser {
    folder: gtk::Entry,
    folders: gtk::Box,
    message: gtk::Label,
}

fn main() {
    gtk::init().expect("GTK display");
    for opened in [false, true] {
        for (width, height) in [(720, 650), (480, 360), (360, 280)] {
            check(width, height, opened);
        }
    }
    assert_eq!(archive_saved_display(Path::new("/home/alice/Documents/a.txt")), "~/Documents/a.txt");
    assert_eq!(archive_saved_display(Path::new("/home/alice")), "~");
    assert_eq!(archive_saved_display(Path::new("/srv/shared/a.txt")), "/srv/shared/a.txt");
    assert_eq!(archive_saved_display(Path::new("/media/usb/a.txt")), "/<user-dir>/a.txt");
    assert_eq!(wcos_shell::files_tabs_archive::archive_extract::display_path(Path::new("/home/alice/Documents/a.txt")), "/<user-dir>/Documents/a.txt");
    println!("saved path display ok");
}
'''


def between(text: str, start: str, end: str) -> str:
    if start not in text:
        raise AssertionError(f"missing source marker: {start}")
    rest = text.split(start, 1)[1]
    if end not in rest:
        raise AssertionError(f"missing source marker: {end}")
    return start + rest.split(end, 1)[0]


class ArchiveSaveLayoutContract(unittest.TestCase):
    output = ""

    @classmethod
    def setUpClass(cls):
        for tool in ("cargo", "rustc", "Xvfb"):
            if shutil.which(tool) is None:
                raise unittest.SkipTest(f"{tool} is required for the graphical layout contract")
        cls.tmp = tempfile.TemporaryDirectory(prefix="wcos-archive-layout-")
        cls.addClassCleanup(cls.tmp.cleanup)
        tmp = Path(cls.tmp.name)
        explorer = (SRC / "explorer.rs").read_text(encoding="utf-8")
        ui = between(explorer, "// BEGIN compressed archive browser", "// END compressed archive browser")
        layout = between(ui, "        let dialog = gtk::Window::builder()", "        let started = CompressedArchive::start_listing")
        layout = layout.replace(".transient_for(&self.win)", "")
        helpers = between(explorer, "fn archive_saved_display(", "impl ArchiveScanUi {")
        harness = tmp / "layout.rs"
        harness.write_text(HARNESS.replace("@@HELPERS@@", helpers).replace("@@LAYOUT@@", layout), encoding="utf-8")

        env = dict(os.environ)
        env["CARGO_NET_OFFLINE"] = "true"
        build = subprocess.run(
            ["nice", "-n", "19", "cargo", "build", "--offline", "--locked", "-j2",
             "--bin", "wcos-explorer", "--message-format=json"],
            cwd=REPO / "shell/native", env=env, capture_output=True, text=True, timeout=900,
        )
        if build.returncode:
            raise AssertionError(build.stdout[-4000:] + build.stderr[-4000:])
        libs = {}
        for line in build.stdout.splitlines():
            item = json.loads(line)
            if item.get("reason") == "compiler-artifact":
                for filename in item.get("filenames", []):
                    if filename.endswith(".rlib"):
                        libs[item["target"]["name"]] = filename
        gtk = libs["gtk4"]
        binary = tmp / "layout"
        cmd = ["nice", "-n", "19", "rustc", "--edition=2021", str(harness), "-o", str(binary),
               "-L", f"dependency={Path(gtk).parent}",
               "--extern", f"gtk4={gtk}", "--extern", f"wcos_shell={libs['wcos_shell']}"]
        compiled = subprocess.run(cmd, cwd=REPO / "shell/native", env=env,
                                  capture_output=True, text=True, timeout=300)
        if compiled.returncode:
            raise AssertionError(compiled.stdout + compiled.stderr)

        home = tmp / "home"
        home.mkdir()
        read_fd, write_fd = os.pipe()
        xvfb = subprocess.Popen(
            ["Xvfb", "-displayfd", str(write_fd), "-screen", "0", "1280x800x24", "-nolisten", "tcp"],
            pass_fds=(write_fd,), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        os.close(write_fd)
        try:
            with os.fdopen(read_fd, "r") as pipe:
                display = pipe.readline().strip()
            if not display:
                raise AssertionError("Xvfb did not start")
            run_env = dict(env, DISPLAY=f":{display}", GDK_BACKEND="x11", GSK_RENDERER="cairo",
                           HOME=str(home), XDG_CONFIG_HOME=str(home / ".config"),
                           XDG_CACHE_HOME=str(home / ".cache"), NO_AT_BRIDGE="1")
            run_env.pop("WAYLAND_DISPLAY", None)
            result = subprocess.run([str(binary)], env=run_env, capture_output=True, text=True, timeout=60)
            if result.returncode:
                raise AssertionError(result.stdout + result.stderr)
            cls.output = result.stdout
        finally:
            xvfb.terminate()
            try:
                xvfb.wait(timeout=5)
            except subprocess.TimeoutExpired:
                xvfb.kill()
                xvfb.wait()

    def test_01_save_controls_fit_normal_and_small_windows(self):
        for opened in ("false", "true"):
            for size in ("720x650", "480x360", "360x280"):
                self.assertIn(f"layout {size} opened={opened} ok", self.output)

    def test_02_saved_copy_message_uses_readable_private_path(self):
        self.assertIn("saved path display ok", self.output)
        explorer = (SRC / "explorer.rs").read_text(encoding="utf-8")
        self.assertEqual(len(re.findall(r"archive_saved_display\(&(?:saved\.)?path\)", explorer)), 2)

    def test_03_save_panel_controls_and_scanning_remain_connected(self):
        explorer = (SRC / "explorer.rs").read_text(encoding="utf-8")
        ui = between(explorer, "// BEGIN compressed archive browser", "// END compressed archive browser")
        for expected in (
            "self.save_panel.set_visible(true)",
            "self.save_panel.set_visible(false)",
            "ui.choose_save_destination()",
            "ui.confirm_save()",
            "ui.cancel_save_choice()",
            "archive.start_save_copy(index, &destination)",
        ):
            self.assertIn(expected, ui)
        for path in (SRC / "explorer.rs", Path(__file__)):
            self.assertIn("SPDX-License-Identifier: MPL-2.0",
                          "\n".join(path.read_text(encoding="utf-8").splitlines()[:3]))


if __name__ == "__main__":
    unittest.main()
