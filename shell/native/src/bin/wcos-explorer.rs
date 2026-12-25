// SPDX-License-Identifier: MPL-2.0
//! wcos-explorer: the WCOS file manager, shown as "Files".
//!
//! `wcos-explorer [FOLDER]` opens FOLDER, or the home folder.
#![forbid(unsafe_code)]

#[path = "../explorer.rs"]
mod explorer;
#[path = "../scroll.rs"]
mod scroll;
use wcos_shell::timing;

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use gtk4 as gtk;
use gtk4::gio::prelude::*;

fn is_forbidden_virtual_fs(path: &Path) -> bool {
    let s = path.to_string_lossy();
    s == "/dev"
        || s.starts_with("/dev/")
        || s == "/proc"
        || s.starts_with("/proc/")
        || s == "/sys"
        || s.starts_with("/sys/")
}

fn has_control_bytes(os: &OsStr) -> bool {
    os.as_bytes().iter().any(|&b| b < 0x20 || b == 0x7F)
}

fn is_safe_folder_path(path: &Path) -> bool {
    let os = path.as_os_str();
    if os.is_empty() || has_control_bytes(os) {
        return false;
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return false;
    }
    if is_forbidden_virtual_fs(path) {
        return false;
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return false;
        }
    }
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc == Path::new("/") {
            break;
        }
        if let Ok(meta) = fs::symlink_metadata(anc) {
            if meta.file_type().is_symlink() {
                return false;
            }
        }
    }
    true
}

fn validate_cli_args() -> Result<(), String> {
    let mut positional_count = 0usize;
    for raw in std::env::args_os().skip(1) {
        if raw.is_empty() || has_control_bytes(&raw) {
            return Err("invalid empty or control-character argument".into());
        }
        if raw.as_bytes().starts_with(b"--") {
            continue;
        }
        positional_count += 1;
        if positional_count > 1 {
            return Err("expected at most one folder argument".into());
        }
        let path = Path::new(&raw);
        if !is_safe_folder_path(path) {
            return Err("unsafe folder path refused".into());
        }
    }
    Ok(())
}

fn main() -> gtk::glib::ExitCode {
    if let Err(msg) = validate_cli_args() {
        eprintln!("wcos-explorer: {msg}");
        return gtk::glib::ExitCode::from(2);
    }
    let app = gtk::Application::builder()
        .application_id(explorer::ID)
        .flags(gtk::gio::ApplicationFlags::HANDLES_OPEN | gtk::gio::ApplicationFlags::NON_UNIQUE)
        .build();
    app.connect_activate(|app| {
        explorer::Explorer::build(app, None);
    });
    app.connect_open(|app, files, _| {
        let start: Option<PathBuf> = files
            .first()
            .and_then(|f| f.path())
            .filter(|p| is_safe_folder_path(p));
        explorer::Explorer::build(app, start);
    });
    app.run()
}
