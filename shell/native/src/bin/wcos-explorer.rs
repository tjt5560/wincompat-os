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

use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use gtk4 as gtk;
use gtk4::gio::prelude::*;

const MAX_CLI_ARGS: usize = 32;
const MAX_PATH_BYTES: usize = 4096;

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

fn scrub_user_path(raw: &str) -> String {
    let mut out = raw.to_string();
    for prefix in ["/home/", "/Users/", "/run/media/", "/media/", "C:\\Users\\"] {
        while let Some(idx) = out.find(prefix) {
            let after = idx + prefix.len();
            let sep = if prefix.contains('\\') { '\\' } else { '/' };
            let end = out[after..]
                .find(|c: char| c == sep || c.is_whitespace() || c == '\'' || c == '\x22')
                .map(|off| after + off)
                .unwrap_or(out.len());
            out.replace_range(idx..end, "<user-path>");
        }
    }
    out
}

fn is_safe_folder_path(path: &Path) -> bool {
    let os = path.as_os_str();
    if os.is_empty() || os.as_bytes().len() > MAX_PATH_BYTES || has_control_bytes(os) {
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
        if (meta.permissions().mode() & 0o444) == 0 {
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

#[allow(dead_code)]
fn is_dir_writable(path: &Path) -> bool {
    if !is_safe_folder_path(path) {
        return false;
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => meta.file_type().is_dir() && (meta.permissions().mode() & 0o222) != 0,
        Err(_) => false,
    }
}

fn validate_cli_args_from(args: &[OsString]) -> Result<(), String> {
    if args.len() > MAX_CLI_ARGS {
        return Err(format!("too many arguments (max {MAX_CLI_ARGS})"));
    }
    let mut positional_count = 0usize;
    for raw in args {
        if raw.is_empty() || raw.as_bytes().len() > MAX_PATH_BYTES || has_control_bytes(raw) {
            return Err("invalid, oversized, or control-character argument".into());
        }
        if raw.as_bytes().starts_with(b"--") {
            continue;
        }
        positional_count += 1;
        if positional_count > 1 {
            return Err("expected at most one folder argument".into());
        }
        let path = Path::new(raw);
        if !is_safe_folder_path(path) {
            return Err("unsafe or unreadable folder path refused".into());
        }
    }
    Ok(())
}

fn validate_cli_args() -> Result<(), String> {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    validate_cli_args_from(&args)
}

fn main() -> gtk::glib::ExitCode {
    if let Err(msg) = validate_cli_args() {
        eprintln!("wcos-explorer: {}", scrub_user_path(&msg));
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn cli_args_bound_count_length_and_refuse_unsafe_paths() {
        assert!(validate_cli_args_from(&[]).is_ok());
        assert!(validate_cli_args_from(&[OsString::from("/tmp")]).is_ok());
        assert!(validate_cli_args_from(&[OsString::from("")]).is_err());
        assert!(validate_cli_args_from(&[OsString::from("/tmp")]).is_err());
        assert!(validate_cli_args_from(&[OsString::from("/proc/self")]).is_err());
        assert!(validate_cli_args_from(&[OsString::from("/tmp/../etc")]).is_err());
        assert!(validate_cli_args_from(&[OsString::from("/tmp"), OsString::from("/var")]).is_err());
        let oversized = OsString::from("a".repeat(MAX_PATH_BYTES + 1));
        assert!(validate_cli_args_from(&[oversized]).is_err());
        let too_many: Vec<OsString> = (0..=MAX_CLI_ARGS)
            .map(|_| OsString::from("--flag"))
            .collect();
        assert!(validate_cli_args_from(&too_many).is_err());
    }

    #[test]
    fn safe_folder_and_writable_checks_reject_symlinks_unreadable_and_readonly_dirs() {
        let base = std::env::temp_dir().join(format!(
            "wcos-explorer-cli-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let real_dir = base.join("real");
        let ro_dir = base.join("ro");
        let no_read = base.join("unreadable");
        let sym_dir = base.join("sym");
        fs::create_dir_all(&real_dir).unwrap();
        fs::create_dir_all(&ro_dir).unwrap();
        fs::create_dir_all(&no_read).unwrap();
        symlink(&real_dir, &sym_dir).unwrap();

        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).unwrap();
        fs::set_permissions(&no_read, fs::Permissions::from_mode(0o000)).unwrap();

        assert!(is_safe_folder_path(&real_dir));
        assert!(is_dir_writable(&real_dir));
        assert!(is_safe_folder_path(&ro_dir));
        assert!(!is_dir_writable(&ro_dir));
        assert!(!is_safe_folder_path(&no_read));
        assert!(!is_safe_folder_path(&sym_dir));

        let _ = fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o755));
        let _ = fs::set_permissions(&no_read, fs::Permissions::from_mode(0o755));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn scrub_user_path_redacts_home_and_usb_mount_usernames() {
        assert_eq!(
            scrub_user_path("cannot open /home/alice/Desktop"),
            "cannot open <user-path>/Desktop"
        );
        assert_eq!(
            scrub_user_path("cannot open /run/media/bob/WCOS-USB"),
            "cannot open <user-path>/WCOS-USB"
        );
    }
}
