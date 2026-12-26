// SPDX-License-Identifier: MPL-2.0
//! Read-only Security status window (DN-0001, DN-0004).
//!
//! Displays plain-text status from `SecurityClient` (no markup, no polling, no actions).
//! A local 60-second timer re-evaluates definition expiry against the system clock so
//! "Out of date" appears without a new D-Bus call (F11).

use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path};
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use gtk4 as gtk;
use gtk4::gdk;
use gtk4::glib::{self, ControlFlow};
use gtk4::prelude::*;

use crate::security_status::{ClientState, DisplayModel, SecurityClient};
use crate::start::small_label;

pub const TITLE: &str = "Security Status";

pub(crate) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn plain_label(class: &str, text: &str) -> gtk::Label {
    let l = small_label(class);
    l.set_use_markup(false);
    l.set_ellipsize(gtk::pango::EllipsizeMode::None);
    l.set_wrap(true);
    l.set_wrap_mode(gtk::pango::WrapMode::WordChar);
    l.set_text(text);
    l
}

pub struct SecurityPanel {
    win: gtk::ApplicationWindow,
    scroll: gtk::ScrolledWindow,
    body: gtk::Box,
    client: Rc<SecurityClient>,
}

impl SecurityPanel {
    pub fn new(app: &gtk::Application, client: Rc<SecurityClient>) -> Rc<Self> {
        let win = gtk::ApplicationWindow::new(app);
        win.add_css_class("wcos-center");
        win.set_title(Some(TITLE));
        win.set_default_size(520, 480);
        win.set_hide_on_close(true);
        win.set_titlebar(Some(&gtk::HeaderBar::new()));

        let body = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(10)
            .accessible_role(gtk::AccessibleRole::Region)
            .build();
        body.update_property(&[gtk::accessible::Property::Label("Security status details")]);
        body.set_margin_start(14);
        body.set_margin_end(14);
        body.set_margin_top(14);
        body.set_margin_bottom(14);

        let scroll = gtk::ScrolledWindow::new();
        scroll.set_hscrollbar_policy(gtk::PolicyType::Never);
        scroll.set_vexpand(true);
        scroll.set_focusable(true);
        scroll.update_property(&[gtk::accessible::Property::Label("Security status details")]);
        scroll.set_child(Some(&body));
        win.set_child(Some(&scroll));

        let keys = gtk::EventControllerKey::new();
        let win_esc = win.clone();
        let app_f1 = app.clone();
        keys.connect_key_pressed(move |_, key, _, _| {
            if should_close_on_key(key) {
                win_esc.set_visible(false);
                glib::Propagation::Stop
            } else if key == gdk::Key::F1 {
                app_f1.activate_action("show-shortcuts", None);
                glib::Propagation::Stop
            } else {
                glib::Propagation::Proceed
            }
        });
        win.add_controller(keys);

        let panel = Rc::new(Self {
            win,
            scroll,
            body,
            client: client.clone(),
        });

        let weak = Rc::downgrade(&panel);
        client.add_on_change(move |state| {
            if let Some(p) = weak.upgrade() {
                p.render(state);
            }
        });

        // Local clock refresh only (no D-Bus call) so F11 "Out of date" updates while open.
        let weak_tick = Rc::downgrade(&panel);
        glib::timeout_add_local(Duration::from_secs(60), move || {
            let Some(p) = weak_tick.upgrade() else {
                return ControlFlow::Break;
            };
            if p.win.is_visible() {
                let state = p.client.state();
                p.render(&state);
            }
            ControlFlow::Continue
        });

        panel.render(&panel.client.state());
        panel
    }

    pub fn show(&self) {
        self.render(&self.client.state());
        if let Some(mon) = WidgetExt::display(&self.win)
            .monitors()
            .item(0)
            .and_downcast::<gdk::Monitor>()
        {
            let g = mon.geometry();
            let (w, h) = crate::geometry::window_size_for_screen(520, 480, g.width(), g.height());
            self.win.set_default_size(w, h);
        }
        self.win.present();
        self.scroll.grab_focus();
    }

    fn clear_body(&self) {
        while let Some(child) = self.body.first_child() {
            self.body.remove(&child);
        }
    }

    fn render(&self, state: &ClientState) {
        self.clear_body();
        let dm = DisplayModel::from_state(state, now_unix());
        self.body
            .append(&plain_label("wcos-title", &dm.engine_line));
        if let Some(notice) = local_snapshot_recovery_notice(state) {
            let banner = gtk::Box::builder()
                .orientation(gtk::Orientation::Vertical)
                .spacing(2)
                .accessible_role(gtk::AccessibleRole::Region)
                .build();
            banner.add_css_class("wcos-tray-card");
            banner.update_property(&[gtk::accessible::Property::Label(
                "Security status recovery notice",
            )]);
            banner.append(&plain_label("wcos-app-name", "Safe fallback active"));
            banner.append(&plain_label("wcos-app-note", notice));
            self.body.append(&banner);
        }
        if let Some(defs) = &dm.defs_line {
            self.body.append(&plain_label("wcos-app-note", defs));
        }

        if let Some(det_status) = &dm.detections_status {
            self.body.append(&plain_label("wcos-app-note", det_status));
        }
        for d in &dm.detections {
            let card = gtk::Box::new(gtk::Orientation::Vertical, 2);
            card.append(&plain_label("wcos-app-name", &d.app_line));
            card.append(&plain_label("wcos-app-note", &d.time_text));
            card.append(&plain_label("wcos-app-note", &d.names_line));
            self.body.append(&card);
        }
        if let Some(total) = &dm.detections_total_note {
            self.body.append(&plain_label("wcos-app-note", total));
        }
        if let Some(dropped) = &dm.detections_dropped_note {
            self.body.append(&plain_label("wcos-app-note", dropped));
        }

        if let Some(section) = &dm.not_inspected {
            self.body
                .append(&plain_label("wcos-app-name", &section.heading));
            for entry in &section.entries {
                let card = gtk::Box::new(gtk::Orientation::Vertical, 2);
                card.append(&plain_label("wcos-app-name", &entry.app_line));
                card.append(&plain_label("wcos-app-note", &entry.time_text));
                card.append(&plain_label("wcos-app-note", &entry.note));
                self.body.append(&card);
            }
            if let Some(dropped) = &section.dropped_note {
                self.body.append(&plain_label("wcos-app-note", dropped));
            }
        }
    }
}

const MAX_SNAPSHOT_BYTES: u64 = 64 * 1024;
pub const MAX_SNAPSHOT_PATH_BYTES: usize = 4096;

/// Inspect an optional local security status snapshot file (`WCOS_SECURITY_STATUS_FILE`)
/// without following symlinks, returning a plain-language fallback notice if missing, empty,
/// oversized, symlinked, or malformed.
fn is_safe_snapshot_path(path: &Path) -> bool {
    if path.as_os_str().is_empty() || path.as_os_str().len() > MAX_SNAPSHOT_PATH_BYTES {
        return false;
    }
    let s = path.to_string_lossy();
    if s.trim().is_empty() || s.contains('\0') || s.chars().any(|c| c.is_control()) {
        return false;
    }
    if path.components().any(|c| matches!(c, Component::ParentDir))
        || s.replace('\\', "/").split('/').any(|seg| seg == "..")
    {
        return false;
    }
    let vfs = format!("/{}", s.trim_start_matches('/'));
    for sys_prefix in ["/dev/", "/proc/", "/sys/"] {
        if vfs.starts_with(sys_prefix) || vfs == sys_prefix[..sys_prefix.len() - 1] {
            return false;
        }
    }
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc == Path::new("/") {
            break;
        }
        if let Ok(meta) = fs::symlink_metadata(anc) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return false;
            }
        }
    }
    true
}

pub(crate) fn inspect_snapshot_file(path: &Path) -> Option<&'static str> {
    if !is_safe_snapshot_path(path) {
        return Some(
            "Local security status snapshot is not a safe regular file and was ignored. Fail-closed protection defaults remain in place.",
        );
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Some(
                "Local security status snapshot is missing. Fail-closed protection defaults remain in place and your desktop stays usable.",
            );
        }
        Err(_) => {
            return Some(
                "Local security status snapshot could not be opened. Fail-closed protection defaults remain in place and your desktop stays usable.",
            );
        }
    };
    if meta.file_type().is_symlink()
        || !meta.file_type().is_file()
        || meta.len() > MAX_SNAPSHOT_BYTES
    {
        return Some(
            "Local security status snapshot is not a safe regular file and was ignored. Fail-closed protection defaults remain in place.",
        );
    }
    if meta.len() == 0 {
        return Some(
            "Local security status snapshot is empty. Fail-closed protection defaults remain in place and your desktop stays usable.",
        );
    }
    const O_NOFOLLOW: i32 = 0x20000;
    const O_NONBLOCK: i32 = 0x800;
    const O_CLOEXEC: i32 = 0x80000;
    const O_NOCTTY: i32 = 0x100;
    let Ok(file) = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY)
        .open(path)
    else {
        return Some(
            "Local security status snapshot could not be read as text. Fail-closed protection defaults remain in place.",
        );
    };
    let Ok(fmeta) = file.metadata() else {
        return Some(
            "Local security status snapshot could not be read as text. Fail-closed protection defaults remain in place.",
        );
    };
    use std::os::unix::fs::PermissionsExt;
    if !fmeta.is_file()
        || (fmeta.permissions().mode() & 0o444) == 0
        || fmeta.len() > MAX_SNAPSHOT_BYTES
    {
        return Some(
            "Local security status snapshot is not a safe regular file and was ignored. Fail-closed protection defaults remain in place.",
        );
    }
    let mut buf = Vec::new();
    if file
        .take(MAX_SNAPSHOT_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
        || (buf.len() as u64) > MAX_SNAPSHOT_BYTES
    {
        return Some(
            "Local security status snapshot is not a safe regular file and was ignored. Fail-closed protection defaults remain in place.",
        );
    }
    let Ok(text) = String::from_utf8(buf) else {
        return Some(
            "Local security status snapshot could not be read as text. Fail-closed protection defaults remain in place.",
        );
    };
    if text.contains('\0') {
        return Some(
            "Local security status snapshot is malformed and was ignored. Fail-closed protection defaults remain in place.",
        );
    }
    if text.trim().is_empty() {
        return Some(
            "Local security status snapshot is empty. Fail-closed protection defaults remain in place and your desktop stays usable.",
        );
    }
    match crate::json::parse(&text) {
        Ok(crate::json::Value::Obj(_)) => None,
        _ => Some(
            "Local security status snapshot is malformed and was ignored. Fail-closed protection defaults remain in place.",
        ),
    }
}

fn local_snapshot_recovery_notice(state: &ClientState) -> Option<&'static str> {
    if let Ok(path) = std::env::var("WCOS_SECURITY_STATUS_FILE") {
        if !path.trim().is_empty() {
            if let Some(msg) = inspect_snapshot_file(Path::new(&path)) {
                return Some(msg);
            }
        }
    }
    if matches!(state, ClientState::Unavailable) {
        return Some(
            "The security status service is not reachable right now. Fail-closed protection defaults remain in place and your desktop stays usable.",
        );
    }
    None
}

fn should_close_on_key(key: gdk::Key) -> bool {
    key == gdk::Key::Escape
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_closes_security_panel_and_other_keys_proceed() {
        assert!(should_close_on_key(gdk::Key::Escape));
        assert!(!should_close_on_key(gdk::Key::Return));
        assert!(!should_close_on_key(gdk::Key::Tab));
        assert!(!should_close_on_key(gdk::Key::q));
    }

    #[test]
    fn snapshot_file_inspection_fails_closed_with_plain_language_notice() {
        let dir = std::env::temp_dir().join(format!("wcos-sec-snap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        assert!(inspect_snapshot_file(&dir.join("absent.json"))
            .unwrap()
            .contains("missing"));

        let empty_p = dir.join("empty.json");
        fs::write(&empty_p, "").unwrap();
        assert!(inspect_snapshot_file(&empty_p).unwrap().contains("empty"));

        let bad_p = dir.join("bad.json");
        fs::write(&bad_p, "{not valid json").unwrap();
        assert!(inspect_snapshot_file(&bad_p).unwrap().contains("malformed"));

        let ok_p = dir.join("ok.json");
        fs::write(&ok_p, r#"{"engine": "ready"}"#).unwrap();
        assert_eq!(inspect_snapshot_file(&ok_p), None);

        // Symlink and oversized snapshots must also fail closed with plain-language notices.
        let sym_p = dir.join("sym.json");
        std::os::unix::fs::symlink(&ok_p, &sym_p).unwrap();
        let sym_notice = inspect_snapshot_file(&sym_p).unwrap();
        assert!(sym_notice.contains("regular file"));

        let big_p = dir.join("big.json");
        fs::write(&big_p, vec![b' '; (MAX_SNAPSHOT_BYTES + 1) as usize]).unwrap();
        let big_notice = inspect_snapshot_file(&big_p).unwrap();
        assert!(big_notice.contains("regular file"));

        let unavail_notice = local_snapshot_recovery_notice(&ClientState::Unavailable).unwrap();
        assert!(unavail_notice.contains("not reachable"));

        for msg in [
            inspect_snapshot_file(&dir.join("absent.json")).unwrap(),
            inspect_snapshot_file(&empty_p).unwrap(),
            inspect_snapshot_file(&bad_p).unwrap(),
            sym_notice,
            big_notice,
            unavail_notice,
        ] {
            for jargon in [
                "os error",
                "errno",
                "EACCES",
                "ENOENT",
                "org.freedesktop.DBus",
                "GDBus",
                "zbus",
            ] {
                assert!(
                    !msg.contains(jargon),
                    "recovery notice leaked jargon {jargon}: {msg}"
                );
            }
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_traversal_and_system_snapshot_paths() {
        assert!(inspect_snapshot_file(Path::new("/tmp/../etc/passwd"))
            .unwrap()
            .contains("not a safe regular file"));
        assert!(inspect_snapshot_file(Path::new("/proc/self/cmdline"))
            .unwrap()
            .contains("not a safe regular file"));
        assert!(inspect_snapshot_file(Path::new("/dev/null"))
            .unwrap()
            .contains("not a safe regular file"));
    }

    #[test]
    fn rejects_control_char_path_and_nul_snapshot_body() {
        assert!(inspect_snapshot_file(Path::new("/tmp/snap\x07.json"))
            .unwrap()
            .contains("not a safe regular file"));
        let dir = std::env::temp_dir().join(format!("wcos-sec-nul-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let nul_p = dir.join("nul.json");
        fs::write(&nul_p, "{\"engine\":\"ready\"}\0").unwrap();
        assert!(inspect_snapshot_file(&nul_p).unwrap().contains("malformed"));
        assert!(inspect_snapshot_file(Path::new("   "))
            .unwrap()
            .contains("not a safe regular file"));
        let huge = format!("/tmp/{}", "a".repeat(MAX_SNAPSHOT_PATH_BYTES + 1));
        assert!(inspect_snapshot_file(Path::new(&huge))
            .unwrap()
            .contains("not a safe regular file"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn baremetal_snapshot_truncated_non_utf8_and_missing_fail_closed() {
        let dir = std::env::temp_dir().join(format!("wcos-secpanel-bm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let trunc = dir.join("trunc.json");
        std::fs::write(&trunc, r#"{"engine":"ready""#).unwrap();
        let msg = inspect_snapshot_file(&trunc).expect("truncated JSON must return notice");
        assert!(msg.contains("Fail-closed protection defaults"));

        let bin = dir.join("raw.json");
        std::fs::write(&bin, [0xffu8, 0xfe, 0x00, 0x41]).unwrap();
        let msg2 = inspect_snapshot_file(&bin).expect("non-UTF-8 must return notice");
        assert!(msg2.contains("Fail-closed protection defaults"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
